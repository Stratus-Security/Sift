using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;
using Stratus.Sift.Connectors.Interfaces;
using Stratus.Sift.Connectors.Services;
using Stratus.Sift.FileSystem;
using Stratus.Sift.Core;
using Stratus.Sift.Core.Models;
using Stratus.Sift.Scanner.Services;
using Stratus.Sift.Scanner.Models;
using System.Diagnostics;
using System.Net;
using System.Runtime.Versioning;
using System.Threading.Channels;

namespace Stratus.Sift.Cli;

internal static class CliScanRunner
{
    internal const bool DefaultFullScan = true;

    internal static async Task<int> RunConnectorScanAsync(
        string providerName,
        Dictionary<string, string> config,
        bool includeBinary,
        bool enumerateOnly,
        string? rulesPath,
        CliLlmOptions? llmOptions = null,
        CliOutputOptions? outputOptions = null,
        IConnector? connectorOverride = null,
        bool fullScan = DefaultFullScan,
        CancellationToken cancellationToken = default,
        bool showBanner = true,
        bool insecure = false,
        CliCheckpointStore? checkpointStoreOverride = null,
        CliResumeStore? resumeStoreOverride = null,
        bool trackScan = false,
        CliSavedScan? savedScan = null,
        bool acceptRuleChange = false,
        bool acceptIncompleteReport = false,
        bool browser = false)
    {
        trackScan &= !enumerateOnly;
        var effectiveOutputOptions = ResolveOutputOptions(outputOptions, fullScan);
        await using var session = await CliScannerBootstrap.InitializeScannerAsync(rulesPath, () => Program.CreateHost(insecure), cancellationToken,
            validateWithLlm: llmOptions?.Enabled == true);
        var throttleNotifications = session.Host.Services.GetRequiredService<ThrottleNotificationHub>();
        var checkpointStore = checkpointStoreOverride ?? session.Host.Services.GetRequiredService<CliCheckpointStore>();
        var resumeStore = resumeStoreOverride ?? session.Host.Services.GetRequiredService<CliResumeStore>();
        using var run = trackScan ? new CliSavedScanRun(checkpointStore, resumeStore,
            CliSavedScanSettings.ForConnector(providerName, config, browser, includeBinary, rulesPath, llmOptions, outputOptions, showBanner, insecure),
            fullScan, savedScan, acceptRuleChange, acceptIncompleteReport) : null;
        if (run != null) await run.ValidateAsync(session.RuleFingerprint, cancellationToken);
        await using var display = new CliProgressDisplay(
            $"Remote {providerName} scan",
            trackScan && effectiveOutputOptions != null ? effectiveOutputOptions with { Path = null } : effectiveOutputOptions,
            showBanner, deferOutput: trackScan);
        display.AttachThrottleMonitor(throttleNotifications);

        var connectors = session.Host.Services.GetServices<IConnector>();
        var connector = connectorOverride
            ?? connectors.FirstOrDefault(c => c.ProviderName.Equals(providerName, StringComparison.OrdinalIgnoreCase));

        if (connector == null)
        {
            display.WriteEvent(
                $"Error: connector provider '{providerName}' not found. Available: {string.Join(", ", connectors.Select(c => c.ProviderName))}",
                ConsoleColor.Red);
            display.IncrementErrors();
            display.Complete("Remote scan failed");
            return CliExitCodes.Failed;
        }

        display.SetPhase($"Initializing {connector.ProviderName}");

        try
        {
            await connector.InitializeAsync(config, cancellationToken).WaitAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            display.WriteEvent($"Error: failed to initialize {connector.ProviderName}: {GetErrorMessage(ex)}", ConsoleColor.Red);
            display.IncrementErrors();
            display.Complete("Remote scan failed");
            return CliExitCodes.Failed;
        }

        var scanOptions = CreateScanOptions(includeBinary, llmOptions);
        if (connector is Stratus.Sift.Connectors.Slack.SlackConnector slack)
            run?.SetLabel(slack.WorkspaceName);
#if !SIFT_NATIVE_AOT
        if (connector is SlackBrowserConnector slackBrowser)
            run?.SetLabel(slackBrowser.WorkspaceName);
#endif
        CliContentOptions.Apply(scanOptions, session.Host.Services.GetRequiredService<IConfiguration>(), run?.Saved?.Settings.Content ?? config);
        run?.SetContentOptions(CliContentOptions.Capture(scanOptions));
        var ruleFingerprints = CliResumeIdentity.GetCompatibleRuleFingerprints(
            providerName, rulesPath, session.RuleFingerprint, includeLegacyCandidates: run?.AdoptLegacy == true,
            legacyFingerprints: session.LegacyRuleFingerprints);
        string GetConnectorScope(string ruleFingerprint) => CliResumeIdentity.CreateConnectorScope(
            providerName,
            config,
            connector is IConnectorCheckpointScopeProvider scopeProvider ? scopeProvider.CheckpointScope : string.Empty,
            ruleFingerprint,
            includeBinary,
            llmOptions,
            scanOptions);
        (string Scope, string? Release, string Fingerprint)[] GetConnectorScopes() => ruleFingerprints
            .Select(option => (GetConnectorScope(option.Fingerprint), option.Release, option.Fingerprint)).ToArray();
        string RuntimeIdentity() => connector is IConnectorCheckpointScopeProvider provider ? provider.CheckpointScope : providerName;
        if (connector is not IConnectorCheckpointScopeProvider { IsCheckpointScopeStable: false })
            run?.VerifyIdentity(RuntimeIdentity());

        if (!fullScan && !enumerateOnly && run?.Saved is null
            && (connector is not IConnectorCheckpointScopeProvider provider || provider.IsCheckpointScopeStable))
        {
            try
            {
                if (!GetConnectorScopes().Any(candidate =>
                        checkpointStore.HasRemoteDriveTokenForScope(candidate.Scope)
                        || checkpointStore.GetRemoteJournalHashes(candidate.Scope).Any(resumeStore.HasDurableItemsByHash))
                    && !resumeStore.HasUnindexedJournals(checkpointStore.GetIndexedJournalHashes()))
                {
                    return FailMissingResume(display, $"no saved checkpoint or completed items match this {connector.ProviderName} scan");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return FailMissingResume(display, $"could not read saved {connector.ProviderName} resume state: {GetErrorMessage(ex)}");
            }
        }

        display.SetPhase($"Discovering {connector.ProviderName} drives");

        List<IRemoteDrive> drives;
        try
        {
            drives = (await connector.GetDrivesAsync(cancellationToken).WaitAsync(cancellationToken)).ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            display.WriteEvent($"Error: failed to discover {connector.ProviderName} drives: {GetErrorMessage(ex)}", ConsoleColor.Red);
            display.IncrementErrors();
            display.Complete("Remote scan failed");
            return CliExitCodes.Failed;
        }

        foreach (var drive in drives.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
        {
            display.WriteDiscoveryDrive(drive.Name, drive.Id, drive.DriveType.ToString(), drive.WebUrl);
        }

        if (connector is IConnectorDiscoveryReportProvider reportProvider)
        {
            var report = reportProvider.DiscoveryReport;
            if (!report.IsComplete)
            {
                display.IncrementErrors();
            }
            var counts = string.Join(
                ", ",
                report.SourceCounts
                    .Where(entry => entry.Value > 0)
                    .OrderBy(entry => entry.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(entry => $"{entry.Key} {entry.Value:N0}"));
            display.WriteEvent(
                string.IsNullOrWhiteSpace(counts)
                    ? $"Discovery coverage: {report.Coverage}."
                    : $"Discovery coverage: {report.Coverage} | {counts}.",
                ConsoleColor.Cyan);

            if (report.CoverageNotes.Count > 0)
                display.WriteEvent("Coverage unavailable: " + string.Join("; ", report.CoverageNotes) + ".", ConsoleColor.Cyan);
            foreach (var warning in report.Warnings.Take(8))
            {
                display.WriteEvent($"Discovery warning: {warning}", ConsoleColor.Yellow);
            }
            if (report.Warnings.Count > 8)
                display.WriteEvent($"{report.Warnings.Count - 8:N0} additional discovery warnings were grouped.", ConsoleColor.Yellow);
        }

        if (enumerateOnly)
        {
            display.Complete(display.ErrorCount > 0 ? "Remote enumeration incomplete" : "Remote enumeration complete");
            return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
        }

        // Delegated connectors may identify the authenticated principal during discovery.
        run?.VerifyIdentity(RuntimeIdentity());
        var connectorScope = GetConnectorScope(session.RuleFingerprint);
        static string SourceId(IRemoteDrive drive) => $"remote:{drive.ConnectionId}";
        CliSavedSource Source(IRemoteDrive drive, string scope)
        {
            var key = GetRemoteCheckpointKey(scope, drive);
            var legacy = new CliSavedSource($"remote:{key}", key);
            return run?.Source(SourceId(drive), legacy) ?? legacy;
        }

        var remoteDriveScanner = session.Host.Services.GetRequiredService<RemoteDriveScanner>();
        display.SetTotalDrives(drives.Count);
        var journalKeys = new HashSet<string>(StringComparer.Ordinal);

        if (fullScan)
        {
            display.WriteEvent("Full scan: saved resume checkpoints will be ignored for this run.", ConsoleColor.Cyan);
        }
        else
        {
            var checkpointCount = 0;
            var journalCount = 0;
            string? legacyRelease = null;
            var matchedRules = session.RuleFingerprint;
            try
            {
                var candidates = run?.Saved != null ? [(connectorScope, (string?)null, session.RuleFingerprint)] : GetConnectorScopes();
                foreach (var (scope, release, fingerprint) in candidates)
                {
                    checkpointCount = 0;
                    journalCount = 0;
                    journalKeys.Clear();
                    foreach (var drive in drives)
                    {
                        var source = Source(drive, scope);
                        if (!string.IsNullOrWhiteSpace(checkpointStore.GetRemoteDriveToken(source.Token!)))
                        {
                            checkpointCount++;
                        }
                        else if (resumeStore.HasDurableItems(source.Journal))
                        {
                            journalCount++;
                            journalKeys.Add(source.Journal);
                        }
                    }
                    if (checkpointCount + journalCount > 0)
                    {
                        connectorScope = scope;
                        legacyRelease = release;
                        matchedRules = fingerprint;
                        break;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return FailMissingResume(display, $"could not read saved {connector.ProviderName} resume state: {GetErrorMessage(ex)}");
            }

            if (checkpointCount + journalCount == 0)
                return FailMissingResume(display, $"no saved checkpoint or completed items match this {connector.ProviderName} scan");

            if (run?.AdoptLegacy == true && !CliResumeIdentity.RulesMatch(matchedRules, session.RuleFingerprint))
                await display.RunInteractivePromptAsync(async () => { await run.ConfirmRulesChangedAsync(cancellationToken); return true; });
            if (legacyRelease != null)
                display.WriteEvent($"Using saved {legacyRelease} checkpoint.", ConsoleColor.Cyan);
            display.WriteEvent(
                $"Resumed {connector.ProviderName} scan: {checkpointCount:N0} of {drives.Count:N0} drive(s) have source checkpoints; {journalCount:N0} have completed-item journals.",
                ConsoleColor.Cyan);
        }

        if (run is null || run.AdoptLegacy)
            checkpointStore.RegisterRemoteDrives(connectorScope, drives.Select(drive => GetRemoteCheckpointKey(connectorScope, drive)));
        if (run != null)
            await run.AttachAsync(display, drives.ToDictionary(SourceId, drive => Source(drive, connectorScope)), cancellationToken);

        var llmValidator = await CliLlmValidationSupport.CreateValidatorAsync(session.Host.Services, llmOptions, display, cancellationToken);
        display.SetPhase($"Scanning {connector.ProviderName}");

        foreach (var drive in drives)
        {
            cancellationToken.ThrowIfCancellationRequested();
            display.SetCurrentDrive(drive.Name);
            display.ClearCurrentPath();

            try
            {
                var source = Source(drive, connectorScope);
                var checkpointKey = source.Token!;
                if (fullScan)
                {
                    checkpointStore.ClearRemoteDriveToken(checkpointKey);
                }
                var deltaToken = fullScan ? null : checkpointStore.GetRemoteDriveToken(checkpointKey);
                if (!fullScan && string.IsNullOrWhiteSpace(deltaToken))
                {
                    display.WriteEvent(journalKeys.Contains(source.Journal)
                        ? $"Re-enumerating {drive.Name} from the beginning; completed items will be skipped."
                        : $"Starting {drive.Name} from the beginning (no saved progress for this drive).", ConsoleColor.Cyan);
                }
                await using var resumeSession = resumeStore.OpenSession(source.Journal, resume: !fullScan);
                await ScanRemoteDriveAsync(
                    drive,
                    deltaToken,
                    remoteDriveScanner,
                    checkpointStore,
                    checkpointKey,
                    resumeSession,
                    session,
                    scanOptions,
                    display,
                    llmValidator,
                    llmOptions,
                    diagnostics: null,
                    cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                display.IncrementErrors();
                if (!RemoteScanExceptionClassifier.IsExpectedForEnumeration(ex))
                    display.WriteEvent($"Warning: failed to enumerate drive {drive.Name}: {GetErrorMessage(ex)}", ConsoleColor.Yellow);
                session.Host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("RemoteEnumeration")
                    .LogDebug(ex, "Drive enumeration failed for {DriveName}.", drive.Name);
            }
            finally
            {
                if (drive is IDisposable disposableDrive) disposableDrive.Dispose();
                display.ClearCurrentPath();
                display.MarkDriveCompleted();
            }
        }

        display.Complete(display.ErrorCount > 0 ? "Remote scan incomplete" : "Remote scan complete");
        return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
    }

    internal static CliOutputOptions? ResolveOutputOptions(CliOutputOptions? outputOptions, bool fullScan)
    {
        return !fullScan && outputOptions != null
            ? outputOptions with { Append = true }
            : outputOptions;
    }

    internal static async Task<int> RunScanAsync(
        FileSystemScanTarget target,
        bool includeBinary,
        string? rulesPath,
        bool enumerateOnly,
        CliWindowsCredential? credential = null,
        CliLlmOptions? llmOptions = null,
        CliOutputOptions? outputOptions = null,
        CliFilesystemPerformanceOptions? performanceOptions = null,
        bool kerberos = false,
        IPAddress? dnsServer = null,
        bool fullScan = DefaultFullScan,
        CancellationToken cancellationToken = default,
        bool showBanner = true,
        bool insecure = false,
        bool trackScan = false,
        CliSavedScan? savedScan = null,
        bool acceptRuleChange = false,
        bool acceptIncompleteReport = false,
        string? credentialVariable = null)
    {
        trackScan &= !enumerateOnly;
        var effectiveOutputOptions = ResolveOutputOptions(outputOptions, fullScan);
        performanceOptions ??= new CliFilesystemPerformanceOptions();
        var workerCount = performanceOptions.ResolveWorkerCount();
        var queueCapacity = Math.Clamp(workerCount * 32, 512, 4096);
        await using var diagnostics = new CliScanDiagnostics(
            workerCount,
            queueCapacity,
            performanceOptions.MaxReadBytesPerSecond,
            performanceOptions.DiagnosticsOutputPath);
        await using var session = await CliScannerBootstrap.InitializeScannerAsync(rulesPath, () => Program.CreateHost(insecure), cancellationToken,
            validateWithLlm: llmOptions?.Enabled == true);
        var fileScanner = session.Host.Services.GetRequiredService<FileScanner>();
        var standardEnumerator = session.Host.Services.GetRequiredService<StandardFileSystemEnumerator>();
        var resumeStore = session.Host.Services.GetRequiredService<CliResumeStore>();
        using var run = trackScan ? new CliSavedScanRun(session.Host.Services.GetRequiredService<CliCheckpointStore>(), resumeStore,
            CliSavedScanSettings.ForFilesystem(target, includeBinary, rulesPath, credential, llmOptions, outputOptions,
                performanceOptions, kerberos, dnsServer, showBanner, insecure, credentialVariable ?? savedScan?.Settings.CredentialVariable),
            fullScan, savedScan, acceptRuleChange, acceptIncompleteReport) : null;
        if (run != null)
        {
            await run.ValidateAsync(session.RuleFingerprint, cancellationToken);
            run.VerifyIdentity(credential?.QualifiedUserName ?? $"{Environment.UserDomainName}\\{Environment.UserName}");
        }
        await using var display = new CliProgressDisplay(target.Mode == FileSystemScanMode.Folder
            ? $"Local scan of {target.Value}"
            : $"{target.DisplayName} crawl", trackScan && effectiveOutputOptions != null ? effectiveOutputOptions with { Path = null } : effectiveOutputOptions,
            showBanner, deferOutput: trackScan);
        var scanOptions = CreateScanOptions(includeBinary, llmOptions, performanceOptions.MaxReadBytesPerSecond, diagnostics.Scanner);
        CliContentOptions.Apply(scanOptions, session.Host.Services.GetRequiredService<IConfiguration>(), run?.Saved?.Settings.Content);
        run?.SetContentOptions(CliContentOptions.Capture(scanOptions));
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator = null;

        if (target.Mode == FileSystemScanMode.Folder)
        {
            if (!Directory.Exists(target.Value))
            {
                display.WriteEvent($"Error: folder path '{target.Value}' was not found.", ConsoleColor.Red);
                display.IncrementErrors();
                display.Complete("Local scan failed");
                return CliExitCodes.Failed;
            }

            var localRootInfo = GetRootDisplayInfo(target.Value, standardEnumerator);
            display.WriteDiscoveryRoot("root", target.Value, localRootInfo.Exposure, localRootInfo.Access);
            if (!enumerateOnly)
            {
                llmValidator = await CliLlmValidationSupport.CreateValidatorAsync(session.Host.Services, llmOptions, display, cancellationToken);
            }
            display.SetPhase(enumerateOnly ? "Enumerating local filesystem" : "Scanning local filesystem");
            var legacyContent = ContentOptionsForScope(session, includeBinary);
            string Scope(string fingerprint) => CliResumeIdentity.CreateFilesystemScope(
                target, target.Value, fingerprint, includeBinary, llmOptions, credential, kerberos, dnsServer, legacyContent);
            var sourceId = Path.GetFullPath(target.Value);
            var matchedRules = await SelectLegacyRulesAsync(run, session,
                fingerprint => resumeStore.HasDurableItems(Scope(fingerprint)), display, cancellationToken);
            var source = run?.Source(sourceId, new(Scope(matchedRules))) ?? new CliSavedSource(Scope(matchedRules));
            if (!fullScan && !enumerateOnly)
            {
                try
                {
                    if (!resumeStore.HasDurableItems(source.Journal))
                        return FailMissingResume(display, "no completed items match this local scan");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return FailMissingResume(display, $"could not read saved local resume state: {GetErrorMessage(ex)}");
                }
            }
            if (run != null) await run.AttachAsync(display, new Dictionary<string, CliSavedSource> { [sourceId] = source }, cancellationToken);
            await using var resumeSession = enumerateOnly
                ? null
                : OpenFilesystemResumeSession(resumeStore, source.Journal, fullScan, display);
            await ScanFileSystemRootAsync(
                target.Value,
                standardEnumerator,
                fileScanner,
                session.Plan,
                scanOptions,
                display,
                llmValidator,
                llmOptions,
                diagnostics,
                enumerateOnly,
                resumeSession,
                cancellationToken);
            display.Complete(enumerateOnly ? "Local enumeration complete" : display.ErrorCount > 0 ? "Local scan incomplete" : "Local scan complete");
            return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
        }

        if (!OperatingSystem.IsWindows() || ShouldUseKerberosPreferredAuthentication(credential))
        {
            return await RunKerberosDiscoveryScanAsync(
                target,
                credential,
                enumerateOnly,
                session,
                display,
                scanOptions,
                llmValidator,
                llmOptions,
                allowNtlmFallback: !kerberos,
                dnsServer,
                fullScan,
                performanceOptions.SmbTimeoutSeconds,
                diagnostics,
                cancellationToken,
                run);
        }

        if (kerberos)
        {
            display.WriteEvent("Error: Kerberos cannot authenticate a local machine account. Use an Active Directory identity or remove --kerberos.", ConsoleColor.Red);
            display.IncrementErrors();
            display.Complete("Network crawl failed");
            return CliExitCodes.Failed;
        }

        return await RunWindowsDiscoveryScanAsync(target, credential, enumerateOnly, session, display, scanOptions, fileScanner, standardEnumerator, llmValidator, llmOptions, resumeStore, includeBinary, kerberos, dnsServer, fullScan, diagnostics, cancellationToken, run);
    }

    internal static bool ShouldUseKerberosPreferredAuthentication(CliWindowsCredential? credential) =>
        credential?.UsesNtHash == true || credential?.IsLocalMachineAccount != true;

    private static async Task<int> RunKerberosDiscoveryScanAsync(
        FileSystemScanTarget target,
        CliWindowsCredential? credential,
        bool enumerateOnly,
        CliScannerSession session,
        CliProgressDisplay display,
        Stratus.Sift.Scanner.Models.ScanOptions scanOptions,
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator,
        CliLlmOptions? llmOptions,
        bool allowNtlmFallback,
        IPAddress? dnsServer,
        bool fullScan,
        int smbTimeoutSeconds,
        CliScanDiagnostics diagnostics,
        CancellationToken cancellationToken,
        CliSavedScanRun? run)
    {
        var kerberosService = session.Host.Services.GetRequiredService<SmbKerberosService>();
        var usesNtHash = credential?.UsesNtHash == true;
        var discoveryProgress = display.BeginDiscovery(target.Mode == FileSystemScanMode.Domain);
        if (smbTimeoutSeconds != SmbKerberosService.DefaultOperationTimeoutSeconds)
            display.WriteEvent($"SMB operation timeout: {smbTimeoutSeconds} seconds.", ConsoleColor.Cyan);
        display.WriteEvent(
            usesNtHash
                ? "Authentication mode: explicit NTLMv2 pass-the-hash; Kerberos is disabled."
                : !OperatingSystem.IsWindows() && credential?.IsLocalMachineAccount == true
                ? "Authentication mode: explicit NTLMv2 with a target-local account."
                : allowNtlmFallback
                ? "Authentication mode: Kerberos preferred; NTLM is attempted only per host when Kerberos is unavailable."
                : "Authentication mode: strict Kerberos (cifs SPN); NTLM fallback is disabled.",
            ConsoleColor.Cyan);
        if (dnsServer != null)
        {
            display.WriteEvent($"DNS mode: direct queries to {dnsServer}; local DNS and local fallback are disabled.", ConsoleColor.Cyan);
        }

        SmbKerberosDiscoveryResult discovery;
        try
        {
            discovery = await kerberosService.DiscoverDrivesAsync(
                target,
                credential,
                allowNtlmFallback,
                dnsServer,
                path => IgnoreRuleEvaluator.ShouldPruneDirectory(path, session.IgnoreRules),
                display.SetCurrentPath,
                cancellationToken,
                discoveryProgress,
                smbTimeoutSeconds);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var message = ex is LdapsConnectionException
                ? ex.Message
                : $"failed to discover SMB shares: {GetErrorMessage(ex)}";
            display.WriteEvent($"Error: {message}", ConsoleColor.Red);
            display.IncrementErrors();
            display.Complete("Network crawl failed");
            return CliExitCodes.Failed;
        }

        if (usesNtHash && discovery.AuthenticationFailureCount > 0)
        {
            display.WriteEvent(
                $"Authentication summary: {discovery.AuthenticationFailureCount:N0} of {discovery.TargetHostCount:N0} target(s) rejected the supplied NT hash; {discovery.AuthenticatedHostCount:N0} authenticated.",
                ConsoleColor.Yellow);
        }


        if (!usesNtHash && discovery.NtlmFallbackHostCount > 0)
        {
            display.WriteEvent(
                $"Authentication summary: {discovery.NtlmFallbackHostCount:N0} host(s) required explicit NTLM fallback.",
                ConsoleColor.Yellow);
        }

        if (discovery.TimedOutHostCount > 0)
        {
            display.IncrementErrors();
            display.WriteEvent($"Warning: {discovery.TimedOutHostCount:N0} server(s) timed out during discovery; results are incomplete.", ConsoleColor.Yellow);
        }

        if (discovery.Drives.Count == 0)
        {
            if (!fullScan && !enumerateOnly)
                return FailMissingResume(display, "no discovered SMB share matches saved resume state");
            if (usesNtHash && ShouldFailPtHDiscovery(target, discovery))
            {
                var message = target.Mode == FileSystemScanMode.Device
                    ? discovery.AuthenticationFailureCount > 0
                        ? "Error: NTLMv2 authentication failed for the requested device. Check the username, domain or local-account scope, and NT hash."
                        : discovery.AuthenticatedHostCount > 0
                            ? "Error: NTLMv2 authentication succeeded, but the requested device exposed no readable SMB shares. Check the share name and permissions."
                            : "Error: the requested device could not be reached over SMB. Check the target, DNS resolution, and outbound TCP port 445."
                    : "Error: one or more SMB targets rejected the supplied NT hash and no readable shares were discovered.";
                display.WriteEvent(message, ConsoleColor.Red);
                display.IncrementErrors();
                display.Complete("Network crawl failed");
                return CliExitCodes.Failed;
            }

            display.WriteEvent(
                usesNtHash
                    ? "Warning: no readable SMB shares were discovered with the supplied NT hash across the requested network targets."
                    : allowNtlmFallback
                    ? "Warning: no readable SMB shares were discovered through Kerberos or NTLM fallback."
                    : "Warning: no readable SMB shares were discovered through strict Kerberos authentication.",
                ConsoleColor.Yellow);
            display.Complete(enumerateOnly ? "Network enumeration complete" : "Network crawl complete");
            return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
        }

        if (usesNtHash && ShouldMarkPtHDiscoveryPartial(discovery))
        {
            display.IncrementErrors();
        }

        display.WriteEvent($"Discovered {discovery.Drives.Count:N0} readable SMB share(s).", ConsoleColor.Cyan);
        foreach (var drive in discovery.Drives)
        {
            var authentication = drive is SmbKerberosDrive smbDrive
                ? smbDrive.AuthenticationProtocol.ToString()
                : "SMB";
            display.WriteDiscoveryRoot("share", drive.WebUrl, "R", authentication);
        }

        if (enumerateOnly)
        {
            display.Complete("Network enumeration complete");
            return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
        }
        display.EndDiscovery();
        var remoteDriveScanner = session.Host.Services.GetRequiredService<RemoteDriveScanner>();
        var checkpointStore = session.Host.Services.GetRequiredService<CliCheckpointStore>();
        var resumeStore = session.Host.Services.GetRequiredService<CliResumeStore>();
        string CheckpointKey(IRemoteDrive drive, string fingerprint)
        {
            var filesystemScope = CliResumeIdentity.CreateFilesystemScope(
                target, drive.WebUrl, fingerprint, scanOptions.EnableBinaryDocuments,
                llmOptions, credential, strictKerberos: !allowNtlmFallback, dnsServer, scanOptions);
            return $"filesystem-smb:{filesystemScope}:{drive.ConnectionId}";
        }
        var matchedRules = await SelectLegacyRulesAsync(run, session, fingerprint => discovery.Drives.Any(drive =>
        {
            var key = CheckpointKey(drive, fingerprint);
            return !string.IsNullOrWhiteSpace(checkpointStore.GetRemoteDriveToken(key)) || resumeStore.HasDurableItems(key);
        }), display, cancellationToken);
        var sources = discovery.Drives.ToDictionary(drive => drive.ConnectionId, drive =>
        {
            var key = CheckpointKey(drive, matchedRules);
            var legacy = new CliSavedSource(key, key);
            return run?.Source(drive.ConnectionId, legacy) ?? legacy;
        });
        if (!fullScan)
        {
            try
            {
                if (!sources.Values.Any(source =>
                    !string.IsNullOrWhiteSpace(checkpointStore.GetRemoteDriveToken(source.Token!))
                    || resumeStore.HasDurableItems(source.Journal)))
                    return FailMissingResume(display, "no saved checkpoint or completed items match these SMB shares");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return FailMissingResume(display, $"could not read saved SMB resume state: {GetErrorMessage(ex)}");
            }
        }
        if (run != null) await run.AttachAsync(display, sources, cancellationToken);
        llmValidator ??= await CliLlmValidationSupport.CreateValidatorAsync(session.Host.Services, llmOptions, display, cancellationToken);
        display.SetTotalDrives(discovery.Drives.Count);
        display.SetPhase("Scanning SMB shares");

        foreach (var drive in discovery.Drives)
        {
            cancellationToken.ThrowIfCancellationRequested();
            display.SetCurrentDrive(drive.Name);
            display.ClearCurrentPath();
            try
            {
                var source = sources[drive.ConnectionId];
                var checkpointKey = source.Token!;
                if (fullScan)
                {
                    checkpointStore.ClearRemoteDriveToken(checkpointKey);
                }
                var deltaToken = fullScan ? null : checkpointStore.GetRemoteDriveToken(checkpointKey);
                await using var resumeSession = resumeStore.OpenSession(source.Journal, resume: !fullScan);
                await ScanRemoteDriveAsync(
                    drive,
                    deltaToken,
                    remoteDriveScanner,
                    checkpointStore,
                    checkpointKey,
                    resumeSession,
                    session,
                    scanOptions,
                    display,
                    llmValidator,
                    llmOptions,
                    diagnostics,
                    cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                display.IncrementErrors();
                if (!RemoteScanExceptionClassifier.IsExpectedForEnumeration(ex))
                    display.WriteEvent($"Warning: failed to scan {drive.Name}: {GetErrorMessage(ex)}", ConsoleColor.Yellow);
                session.Host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("RemoteEnumeration")
                    .LogDebug(ex, "Share scan failed for {DriveName}.", drive.Name);
            }
            finally
            {
                if (drive is IDisposable disposableDrive) disposableDrive.Dispose();
                display.ClearCurrentPath();
                display.MarkDriveCompleted();
            }
        }

        display.Complete(display.ErrorCount > 0 ? "Network crawl incomplete" : "Network crawl complete");
        return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
    }

    internal static bool ShouldFailPtHDiscovery(
        FileSystemScanTarget target,
        SmbKerberosDiscoveryResult discovery) =>
        discovery.Drives.Count == 0 &&
        (target.Mode == FileSystemScanMode.Device || discovery.AuthenticationFailureCount > 0);

    internal static bool ShouldMarkPtHDiscoveryPartial(SmbKerberosDiscoveryResult discovery) =>
        discovery.Drives.Count > 0 && discovery.AuthenticationFailureCount > 0;

    [SupportedOSPlatform("windows")]
    private static async Task<int> RunWindowsDiscoveryScanAsync(
        FileSystemScanTarget target,
        CliWindowsCredential? credential,
        bool enumerateOnly,
        CliScannerSession session,
        CliProgressDisplay display,
        Stratus.Sift.Scanner.Models.ScanOptions scanOptions,
        FileScanner fileScanner,
        StandardFileSystemEnumerator standardEnumerator,
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator,
        CliLlmOptions? llmOptions,
        CliResumeStore resumeStore,
        bool includeBinary,
        bool strictKerberos,
        IPAddress? dnsServer,
        bool fullScan,
        CliScanDiagnostics diagnostics,
        CancellationToken cancellationToken,
        CliSavedScanRun? run)
    {
        var smbDiscovery = session.Host.Services.GetRequiredService<SmbDiscoveryService>();
        WindowsImpersonationSession impersonationSession;
        try
        {
            impersonationSession = WindowsImpersonationSession.Create(credential);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            display.WriteEvent($"Error: failed to initialize Windows impersonation: {GetErrorMessage(ex)}", ConsoleColor.Red);
            display.IncrementErrors();
            display.Complete("Network crawl failed");
            return CliExitCodes.Failed;
        }

        using (impersonationSession)
        {
            var discoveryProgress = display.BeginDiscovery(target.Mode == FileSystemScanMode.Domain);
            if (dnsServer != null)
            {
                display.WriteEvent($"DNS mode: direct queries to {dnsServer}; local DNS and local fallback are disabled.", ConsoleColor.Cyan);
            }

            IReadOnlyList<string> roots;
            try
            {
                roots = target.Mode == FileSystemScanMode.Domain && credential?.IsLocalMachineAccount == true
                    ? await DiscoverDomainRootsWithLocalCredentialAsync(smbDiscovery, impersonationSession, display, dnsServer, cancellationToken, discoveryProgress)
                    : await impersonationSession.RunAsync(() => smbDiscovery.DiscoverRootsAsync(target, credential, dnsServer, cancellationToken, discoveryProgress));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                display.WriteEvent($"Error: failed to discover SMB shares: {GetErrorMessage(ex)}", ConsoleColor.Red);
                display.IncrementErrors();
                display.Complete("Network crawl failed");
                return CliExitCodes.Failed;
            }

            roots = roots
                .Where(root => !IgnoreRuleEvaluator.ShouldPruneDirectory(root, session.IgnoreRules))
                .ToArray();

            if (discoveryProgress.TimedOutServers > 0)
            {
                display.IncrementErrors();
                display.WriteEvent($"Warning: {discoveryProgress.TimedOutServers:N0} server(s) timed out during discovery; results are incomplete.", ConsoleColor.Yellow);
            }

            if (roots.Count == 0)
            {
                if (!fullScan && !enumerateOnly)
                    return FailMissingResume(display, "no discovered SMB share matches saved resume state");
                display.WriteEvent("Warning: no accessible SMB shares were discovered for the requested target.", ConsoleColor.Yellow);
                display.Complete(enumerateOnly ? "Network enumeration complete" : "Network crawl complete");
                return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
            }

            display.WriteEvent($"Discovered {roots.Count:N0} accessible SMB share(s).", ConsoleColor.Cyan);
            foreach (var root in roots)
            {
                if (enumerateOnly)
                {
                    display.WriteDiscoveryRoot("share", root, null);
                }
                else
                {
                    var rootInfo = await impersonationSession.RunAsync(() => Task.FromResult(GetRootDisplayInfo(root, standardEnumerator)));
                    display.WriteDiscoveryRoot("share", root, rootInfo.Exposure, rootInfo.Access);
                }
            }

            if (enumerateOnly)
            {
                display.Complete("Network enumeration complete");
                return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
            }
            display.EndDiscovery();
            string ResumeScope(string root, string fingerprint) => CliResumeIdentity.CreateFilesystemScope(
                target, root, fingerprint, includeBinary, llmOptions, credential,
                strictKerberos, dnsServer, scanOptions);
            var matchedRules = await SelectLegacyRulesAsync(run, session,
                fingerprint => roots.Any(root => resumeStore.HasDurableItems(ResumeScope(root, fingerprint))), display, cancellationToken);
            var sources = roots.ToDictionary(root => root, root =>
            {
                var legacy = new CliSavedSource(ResumeScope(root, matchedRules));
                return run?.Source(root, legacy) ?? legacy;
            });
            if (!fullScan)
            {
                try
                {
                    if (!sources.Values.Any(source => resumeStore.HasDurableItems(source.Journal)))
                        return FailMissingResume(display, "no completed items match these SMB shares");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return FailMissingResume(display, $"could not read saved SMB resume state: {GetErrorMessage(ex)}");
                }
            }
            if (run != null) await run.AttachAsync(display, sources, cancellationToken);
            llmValidator ??= await CliLlmValidationSupport.CreateValidatorAsync(session.Host.Services, llmOptions, display, cancellationToken);
            display.SetTotalDrives(roots.Count);
            display.SetPhase("Scanning SMB shares");

            foreach (var root in roots)
            {
                cancellationToken.ThrowIfCancellationRequested();
                display.SetCurrentDrive(root);
                display.ClearCurrentPath();

                try
                {
                    await using var resumeSession = OpenFilesystemResumeSession(
                        resumeStore,
                        sources[root].Journal,
                        fullScan,
                        display);
                    await impersonationSession.RunAsync(() => ScanFileSystemRootAsync(
                        root,
                        standardEnumerator,
                        fileScanner,
                        session.Plan,
                        scanOptions,
                        display,
                        llmValidator,
                        llmOptions,
                        diagnostics,
                        enumerateOnly: false,
                        resumeSession,
                        cancellationToken));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    display.IncrementErrors();
                    if (!RemoteScanExceptionClassifier.IsExpectedForEnumeration(ex))
                        display.WriteEvent($"Warning: failed to scan {root}: {GetErrorMessage(ex)}", ConsoleColor.Yellow);
                    session.Host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("RemoteEnumeration")
                        .LogDebug(ex, "Share scan failed for {SharePath}.", root);
                }
                finally
                {
                    display.MarkDriveCompleted();
                }
            }

            display.Complete(display.ErrorCount > 0 ? "Network crawl incomplete" : "Network crawl complete");
            return display.ErrorCount > 0 ? CliExitCodes.Partial : CliExitCodes.Success;
        }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IReadOnlyList<string>> DiscoverDomainRootsWithLocalCredentialAsync(
        SmbDiscoveryService smbDiscovery,
        WindowsImpersonationSession impersonationSession,
        CliProgressDisplay display,
        IPAddress? dnsServer,
        CancellationToken cancellationToken,
        CliDiscoveryProgress discoveryProgress)
    {
        display.WriteEvent("Info: using the current Windows identity for AD computer discovery and the supplied local credentials for SMB access.", ConsoleColor.Cyan);
        var hosts = await smbDiscovery.EnumerateDomainHostsForScanAsync(
            credential: null,
            strictKerberos: false,
            dnsServer,
            cancellationToken, discoveryProgress).ConfigureAwait(false);
        return await impersonationSession.RunAsync(() => smbDiscovery.DiscoverRootsForHostsAsync(hosts, dnsServer, cancellationToken, discoveryProgress));
    }

    private static async Task ScanRemoteDriveAsync(
        IRemoteDrive drive,
        string? deltaToken,
        RemoteDriveScanner remoteDriveScanner,
        CliCheckpointStore checkpointStore,
        string checkpointKey,
        CliResumeSession resumeSession,
        CliScannerSession session,
        Stratus.Sift.Scanner.Models.ScanOptions scanOptions,
        CliProgressDisplay display,
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator,
        CliLlmOptions? llmOptions,
        CliScanDiagnostics? diagnostics,
        CancellationToken cancellationToken)
    {
        var scanCompleted = true;
        var finalTokenWritten = false;
        var sourceCheckpointAge = Stopwatch.StartNew();
        await remoteDriveScanner.ScanDriveChangesAsync(
            drive,
            deltaToken,
            session.Optimizer,
            session.PolicyMap,
            session.IgnoreRules,
            scanOptions,
            onIssueFound: async issue =>
            {
                var validatedIssue = await CliLlmValidationSupport.ValidateFindingAsync(llmValidator, issue, llmOptions, display, cancellationToken);
                if (validatedIssue == null)
                {
                    return;
                }

                display.AddFindings(1);
                display.WriteFinding(validatedIssue, string.IsNullOrWhiteSpace(validatedIssue.ResourcePath) ? drive.WebUrl : validatedIssue.ResourcePath);
            },
            onCheckpointToken: async token =>
            {
                if (string.IsNullOrWhiteSpace(token))
                {
                    await display.FlushOutputCheckpointAsync(cancellationToken);
                    checkpointStore.ClearRemoteDriveToken(checkpointKey);
                    await resumeSession.ClearAsync(cancellationToken);
                    sourceCheckpointAge.Restart();
                    return;
                }
                if (sourceCheckpointAge.Elapsed < TimeSpan.FromSeconds(30)) return;
                await display.FlushOutputCheckpointAsync(cancellationToken);
                SetDeltaToken(checkpointStore, checkpointKey, token);
                await resumeSession.ClearAsync(cancellationToken);
                sourceCheckpointAge.Restart();
            },
            onNewDeltaToken: async token =>
            {
                await display.FlushOutputCheckpointAsync(cancellationToken);
                if (string.IsNullOrWhiteSpace(token))
                {
                    checkpointStore.ClearRemoteDriveToken(checkpointKey);
                    return; // Keep target-version records for drives that follow shortcuts.
                }
                SetDeltaToken(checkpointStore, checkpointKey, token);
                finalTokenWritten = !string.IsNullOrWhiteSpace(token);
                await resumeSession.ClearAsync(cancellationToken);
                sourceCheckpointAge.Restart();
            },
            onFilesDiscovered: count =>
            {
                display.AddFilesDiscovered(count);
                if (diagnostics != null)
                {
                    for (var index = 0; index < count; index++) diagnostics.RecordCandidate(directory: false);
                }
            },
            onFilesScanned: display.AddFilesScanned,
            onQueueDepth: diagnostics is null ? null : depth => diagnostics.ObserveQueueDepth(depth),
            onCurrentPath: display.SetCurrentPath,
            ensureScanActive: null,
            cancellationToken: cancellationToken,
            executionOptions: diagnostics is null
                ? null
                : new RemoteDriveScanExecutionOptions(
                    diagnostics.Workers,
                    diagnostics.QueueCapacity,
                    false),
            shouldSkipItem: item => IsRemoteItemCompleted(resumeSession, drive, item),
            onItemProcessed: (item, token) => resumeSession.MarkRemoteCompletedAsync(
                drive.ConnectionId,
                item.ResumeIdentity,
                item.Path,
                item.Size,
                display.FlushOutputCheckpointAsync,
                token,
                item.Version),
            onScanIncomplete: () =>
            {
                if (scanCompleted) display.IncrementErrors();
                scanCompleted = false;
            });

        await resumeSession.CommitAsync(display.FlushOutputCheckpointAsync, cancellationToken);
        if (scanCompleted)
        {
            if (finalTokenWritten)
            {
                await resumeSession.ClearAsync(cancellationToken);
            }
            else
            {
                // Sources without an authoritative final delta token (for example SMB)
                // retain their item journal so a later --resume can skip unchanged content.
                checkpointStore.ClearRemoteDriveToken(checkpointKey);
            }
        }
    }

    private static async Task<string> SelectLegacyRulesAsync(CliSavedScanRun? run, CliScannerSession session,
        Func<string, bool> hasProgress, CliProgressDisplay display, CancellationToken cancellationToken)
    {
        var currentRules = session.RuleFingerprint;
        if (run?.AdoptLegacy != true) return currentRules;
        foreach (var (fingerprint, _) in CliResumeIdentity.GetCompatibleRuleFingerprints(
            string.Empty, null, currentRules, includeLegacyCandidates: true, legacyFingerprints: session.LegacyRuleFingerprints))
        {
            if (!hasProgress(fingerprint)) continue;
            if (!CliResumeIdentity.RulesMatch(fingerprint, currentRules))
                await display.RunInteractivePromptAsync(async () => { await run.ConfirmRulesChangedAsync(cancellationToken); return true; });
            return fingerprint;
        }
        return currentRules;
    }

    private static int FailMissingResume(CliProgressDisplay display, string reason)
    {
        display.WriteEvent($"Error: {reason}. Run without --resume to start a full scan, or use the original target, account, rules, and scan options.", ConsoleColor.Red);
        display.IncrementErrors();
        display.Complete("Resume unavailable");
        return CliExitCodes.Failed;
    }

    internal static bool IsRemoteItemCompleted(CliResumeSession resumeSession, IRemoteDrive drive, IRemoteFile item)
    {
        // Without a server version or file timestamps, these items cannot be proven unchanged.
        if (drive.DriveType is Stratus.Sift.Core.Enums.DatastoreType.SharePoint
            or Stratus.Sift.Core.Enums.DatastoreType.OneDrive
            or Stratus.Sift.Core.Enums.DatastoreType.Teams
            or Stratus.Sift.Core.Enums.DatastoreType.FileSystem
            && string.IsNullOrWhiteSpace(item.Version))
        {
            return false;
        }

        return resumeSession.ContainsRemote(drive.ConnectionId, item.ResumeIdentity, item.Path, item.Size, item.Version);
    }

    private static string GetRemoteCheckpointKey(string connectorScope, IRemoteDrive drive)
        => $"{connectorScope}:{drive.ConnectionId}";

    private static void SetDeltaToken(CliCheckpointStore checkpointStore, string checkpointKey, string token)
    {
        if (!string.IsNullOrWhiteSpace(token))
        {
            checkpointStore.SetRemoteDriveToken(checkpointKey, token);
        }
    }

    private static CliResumeSession OpenFilesystemResumeSession(
        CliResumeStore resumeStore,
        string scope,
        bool fullScan,
        CliProgressDisplay display)
    {
        var resumeSession = resumeStore.OpenSession(scope, resume: !fullScan);
        if (!fullScan && resumeSession.CompletedCount > 0)
        {
            display.WriteEvent(
                $"Resume: {resumeSession.CompletedCount:N0} unchanged item(s) already have durable results and will be skipped.",
                ConsoleColor.Cyan);
        }

        return resumeSession;
    }

    private static async Task ScanFileSystemRootAsync(
        string rootPath,
        StandardFileSystemEnumerator standardEnumerator,
        FileScanner fileScanner,
        ScannerExecutionPlan plan,
        Stratus.Sift.Scanner.Models.ScanOptions scanOptions,
        CliProgressDisplay display,
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator,
        CliLlmOptions? llmOptions,
        CliScanDiagnostics diagnostics,
        bool enumerateOnly,
        CliResumeSession? resumeSession,
        CancellationToken cancellationToken)
    {
        PathFilter? directoryFilter = plan.IgnoreRules.Count == 0
            ? null
            : path => IgnoreRuleEvaluator.ShouldPruneDirectory(path.ToString(), plan.IgnoreRules);

        var channel = Channel.CreateBounded<FileScanCandidate>(new BoundedChannelOptions(diagnostics.QueueCapacity)
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false
        });

        var producer = Task.Run(async () =>
        {
            var enumerationStarted = diagnostics.BeginEnumeration();
            Exception? failure = null;
            try
            {
                var pendingFiles = 0;
                var pendingDirectories = 0;
                var pendingQueueSamples = 0;
                foreach (var entry in standardEnumerator.EnumerateScanCandidates(rootPath, directoryFilter))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!enumerateOnly && resumeSession?.Contains(entry) == true)
                    {
                        continue;
                    }
                    if (entry.IsDirectory) pendingDirectories++;
                    else pendingFiles++;
                    await channel.Writer.WriteAsync(entry, cancellationToken);
                    if (++pendingQueueSamples >= 128)
                    {
                        diagnostics.RecordCandidates(pendingFiles, pendingDirectories);
                        diagnostics.ObserveQueueDepth(channel.Reader.Count);
                        pendingFiles = 0;
                        pendingDirectories = 0;
                        pendingQueueSamples = 0;
                    }
                }

                diagnostics.RecordCandidates(pendingFiles, pendingDirectories);
                diagnostics.ObserveQueueDepth(channel.Reader.Count);
            }
            catch (Exception exception)
            {
                failure = exception;
                throw;
            }
            finally
            {
                diagnostics.CompleteEnumeration(enumerationStarted);
                channel.Writer.TryComplete(failure);
            }
        }, cancellationToken);

        var consumers = Enumerable.Range(0, diagnostics.Workers)
            .Select(_ => ConsumeFileSystemCandidatesAsync(
                channel.Reader,
                fileScanner,
                plan,
                scanOptions,
                display,
                llmValidator,
                llmOptions,
                enumerateOnly,
                resumeSession,
                display.FlushOutputCheckpointAsync,
                cancellationToken))
            .ToArray();

        await Task.WhenAll(consumers.Prepend(producer));
    }

    private static async Task ConsumeFileSystemCandidatesAsync(
        ChannelReader<FileScanCandidate> reader,
        FileScanner fileScanner,
        ScannerExecutionPlan plan,
        Stratus.Sift.Scanner.Models.ScanOptions scanOptions,
        CliProgressDisplay display,
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator,
        CliLlmOptions? llmOptions,
        bool enumerateOnly,
        CliResumeSession? resumeSession,
        Func<CancellationToken, Task> beforeCheckpoint,
        CancellationToken cancellationToken)
    {
        var pendingDiscovered = 0;
        var pendingScanned = 0;
        var lastProgressFlush = Environment.TickCount64;

        try
        {
            await foreach (var entry in reader.ReadAllAsync(cancellationToken))
            {
                if (!entry.IsDirectory)
                {
                    pendingDiscovered++;
                }

                if (!enumerateOnly)
                {
                    var completed = false;
                    try
                    {
                        var scanPath = entry.IsDirectory ? EnsureDirectoryMetadataPath(entry.Path) : entry.Path;
                        var result = await fileScanner.ScanFileWithResultAsync(
                            scanPath,
                            plan,
                            scanOptions,
                            exposure: "Unknown",
                            owner: "Unknown",
                            aclEntries: null,
                            fileSize: entry.Size,
                            ext: Path.GetExtension(entry.Path),
                            name: entry.Name,
                            cancellationToken: cancellationToken);

                        var findings = result.Issues as List<ScanFinding> ?? result.Issues.ToList();
                        var validatedFindings = await ValidateFindingsAsync(findings, llmValidator, llmOptions, display, cancellationToken);
                        foreach (var finding in validatedFindings)
                            finding.LastEditedAtUtc = new DateTimeOffset(DateTime.SpecifyKind(entry.Modified, DateTimeKind.Utc));
                        ReportFindings(display, validatedFindings, entry);
                        completed = result.IsComplete;
                        if (!completed)
                        {
                            display.IncrementErrors();
                            if (result.HasUnexpectedInspectionFailure)
                                display.WriteEvent($"Warning: content extraction or archive inspection was incomplete for {entry.Path}; the item remains pending. {result.IncompleteReason}", ConsoleColor.Yellow);
                        }
                        else if (!entry.IsDirectory) pendingScanned++;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        display.IncrementErrors();
                        display.WriteEvent($"Warning: failed to scan {entry.Path}: {GetErrorMessage(ex)}", ConsoleColor.Yellow);
                    }

                    if (completed && resumeSession != null)
                    {
                        await resumeSession.MarkCompletedAsync(entry, beforeCheckpoint, cancellationToken);
                    }
                }

                var now = Environment.TickCount64;
                if (pendingDiscovered >= 128 || now - lastProgressFlush >= 250)
                {
                    FlushProgress(display, ref pendingDiscovered, ref pendingScanned);
                    lastProgressFlush = now;
                }
            }
        }
        finally
        {
            FlushProgress(display, ref pendingDiscovered, ref pendingScanned);
        }

        if (!enumerateOnly && resumeSession != null)
        {
            await resumeSession.CommitAsync(beforeCheckpoint, cancellationToken);
        }
    }

    private static void FlushProgress(CliProgressDisplay display, ref int discovered, ref int scanned)
    {
        if (discovered > 0) display.AddFilesDiscovered(discovered);
        if (scanned > 0) display.AddFilesScanned(scanned);
        discovered = 0;
        scanned = 0;
    }

    private static void ReportFindings(CliProgressDisplay display, IReadOnlyCollection<ScanFinding> findings, FileScanCandidate entry)
    {
        if (findings.Count == 0)
        {
            return;
        }

        display.AddFindings(findings.Count);
        if (display.Verbose)
        {
            var owner = new StandardFileSystemEnumerator(Microsoft.Extensions.Logging.Abstractions.NullLogger<StandardFileSystemEnumerator>.Instance)
                .GetSingleEntry(entry.Path)?.Owner;
            if (!string.IsNullOrWhiteSpace(owner))
                foreach (var finding in findings) finding.Owner = owner;
        }
        var kind = entry.IsDirectory
            ? (entry.Path.StartsWith(@"\\", StringComparison.Ordinal) && IsUncShareRoot(entry.Path)
                ? CliSnafflerFormatter.CliSnafflerResultKind.Share
                : CliSnafflerFormatter.CliSnafflerResultKind.Directory)
            : CliSnafflerFormatter.CliSnafflerResultKind.File;
        var context = new CliSnafflerFormatter.CliFindingDisplayContext(
            kind,
            entry.IsDirectory ? null : entry.Size,
            entry.Modified,
            "R",
            Comment: null);

        foreach (var finding in findings)
        {
            display.WriteFinding(finding, finding.ResourcePath, context);
        }
    }

    private static Stratus.Sift.Scanner.Models.ScanOptions CreateScanOptions(
        bool includeBinary,
        CliLlmOptions? llmOptions,
        long maxReadBytesPerSecond = 0,
        ScanDiagnostics? diagnostics = null)
    {
        return new Stratus.Sift.Scanner.Models.ScanOptions
        {
            EnableBinaryDocuments = includeBinary,
            EnableZipArchives = true,
            EnableLlmValidation = llmOptions?.Enabled == true,
            OllamaUrl = llmOptions?.OllamaUrl ?? "http://localhost:11434",
            OllamaModel = llmOptions?.OllamaModel ?? string.Empty,
            LlmTimeoutSeconds = llmOptions?.TimeoutSeconds ?? 0,
            LlmThinkingLevel = llmOptions?.ThinkingLevel ?? Stratus.Sift.Core.Enums.LlmThinkingLevel.Off,
            MaxDiskReadBytesPerSecond = maxReadBytesPerSecond,
            Diagnostics = diagnostics
        };
    }

    private static ScanOptions ContentOptionsForScope(CliScannerSession session, bool includeBinary)
    {
        var options = new ScanOptions { EnableBinaryDocuments = includeBinary };
        CliContentOptions.Apply(options, session.Host.Services.GetRequiredService<IConfiguration>());
        return options;
    }

    private static async Task<List<ScanFinding>> ValidateFindingsAsync(
        List<ScanFinding> findings,
        Stratus.Sift.Core.Validation.ILlmClassifierValidator? llmValidator,
        CliLlmOptions? llmOptions,
        CliProgressDisplay display,
        CancellationToken cancellationToken)
    {
        if (llmValidator == null || findings.Count == 0)
        {
            return findings;
        }

        var validated = new List<ScanFinding>(findings.Count);
        foreach (var finding in findings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var accepted = await CliLlmValidationSupport.ValidateFindingAsync(llmValidator, finding, llmOptions, display, cancellationToken);
            if (accepted != null)
            {
                validated.Add(accepted);
            }
        }

        return validated;
    }

    private static string GetErrorMessage(Exception exception)
    {
        for (Exception? current = exception; current != null; current = current.InnerException)
        {
            if (current is HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } tlsError)
            {
                var cause = tlsError.InnerException ?? tlsError;
                var rootCause = cause.GetBaseException();
                var detail = cause == rootCause ? cause.Message : $"{cause.Message} {rootCause.Message}";
                return $"HTTPS TLS handshake failed. {detail} " +
                       "Check the endpoint's TLS settings and that the issuing CA of the server or HTTPS inspection proxy is trusted.";
            }
        }
        return exception.GetBaseException().Message;
    }

    private static RootDisplayInfo GetRootDisplayInfo(string path, StandardFileSystemEnumerator standardEnumerator)
    {
        try
        {
            var rootEntry = standardEnumerator.EnumeratePath(path, includeAcls: true).FirstOrDefault();
            if (string.IsNullOrWhiteSpace(rootEntry.Path))
            {
                return new RootDisplayInfo(null, "R");
            }

            var exposure = string.IsNullOrWhiteSpace(rootEntry.Exposure) || string.Equals(rootEntry.Exposure, "Unknown", StringComparison.OrdinalIgnoreCase)
                ? null
                : rootEntry.Exposure;
            var access = CliAccessSummary.ForReadableRoot(rootEntry.AclEntries);
            return new RootDisplayInfo(exposure, string.IsNullOrWhiteSpace(access) ? "R" : access);
        }
        catch
        {
            return new RootDisplayInfo(null, "R");
        }
    }

    private static string EnsureDirectoryMetadataPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.EndsWith('\\') || path.EndsWith('/'))
        {
            return path;
        }

        return path + Path.DirectorySeparatorChar;
    }

    private static bool IsUncShareRoot(string path)
    {
        if (!path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return false;
        }

        var trimmed = path.TrimEnd('\\', '/');
        var segments = trimmed.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return segments.Length == 2;
    }

    private sealed record RootDisplayInfo(string? Exposure, string Access);
}
