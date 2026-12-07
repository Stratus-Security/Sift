using System.Net;
using System.Globalization;
using System.Text.Json;
using Stratus.Sift.Core;

namespace Stratus.Sift.Cli;

internal sealed record CliSavedSource(string Journal, string? Token = null);

internal sealed record CliSavedScan(
    string Id,
    CliSavedScanSettings Settings,
    string RuleFingerprint,
    string Identity,
    DateTimeOffset UpdatedAtUtc,
    Dictionary<string, CliSavedSource> Sources,
    bool Complete = false,
    bool LegacyReportIncomplete = false,
    int Version = 1,
    string? Label = null,
    int Number = 0)
{
    internal string DisplayId => Number > 0 ? $"{Settings.IdPrefix}-{Number.ToString(CultureInfo.InvariantCulture)}" : Id;
}

internal sealed record CliSavedScanSettings(
    string Type,
    string Target,
    bool Binary,
    string? Rules,
    CliLlmOptions? Llm,
    CliOutputOptions? Output,
    bool ShowBanner,
    bool Insecure,
    Dictionary<string, string>? Config = null,
    string[]? RequiredConfig = null,
    bool Browser = false,
    FileSystemScanMode? Mode = null,
    string[]? Hosts = null,
    CliFilesystemPerformanceOptions? Performance = null,
    bool Kerberos = false,
    string? DnsServer = null,
    string? User = null,
    string? Domain = null,
    bool LocalAccount = false,
    bool UsesNtHash = false,
    string? CredentialVariable = null,
    Dictionary<string, string>? Content = null)
{
    internal string IdPrefix => Type == CommonConstants.ConnectorProviders.Microsoft365 ? "m365" : Type.ToLowerInvariant();

    private static readonly HashSet<string> ReplayableKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "Url", "Email", "CloudId", "Project", "Space", "Jql", "Channel", "WorkspaceUrl", "BrowserChannel",
        "AuthMode", "TenantId", "ClientId", "Cloud", "CertificatePath", "DelegatedScopes", "Scopes", "RedirectUri",
        "DriveId", "DriveIds", "SiteUrl", "SiteUrls", "SharePointUrl", "SharePointRootUrl", "RootSiteUrl",
        "DiscoverTeamsChannels", "DiscoverFollowedLocations", "RequestAdditionalPermissions", "Workloads", "ScanStorage",
        "SharedMailbox", "WorkloadUserId", "WorkloadGroupId", "WorkloadTeamId", "WorkloadChatId", "PlannerPlanId",
        "OneNoteSiteId", "EmbeddedContainerTypeId", "EmbeddedContainerId", "DataverseUrl", "ExcludeWorkloads",
        "IncludePersonalTasks", "MaxWorkloadItems",
        "MaxDocumentMiB", "MaxExtractedCharacters", "EnableOcr", "ScanExternalFiles", "TesseractPath", "OcrLanguage",
        "OcrTimeoutSeconds", "MaxOcrPages", "MaxEmbeddedDocumentDepth", "IncludeDocumentHistory",
    };

    private static readonly Dictionary<string, string> CredentialVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ClientSecret"] = "SIFT_M365_CLIENT_SECRET",
        ["CertificatePassword"] = "SIFT_M365_CERTIFICATE_PASSWORD",
    };

    internal static CliSavedScanSettings ForConnector(string provider, Dictionary<string, string> config, bool browser,
        bool binary, string? rules, CliLlmOptions? llm, CliOutputOptions? output, bool showBanner, bool insecure)
    {
        var effective = new Dictionary<string, string>(config, StringComparer.OrdinalIgnoreCase);
        if (provider == CommonConstants.ConnectorProviders.Atlassian)
        {
            effective.TryAdd("Url", Environment.GetEnvironmentVariable("ATLASSIAN_URL") ?? Environment.GetEnvironmentVariable("JIRA_URL") ?? "");
            effective.TryAdd("Email", Environment.GetEnvironmentVariable("ATLASSIAN_EMAIL") ?? Environment.GetEnvironmentVariable("JIRA_EMAIL") ?? "");
            effective.TryAdd("CloudId", Environment.GetEnvironmentVariable("ATLASSIAN_CLOUD_ID") ?? Environment.GetEnvironmentVariable("JIRA_CLOUD_ID") ?? "");
        }

        var replayable = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var required = new List<string>();
        foreach (var (key, value) in effective.OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (key.Equals("Token", StringComparison.OrdinalIgnoreCase)) continue; // The connectors already read their environment variables.
            if (!ReplayableKeys.Contains(key) || !IsSafeSetting(value))
            {
                required.Add(key);
                continue;
            }
            replayable[key.ToUpperInvariant()] = key.Equals("CertificatePath", StringComparison.OrdinalIgnoreCase)
                ? Path.GetFullPath(value) : value;
        }
        var target = new[] { "Url", "WorkspaceUrl", "SharePointUrl", "SharePointRootUrl", "RootSiteUrl", "SiteUrl", "TenantId", "Channel" }
            .Select(key => replayable.GetValueOrDefault(key)).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
        if (llm is not null && !IsSafeSetting(llm.OllamaUrl))
        {
            required.Add("--ollama-url");
            llm = llm with { OllamaUrl = string.Empty };
        }
        return new(provider, target ?? (provider == CommonConstants.ConnectorProviders.Slack ? "Slack workspace" : provider),
            binary, Absolute(rules), llm, NormalizeOutput(output), showBanner, insecure, replayable, [.. required], browser);
    }

    internal static CliSavedScanSettings ForFilesystem(FileSystemScanTarget target, bool binary, string? rules,
        CliWindowsCredential? credential, CliLlmOptions? llm, CliOutputOptions? output, CliFilesystemPerformanceOptions? performance,
        bool kerberos, IPAddress? dnsServer, bool showBanner, bool insecure, string? credentialVariable)
    {
        var type = target.Mode switch { FileSystemScanMode.Folder => "local", FileSystemScanMode.Domain => "domain", _ => "network" };
        string[]? required = null;
        if (llm is not null && !IsSafeSetting(llm.OllamaUrl))
        {
            required = ["--ollama-url"];
            llm = llm with { OllamaUrl = string.Empty };
        }
        return new(type, target.Mode == FileSystemScanMode.Folder ? Path.GetFullPath(target.Value) : target.Value,
            binary, Absolute(rules), llm, NormalizeOutput(output), showBanner, insecure, RequiredConfig: required, Mode: target.Mode,
            Hosts: target.TargetList?.Hosts.ToArray(), Performance: performance?.DiagnosticsOutputPath is { } p
                ? performance with { DiagnosticsOutputPath = Absolute(p) } : performance,
            Kerberos: kerberos, DnsServer: dnsServer?.ToString(), User: credential?.UserName, Domain: credential?.Domain,
            LocalAccount: credential?.IsLocalMachineAccount == true, UsesNtHash: credential?.UsesNtHash == true,
            CredentialVariable: credentialVariable);
    }

    internal string MatchKey() => JsonSerializer.Serialize(this with { Output = null, ShowBanner = false, Performance = null,
        CredentialVariable = null, Content = null, Llm = Llm is null ? null : Llm with { TimeoutSeconds = 0 } },
        CliJsonContext.Default.CliSavedScanSettings);

    internal Dictionary<string, string> RestoreConnectorConfig()
    {
        var config = new Dictionary<string, string>(Config ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var key in RequiredConfig ?? [])
        {
            if (!CredentialVariables.TryGetValue(key, out var variable))
                throw new InvalidOperationException($"Supply {key} with the original {Type} command and --resume.");
            config[key] = RequireEnvironment(variable);
        }
        return config;
    }

    internal CliWindowsCredential? RestoreFilesystemCredential()
    {
        if (RequiredConfig is { Length: > 0 })
            throw new InvalidOperationException($"Supply {RequiredConfig[0]} with the original {Type} command and --resume.");
        if (User is null) return null;
        return CliWindowsCredential.Create(User, UsesNtHash ? null : RequireEnvironment("SIFT_SMB_PASSWORD"),
            LocalAccount ? null : Domain, LocalAccount, preferDomainAccount: true,
            ntHash: UsesNtHash ? RequireEnvironment(CredentialVariable ?? "SIFT_SMB_NT_HASH") : null);
    }

    private static string RequireEnvironment(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
        ? value : throw new InvalidOperationException($"Set {name} to the original credential and try again.");

    private static string? Absolute(string? path) => string.IsNullOrWhiteSpace(path) ? null : Path.GetFullPath(path);

    private static CliOutputOptions? NormalizeOutput(CliOutputOptions? output) => output is null
        ? null : output with { Path = Absolute(output.Path), Append = false };

    private static bool IsSafeSetting(string value) => value.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).All(part =>
        !Uri.TryCreate(part, UriKind.Absolute, out var uri) || uri.IsFile
        || (string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment)));
}

internal sealed class CliSavedScanRun : IDisposable
{
    private readonly CliCheckpointStore _store;
    private readonly CliResumeStore _journals;
    private readonly bool _acceptRuleChange;
    private readonly bool _acceptIncompleteReport;
    private string? _identity;
    private string? _rules;
    private bool _rulesChanged;
    private FileStream? _lease;
    private CliJsonOutputDocument? _earlierReport;
    private string? _label;

    public CliSavedScanRun(CliCheckpointStore store, CliResumeStore journals, CliSavedScanSettings settings,
        bool fullScan, CliSavedScan? selected, bool acceptRuleChange, bool acceptIncompleteReport)
    {
        _store = store;
        _journals = journals;
        _acceptRuleChange = acceptRuleChange;
        _acceptIncompleteReport = acceptIncompleteReport;
        Settings = settings;
        var scans = store.GetSavedScans();
        if (!fullScan && selected is null)
        {
            var key = settings.MatchKey();
            selected = scans.Where(scan => scan.Settings.MatchKey() == key)
                .OrderByDescending(scan => scan.UpdatedAtUtc).FirstOrDefault();
        }
        Saved = selected;
        AdoptLegacy = !fullScan && selected is null;
        Id = selected?.Id ?? NextId(scans);
    }

    internal CliSavedScanSettings Settings { get; private set; }
    internal CliSavedScan? Saved { get; private set; }
    internal bool AdoptLegacy { get; }
    internal string Id { get; }
    private string DisplayId => Saved?.DisplayId ?? Id;

    internal void SetContentOptions(Dictionary<string, string> content) => Settings = Settings with { Content = content };
    internal void SetLabel(string label) => _label = label;

    public void Dispose() => _lease?.Dispose();

    internal bool HasProgress() => Saved is { } scan && scan.Sources.Values.Any(HasProgress);

    internal bool HasProgress(CliSavedSource source) => (source.Token is { } token
        && !string.IsNullOrWhiteSpace(_store.GetRemoteDriveToken(token))) || _journals.HasDurableItems(source.Journal);

    internal CliSavedSource Source(string sourceId, CliSavedSource legacy)
    {
        var hash = CliResumeIdentity.Hash(sourceId);
        if (AdoptLegacy) return legacy;
        if (Saved?.Sources.TryGetValue(hash, out var existing) == true) return existing;
        var key = $"scan-{Id}:{hash}";
        return new CliSavedSource(key, legacy.Token is null ? null : key);
    }

    internal async Task ValidateAsync(string ruleFingerprint, CancellationToken cancellationToken)
    {
        _rules = ruleFingerprint;
        var reportPath = _journals.GetReportPath(Id);
        var output = Settings.Output?.Path;
        ValidateOutput(output, Saved?.Settings.Output?.Path);
        if (Saved is not { } saved)
        {
            if (AdoptLegacy && output is not null && File.Exists(output) && new FileInfo(output).Length > 0)
            {
                try { _earlierReport = await CliAnalysisRunner.LoadAsync(output, cancellationToken, allowEmptyTextReport: true); }
                catch (InvalidOperationException error)
                {
                    throw new InvalidOperationException($"Could not import earlier findings from '{output}'. Supply the original scan report, or recover progress into a different output path. {error.Message}", error);
                }
            }
            return;
        }
        if (saved.Version != 1) throw new InvalidOperationException($"Scan {DisplayId} uses an unsupported saved scan format. Update Sift and try again.");
        if (!HasProgress()) throw new InvalidOperationException($"Scan {DisplayId} has no saved progress. Its checkpoints may have expired. Start a new scan.");

        AcquireLease(reportPath);
        var latest = _store.GetSavedScans(refresh: true).SingleOrDefault(scan => scan.Id == Id);
        if (latest?.UpdatedAtUtc != saved.UpdatedAtUtc)
            throw new IOException($"Scan {DisplayId} was updated by another process. Run sift resume again.");
        try
        {
            await using var stream = File.OpenRead(reportPath);
            _earlierReport = await JsonSerializer.DeserializeAsync(stream, CliJsonContext.Default.CliJsonOutputDocument, cancellationToken);
            if (_earlierReport?.SchemaVersion != CliStoredOutputVersions.Current)
                throw new JsonException("The saved report format is unsupported.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new IOException($"Could not read earlier findings for scan {DisplayId} at '{reportPath}'. Restore the file or start a new scan. {error.Message}", error);
        }

        if (ruleFingerprint != saved.RuleFingerprint) await ConfirmRulesChangedAsync(cancellationToken);
        if (saved.LegacyReportIncomplete)
        {
            await ConfirmAsync("This legacy scan has no complete record of earlier findings. The report will contain the findings Sift could recover.",
                _acceptIncompleteReport, "--accept-incomplete-report", cancellationToken);
        }
    }

    internal async Task ConfirmRulesChangedAsync(CancellationToken cancellationToken)
    {
        const string message = "The rules changed. Continuing keeps earlier findings and applies the current rules only to work still to be scanned.";
        await ConfirmAsync(message, _acceptRuleChange, "--accept-rule-change", cancellationToken);
        _rulesChanged = true;
    }

    internal void VerifyIdentity(string identity)
    {
        _identity = CliResumeIdentity.Hash(identity);
        if (Saved is { } saved && !string.Equals(saved.Identity, _identity, StringComparison.Ordinal))
            throw new InvalidOperationException($"The credentials for scan {DisplayId} do not match. Use the original account and credentials, or start a new scan.");
    }

    internal async Task AttachAsync(CliProgressDisplay display, IReadOnlyDictionary<string, CliSavedSource> sources,
        CancellationToken cancellationToken)
    {
        var reportPath = _journals.GetReportPath(Id);
        AcquireLease(reportPath);
        var seed = _earlierReport;
        var incomplete = Saved?.LegacyReportIncomplete == true || (AdoptLegacy && seed is null);
        if (AdoptLegacy && seed is null)
        {
            const string message = "Earlier findings are unavailable for this legacy scan. Supply the original report path to recover them.";
            await display.RunInteractivePromptAsync(async () =>
            {
                await ConfirmAsync(message, _acceptIncompleteReport, "--accept-incomplete-report", cancellationToken);
                return true;
            });
            display.WriteEvent("This report starts with findings from the current attempt. Earlier findings could not be recovered.", ConsoleColor.Yellow);
        }
        var allSources = new Dictionary<string, CliSavedSource>(Saved?.Sources ?? []);
        foreach (var (id, source) in sources) allSources[CliResumeIdentity.Hash(id)] = source;
        var updated = new CliSavedScan(Id, Settings, _rules!, _identity!, DateTimeOffset.UtcNow, allSources,
            LegacyReportIncomplete: incomplete, Label: _label ?? Saved?.Label);
        display.AttachSavedOutput(reportPath, Settings.Output, seed, preserveOriginal: AdoptLegacy && seed is not null,
            complete =>
            {
                if (ReferenceEquals(Saved, updated)) _store.SaveScan(updated with { Complete = complete, UpdatedAtUtc = DateTimeOffset.UtcNow });
            });
        await display.FlushOutputCheckpointAsync(cancellationToken);
        Saved = updated = _store.SaveScan(updated);
        display.WriteEvent($"Scan ID: {DisplayId}", ConsoleColor.Cyan);
        if (_rulesChanged)
            display.WriteEvent("Earlier findings were kept. The current rules apply only to remaining work.", ConsoleColor.Yellow);
    }

    private void ValidateOutput(string? destination, string? previous)
    {
        if (destination is null) return;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(destination, _store.FilePath, comparison)
            || string.Equals(destination, _store.FilePath + ".tmp", comparison) || _journals.IsStatePath(destination))
            throw new InvalidOperationException("Choose an output path outside the checkpoint and resume state files.");
        if (Directory.Exists(destination)) throw new IOException($"Output '{destination}' is a directory. Choose a file path.");
        if (Saved is not null && File.Exists(destination) && !string.Equals(destination, previous, comparison))
            throw new IOException($"Output '{destination}' already exists. Choose a new output path.");
        if (Saved is not null || AdoptLegacy)
        {
            var directory = Path.GetDirectoryName(destination)!;
            Directory.CreateDirectory(directory);
            using var probe = new FileStream(Path.Combine(directory, $".sift-{Guid.NewGuid():N}.tmp"), FileMode.CreateNew,
                FileAccess.Write, FileShare.None, bufferSize: 1, FileOptions.DeleteOnClose);
        }
    }

    private void AcquireLease(string reportPath)
    {
        if (_lease != null) return;
        Directory.CreateDirectory(Path.GetDirectoryName(reportPath)!);
        try
        {
            _lease = new FileStream(reportPath + ".lock", FileMode.OpenOrCreate, FileAccess.Write, FileShare.None,
                bufferSize: 1, FileOptions.DeleteOnClose);
        }
        catch (IOException error)
        {
            throw new IOException($"Could not open scan {DisplayId}. It may already be running. {error.Message}", error);
        }
    }

    private static string NextId(IReadOnlyList<CliSavedScan> scans)
    {
        string id;
        do { id = Guid.NewGuid().ToString("N")[..8]; }
        while (scans.Any(scan => scan.Id == id));
        return id;
    }

    internal static async Task ConfirmAsync(string message, bool accepted, string flag, CancellationToken cancellationToken)
    {
        if (accepted) return;
        if (!Console.IsInputRedirected && !Console.IsOutputRedirected)
        {
            Console.Error.Write($"{message} Continue? [y/N] ");
            var answer = await Console.In.ReadLineAsync(cancellationToken);
            if (answer?.Equals("y", StringComparison.OrdinalIgnoreCase) == true || answer?.Equals("yes", StringComparison.OrdinalIgnoreCase) == true)
                return;
        }
        throw new InvalidOperationException($"{message} Use {flag} to continue.");
    }
}
