using System.CommandLine;
using System.CommandLine.Parsing;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Stratus.Sift.Core;
using Stratus.Sift.Core.Enums;

namespace Stratus.Sift.Cli;

internal static class CliCommandFactory
{
    internal static RootCommand BuildRootCommand()
    {
        var rootCommand = new RootCommand("Stratus Sift CLI - Scan local folders, SMB targets, Microsoft 365, Slack, and Atlassian");
        var insecureOption = new Option<bool>("--insecure")
        {
            Recursive = true,
            Description = "Skip server certificate validation for Sift's outbound HTTPS requests and Linux LDAPS domain discovery."
        };
        rootCommand.Add(insecureOption);
        rootCommand.Add(CreateLocalCommand(insecureOption));
        rootCommand.Add(CreateDomainCommand(insecureOption));
        rootCommand.Add(CreateNetworkCommand(insecureOption));
        rootCommand.Add(CreateMicrosoft365Command(insecureOption));
        rootCommand.Add(CreateSlackCommand(insecureOption));
        rootCommand.Add(CreateAtlassianCommand(insecureOption));
        rootCommand.Add(CreateSavedResumeCommand(insecureOption));
        rootCommand.Add(CreateAnalyzeCommand(insecureOption));
        return rootCommand;
    }

    private static Command CreateSavedResumeCommand(Option<bool> insecureOption)
    {
        var id = new Argument<string?>("id") { Arity = ArgumentArity.ZeroOrOne, Description = "Scan ID from sift resume --list, for example atlassian-1." };
        var list = new Option<bool>("--list") { Description = "List saved scans and available progress." };
        var output = new Option<string>("--output") { Description = "Write the full report to a new path." };
        var format = new Option<string>("--output-format") { Description = "Report format: cli or json. Defaults to the saved format." };
        var rules = new Option<string>("--rules") { Description = "Use rules from this directory for the remaining work." };
        var llmTimeout = CreateLlmTimeoutOption("Override the saved Ollama generation timeout in seconds. Use 0 to wait without a deadline.");
        var acceptRules = new Option<bool>("--accept-rule-change") { Description = "Continue with changed rules and keep earlier findings." };
        var acceptIncomplete = new Option<bool>("--accept-incomplete-report") { Description = "Continue a legacy scan when earlier findings could not be recovered." };
        var command = new Command("resume", "Continue a saved scan. Run sift resume --list to see scan IDs.")
        {
            id, list, output, format, rules, llmTimeout, acceptRules, acceptIncomplete
        };
        command.Validators.Add(result =>
        {
            var value = result.GetValue(format);
            if (value != null && !IsValidOutputFormat(value)) result.AddError("--output-format must be cli or json.");
            if (result.GetValue(list) && (result.GetValue(id) != null || result.GetValue(output) != null
                || value != null || result.GetValue(rules) != null || result.GetValue(llmTimeout) != null
                || result.GetValue(acceptRules) || result.GetValue(acceptIncomplete)))
                result.AddError("Use --list by itself to show saved scans.");
        });
        command.SetAction((result, cancellationToken) => ExecuteAsync(async () =>
        {
            using var host = Program.CreateHost();
            var store = host.Services.GetRequiredService<CliCheckpointStore>();
            var journals = host.Services.GetRequiredService<CliResumeStore>();
            var scans = store.GetSavedScans().OrderByDescending(scan => scan.UpdatedAtUtc).ToArray();
            bool HasProgress(CliSavedSource source) => source.Token is { } token && store.GetRemoteDriveToken(token) is { Length: > 0 }
                || journals.HasDurableItems(source.Journal);
            var entries = scans.Select(scan => (Scan: scan, Progress: scan.Sources.Values.Count(HasProgress))).ToArray();
            void PrintList(IEnumerable<(CliSavedScan Scan, int Progress)> rows)
            {
                foreach (var (scan, progress) in rows)
                {
                    var status = progress == 0 ? "no progress" : scan.Complete ? "complete" : "unfinished";
                    var target = (scan.Label ?? scan.Settings.Target).ReplaceLineEndings(" ");
                    Console.WriteLine($"{scan.DisplayId}  {target}  {status}  {progress}/{scan.Sources.Count} sources saved  {scan.UpdatedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm zzz}");
                    if (scan.Settings.Output?.Path is { } path)
                        Console.WriteLine($"{new string(' ', scan.DisplayId.Length + 2)}Output: {path.ReplaceLineEndings(" ")}");
                }
            }
            if (result.GetValue(list))
            {
                if (scans.Length == 0) Console.WriteLine("No saved scans with IDs.");
                PrintList(entries);
                if (store.HasLegacyProgress || journals.HasUnindexedJournals(store.GetIndexedJournalHashes()))
                    Console.WriteLine("Legacy checkpoints may be available. Repeat the original scan command with --resume to register them.");
                return CliExitCodes.Success;
            }

            var requestedId = result.GetValue(id);
            if (requestedId is null)
            {
                var choices = entries.Where(entry => entry.Progress > 0 && !entry.Scan.Complete).ToArray();
                if (choices.Length == 0) choices = entries.Where(entry => entry.Progress > 0).ToArray();
                if (choices.Length == 0)
                    throw new InvalidOperationException("No saved scan has resumable progress. For a legacy checkpoint, repeat the original scan command with --resume. Run sift resume --list to see saved scans.");
                if (choices.Length == 1) requestedId = choices[0].Scan.DisplayId;
                else
                {
                    PrintList(choices);
                    if (Console.IsInputRedirected || Console.IsOutputRedirected)
                        throw new InvalidOperationException("Several scans can be resumed. Run sift resume <id> to select one.");
                    Console.Write("Scan ID to resume (Enter to cancel): ");
                    requestedId = (await Console.In.ReadLineAsync(cancellationToken))?.Trim();
                    if (string.IsNullOrWhiteSpace(requestedId)) return CliExitCodes.Cancelled;
                }
            }
            var saved = scans.FirstOrDefault(scan => scan.DisplayId.Equals(requestedId, StringComparison.OrdinalIgnoreCase)
                || scan.Id.Equals(requestedId, StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidOperationException($"No saved scan has ID '{requestedId}'. Run sift resume --list.");
            var settings = saved.Settings;
            var llmOptions = settings.Llm;
            if (result.GetValue(llmTimeout) is { } timeout)
            {
                if (llmOptions?.Enabled != true)
                    throw new InvalidOperationException("This saved scan does not use Ollama. Remove --llm-timeout-seconds.");
                llmOptions = llmOptions with { TimeoutSeconds = timeout };
            }
            var destination = result.GetValue(output) is { } newPath ? Path.GetFullPath(newPath) : settings.Output?.Path;
            var outputOptions = settings.Output ?? new CliOutputOptions(null, CliOutputFormat.Cli, CliOutputStyle.Default);
            if (result.GetValue(format) is { } newFormat)
            {
                if (destination is null) throw new InvalidOperationException("Supply --output with --output-format.");
                if (result.GetValue(output) is null && outputOptions.Format != Enum.Parse<CliOutputFormat>(newFormat, ignoreCase: true))
                    throw new InvalidOperationException("Supply a new --output path when changing the report format.");
                outputOptions = outputOptions with { Format = Enum.Parse<CliOutputFormat>(newFormat, ignoreCase: true) };
            }
            outputOptions = outputOptions with { Path = destination };
            var rulesPath = result.GetValue(rules) ?? settings.Rules;
            var insecure = result.GetResult(insecureOption) is { Implicit: false } ? result.GetValue(insecureOption) : settings.Insecure;
            var allowRules = result.GetValue(acceptRules);
            var allowIncomplete = result.GetValue(acceptIncomplete);
            if (settings.Mode is { } mode)
            {
                using var credential = settings.RestoreFilesystemCredential();
                var target = new FileSystemScanTarget(mode, settings.Target)
                {
                    TargetList = mode == FileSystemScanMode.TargetsFile ? new NetworkTargetFile(settings.Target, settings.Hosts ?? []) : null
                };
                return await CliScanRunner.RunScanAsync(target, settings.Binary, rulesPath, enumerateOnly: false,
                    credential, llmOptions, outputOptions, settings.Performance, settings.Kerberos,
                    settings.DnsServer is { } dns ? IPAddress.Parse(dns) : null, fullScan: false,
                    cancellationToken, settings.ShowBanner, insecure, trackScan: true, saved, allowRules, allowIncomplete);
            }
            var config = settings.RestoreConnectorConfig();
#if SIFT_NATIVE_AOT
            if (settings.Browser) throw new InvalidOperationException("This Slack scan requires browser authentication. Resume it using a Sift build with browser support.");
            Stratus.Sift.Connectors.Interfaces.IConnector? browserConnector = null;
#else
            await using var browserConnector = settings.Browser ? new SlackBrowserConnector(insecure) : null;
#endif
            return await CliScanRunner.RunConnectorScanAsync(settings.Type, config, settings.Binary, enumerateOnly: false,
                rulesPath, llmOptions, outputOptions, connectorOverride: browserConnector, fullScan: false,
                cancellationToken, settings.ShowBanner, insecure, trackScan: true, savedScan: saved,
                acceptRuleChange: allowRules, acceptIncompleteReport: allowIncomplete, browser: settings.Browser);
        }, cancellationToken));
        return command;
    }

    private static Command CreateAnalyzeCommand(Option<bool> insecureOption)
    {
        var inputOption = new Option<string>("--input")
        {
            Description = "Path to a saved CLI JSON result file produced with --output-format json."
        };
        inputOption.Aliases.Add("-i");
        inputOption.Required = true;

        var outputFormatOption = new Option<string>("--output-format")
        {
            Description = "Output file format when --output is supplied. Supported values: cli, json."
        };
        outputFormatOption.Aliases.Add("-f");
        outputFormatOption.Validators.Add(result =>
        {
            var value = result.GetValue(outputFormatOption);
            if (!string.IsNullOrWhiteSpace(value) && !IsValidOutputFormat(value))
            {
                result.AddError("The --output-format value must be either 'cli' or 'json'.");
            }
        });

        var outputOption = new Option<string>("--output")
        {
            Description = "Write replayed or re-analyzed output to a file."
        };
        outputOption.Aliases.Add("-o");

        var snafflerModeOption = new Option<bool>("--snaffler-mode")
        {
            Description = "Render console and CLI text output in Snaffler's logging style."
        };
        snafflerModeOption.Aliases.Add("--snaffler");
        var verboseOption = new Option<bool>("--verbose") { Description = "Include owner and last edit time in findings." };

        var llmValidateOption = new Option<bool>("--llm-validate")
        {
            Description = "Re-analyze saved findings with a local Ollama model."
        };

        var sensitiveOnlyOption = CreateLegacySensitiveOnlyOption("--sensitive-only");
        var llmFilterOption = CreateLlmFilterOption(sensitiveOnlyOption);

        var ollamaUrlOption = new Option<string>("--ollama-url")
        {
            Description = "Base URL for the Ollama server.",
            DefaultValueFactory = _ => "http://localhost:11434"
        };

        var ollamaModelOption = new Option<string>("--ollama-model")
        {
            Description = "Ollama model for reviewing findings. If omitted, Sift prompts when interactive."
        };

        var llmThinkingLevelOption = CreateLlmThinkingLevelOption();

        var llmTimeoutSecondsOption = CreateLlmTimeoutOption();

        var command = new Command("analyze", "Replay saved JSON findings; optionally filter with local Ollama.\nExample: sift analyze --input findings.json")
        {
            inputOption,
            llmValidateOption,
            sensitiveOnlyOption,
            llmFilterOption,
            ollamaUrlOption,
            ollamaModelOption,
            llmTimeoutSecondsOption,
            llmThinkingLevelOption,
            snafflerModeOption,
            verboseOption,
            outputOption,
            outputFormatOption
        };

        command.SetAction(async (result, cancellationToken) =>
        {
            return await ExecuteAsync(() => CliAnalysisRunner.RunAnalyzeAsync(
                result.GetValue(inputOption)!,
                result.GetValue(sensitiveOnlyOption),
                BuildLlmOptions(result, llmValidateOption, sensitiveOnlyOption, llmFilterOption, ollamaUrlOption, ollamaModelOption,
                    llmTimeoutSecondsOption, llmThinkingLevelOption),
                BuildOutputOptions(result, outputOption, outputFormatOption, snafflerModeOption, verboseOption),
                cancellationToken,
                insecure: result.GetValue(insecureOption)), cancellationToken);
        });

        return command;
    }

    private static Command CreateLocalCommand(Option<bool> insecureOption)
    {
        var pathOption = new Option<string>("--path")
        {
            Description = "Folder path to scan."
        };
        pathOption.Aliases.Add("-p");
        pathOption.Required = true;

        var commonOptions = CreateCommonScanOptions();
        var performanceOptions = CreateFilesystemPerformanceOptions();
        var command = new Command("local", "Scan a local folder.\nExample: sift local --path C:\\Data")
        {
            pathOption,
            commonOptions.Binary,
            commonOptions.EnumOnly,
            commonOptions.LlmValidate,
            commonOptions.LlmSensitiveOnly,
            commonOptions.LlmFilter,
            commonOptions.OllamaUrl,
            commonOptions.OllamaModel,
            commonOptions.LlmTimeoutSeconds,
            commonOptions.LlmThinkingLevel,
            commonOptions.SnafflerMode,
            commonOptions.Verbose,
            commonOptions.NoBanner,
            commonOptions.Rules,
            commonOptions.Output,
            commonOptions.OutputFormat,
            commonOptions.Resume,
            performanceOptions.Threads,
            performanceOptions.MaxReadMiBPerSecond,
            performanceOptions.DiagnosticsOutput
        };

        AddResumeValidator(command, commonOptions.Resume, commonOptions.EnumOnly);

        command.SetAction(async (result, cancellationToken) =>
        {
            var path = result.GetValue(pathOption);
            var binary = result.GetValue(commonOptions.Binary);
            var enumOnly = result.GetValue(commonOptions.EnumOnly);
            var rulesPath = result.GetValue(commonOptions.Rules);
            return await ExecuteAsync(() => CliScanRunner.RunScanAsync(
                new FileSystemScanTarget(FileSystemScanMode.Folder, path!),
                binary,
                rulesPath,
                enumerateOnly: enumOnly,
                llmOptions: BuildLlmOptions(result, commonOptions),
                outputOptions: BuildOutputOptions(result, commonOptions),
                performanceOptions: BuildFilesystemPerformanceOptions(result, performanceOptions),
                fullScan: !result.GetValue(commonOptions.Resume),
                cancellationToken: cancellationToken,
                showBanner: !result.GetValue(commonOptions.NoBanner),
                insecure: result.GetValue(insecureOption), trackScan: true,
                acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report")), cancellationToken);
        });

        return command;
    }

    private static Command CreateDomainCommand(Option<bool> insecureOption)
    {
        var commonOptions = CreateCommonScanOptions();
        var performanceOptions = CreateFilesystemPerformanceOptions();
        var smbTimeoutOption = CreateSmbTimeoutOption();
        var credentialOptions = CreateWindowsCredentialOptions("-d");
        var kerberosOption = CreateKerberosOption();
        var dnsServerOption = CreateDnsServerOption();
        var domainControllerOption = new Option<string>("--domain-controller")
        {
            Description = "Domain controller hostname or IP address to use for LDAP discovery. If omitted, the controller is discovered from the AD domain."
        };
        domainControllerOption.Aliases.Add("--dc");
        domainControllerOption.Aliases.Add("-dc");
        domainControllerOption.Validators.Add(result =>
        {
            var value = result.GetValue(domainControllerOption);
            if (!string.IsNullOrWhiteSpace(value) && !SmbDiscoveryService.IsValidDomainController(value))
            {
                result.AddError("The --domain-controller value must be a hostname or IP address without a scheme, port, or path.");
            }
        });
        var command = new Command("domain", "Discover AD computers and scan accessible SMB shares.\nExample (domain identity): sift domain --output findings.log")
        {
            commonOptions.Binary,
            commonOptions.EnumOnly,
            commonOptions.LlmValidate,
            commonOptions.LlmSensitiveOnly,
            commonOptions.LlmFilter,
            commonOptions.OllamaUrl,
            commonOptions.OllamaModel,
            commonOptions.LlmTimeoutSeconds,
            commonOptions.LlmThinkingLevel,
            commonOptions.SnafflerMode,
            commonOptions.Verbose,
            commonOptions.NoBanner,
            commonOptions.Rules,
            commonOptions.Output,
            commonOptions.OutputFormat,
            commonOptions.Resume,
            credentialOptions.UserName,
            credentialOptions.Password,
            credentialOptions.NtHash,
            credentialOptions.NtHashEnvironment,
            credentialOptions.Domain,
            credentialOptions.Local,
            kerberosOption,
            dnsServerOption,
            domainControllerOption,
            smbTimeoutOption,
            performanceOptions.Threads,
            performanceOptions.MaxReadMiBPerSecond,
            performanceOptions.DiagnosticsOutput
        };
        AddCredentialValidators(command, credentialOptions, supportsNtHash: false);
        AddKerberosValidators(command, credentialOptions, kerberosOption, supportsNtHash: false);
        AddResumeValidator(command, commonOptions.Resume, commonOptions.EnumOnly);
        command.Validators.Add(result =>
        {
            if (!OperatingSystem.IsWindows() && result.GetValue(credentialOptions.Local))
            {
                result.AddError("Domain discovery requires an Active Directory identity; --local is only valid for targeted network scans.");
            }
        });
        command.Validators.Add(result =>
        {
            if (OperatingSystem.IsWindows() &&
                !string.IsNullOrWhiteSpace(result.GetValue(dnsServerOption)) &&
                string.IsNullOrWhiteSpace(result.GetValue(domainControllerOption)))
            {
                result.AddError("--dns-server requires --domain-controller for domain scans so Windows auto-discovery cannot consult local DNS.");
            }
        });

        command.SetAction(async (result, cancellationToken) =>
        {
            var binary = result.GetValue(commonOptions.Binary);
            var enumOnly = result.GetValue(commonOptions.EnumOnly);
            var rulesPath = result.GetValue(commonOptions.Rules);
            using var credential = CliWindowsCredential.Create(
                result.GetValue(credentialOptions.UserName),
                result.GetValue(credentialOptions.Password),
                result.GetValue(credentialOptions.Domain),
                result.GetValue(credentialOptions.Local),
                preferDomainAccount: !result.GetValue(credentialOptions.Local),
                ntHash: ResolveNtHash(result, credentialOptions));

            return await ExecuteAsync(() => CliScanRunner.RunScanAsync(
                new FileSystemScanTarget(
                    FileSystemScanMode.Domain,
                    string.IsNullOrWhiteSpace(result.GetValue(domainControllerOption))
                        ? "current domain"
                        : result.GetValue(domainControllerOption)!.Trim()),
                binary,
                rulesPath,
                enumerateOnly: enumOnly,
                credential,
                BuildLlmOptions(result, commonOptions),
                BuildOutputOptions(result, commonOptions),
                performanceOptions: BuildFilesystemPerformanceOptions(result, performanceOptions, smbTimeoutOption),
                kerberos: result.GetValue(kerberosOption),
                dnsServer: ParseDnsServer(result, dnsServerOption),
                fullScan: !result.GetValue(commonOptions.Resume),
                cancellationToken: cancellationToken,
                showBanner: !result.GetValue(commonOptions.NoBanner),
                insecure: result.GetValue(insecureOption), trackScan: true,
                acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report")), cancellationToken);
        });

        return command;
    }

    private static Command CreateNetworkCommand(Option<bool> insecureOption)
    {
        var subnetOption = new Option<string>("--subnet")
        {
            Description = "Subnet in CIDR notation or a single IPv4 address, for example 10.0.0.0/24 or 10.0.0.10."
        };
        subnetOption.Aliases.Add("-s");

        var deviceOption = new Option<string>("--device")
        {
            Description = "Single device hostname, IP address, or UNC share/folder path. UNC paths scan only that folder and its descendants."
        };
        deviceOption.Aliases.Add("-d");
        deviceOption.Validators.Add(result =>
        {
            var device = result.GetValue(deviceOption);
            if (string.IsNullOrWhiteSpace(device)) return;
            try { SmbDeviceTarget.Parse(device); }
            catch (ArgumentException exception) { result.AddError($"--device: {exception.Message}"); }
        });

        var targetsFileOption = new Option<NetworkTargetFile?>("--targets-file")
        {
            Description = "File with one IP address, hostname, or CIDR per line. Blank lines and #, ;, or // comments are allowed.",
            HelpName = "file",
            Arity = ArgumentArity.ExactlyOne,
            CustomParser = result =>
            {
                if (result.Tokens.Count != 1) { result.AddError("--targets-file requires a file path."); return null; }
                try { return NetworkTargetFile.Load(result.Tokens[0].Value); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                { result.AddError($"--targets-file: {ex.Message}"); return null; }
            }
        };
        targetsFileOption.Aliases.Add("--target-file");
        targetsFileOption.Aliases.Add("-t");

        var commonOptions = CreateCommonScanOptions();
        var performanceOptions = CreateFilesystemPerformanceOptions();
        var smbTimeoutOption = CreateSmbTimeoutOption();
        var credentialOptions = CreateWindowsCredentialOptions("-a");
        var kerberosOption = CreateKerberosOption();
        var dnsServerOption = CreateDnsServerOption();
        var command = new Command("network", "Scan SMB hosts, subnets, or a target file.\nExample: sift network --device SRV01 --output findings.log")
        {
            subnetOption,
            deviceOption,
            targetsFileOption,
            commonOptions.Binary,
            commonOptions.EnumOnly,
            commonOptions.LlmValidate,
            commonOptions.LlmSensitiveOnly,
            commonOptions.LlmFilter,
            commonOptions.OllamaUrl,
            commonOptions.OllamaModel,
            commonOptions.LlmTimeoutSeconds,
            commonOptions.LlmThinkingLevel,
            commonOptions.SnafflerMode,
            commonOptions.Verbose,
            commonOptions.NoBanner,
            commonOptions.Rules,
            commonOptions.Output,
            commonOptions.OutputFormat,
            commonOptions.Resume,
            credentialOptions.UserName,
            credentialOptions.Password,
            credentialOptions.NtHash,
            credentialOptions.NtHashEnvironment,
            credentialOptions.Domain,
            credentialOptions.Local,
            kerberosOption,
            dnsServerOption,
            smbTimeoutOption,
            performanceOptions.Threads,
            performanceOptions.MaxReadMiBPerSecond,
            performanceOptions.DiagnosticsOutput
        };
        AddCredentialValidators(command, credentialOptions, supportsNtHash: true);
        AddKerberosValidators(command, credentialOptions, kerberosOption, supportsNtHash: true);
        AddResumeValidator(command, commonOptions.Resume, commonOptions.EnumOnly);

        command.Validators.Add(result =>
        {
            var hasSubnet = !string.IsNullOrWhiteSpace(result.GetValue(subnetOption));
            var hasDevice = !string.IsNullOrWhiteSpace(result.GetValue(deviceOption));
            var hasTargetsFile = result.GetResult(targetsFileOption) is { Implicit: false };
            if ((hasSubnet ? 1 : 0) + (hasDevice ? 1 : 0) + (hasTargetsFile ? 1 : 0) != 1)
            {
                result.AddError("Specify exactly one of --subnet, --device, or --targets-file.");
            }
        });

        subnetOption.Validators.Add(result =>
        {
            var subnet = result.GetValue(subnetOption);
            if (!string.IsNullOrWhiteSpace(subnet) && !SmbDiscoveryService.IsValidSubnetOrSingleHost(subnet))
            {
                result.AddError("The --subnet value must be an IPv4 CIDR range like 10.0.0.0/24 or a single IPv4 address like 10.0.0.10.");
            }
        });

        command.SetAction(async (result, cancellationToken) =>
        {
            var subnet = result.GetValue(subnetOption);
            var device = result.GetValue(deviceOption);
            var binary = result.GetValue(commonOptions.Binary);
            var enumOnly = result.GetValue(commonOptions.EnumOnly);
            var rulesPath = result.GetValue(commonOptions.Rules);
            using var credential = CliWindowsCredential.Create(
                result.GetValue(credentialOptions.UserName),
                result.GetValue(credentialOptions.Password),
                result.GetValue(credentialOptions.Domain),
                result.GetValue(credentialOptions.Local),
                preferDomainAccount: !result.GetValue(credentialOptions.Local),
                ntHash: ResolveNtHash(result, credentialOptions));
            var target = FileSystemScanTarget.Parse(null, domain: false, subnet, device, result.GetValue(targetsFileOption));
            return await ExecuteAsync(() => CliScanRunner.RunScanAsync(
                target,
                binary,
                rulesPath,
                enumerateOnly: enumOnly,
                credential,
                BuildLlmOptions(result, commonOptions),
                BuildOutputOptions(result, commonOptions),
                performanceOptions: BuildFilesystemPerformanceOptions(result, performanceOptions, smbTimeoutOption),
                kerberos: result.GetValue(kerberosOption),
                dnsServer: ParseDnsServer(result, dnsServerOption),
                fullScan: !result.GetValue(commonOptions.Resume),
                cancellationToken: cancellationToken,
                showBanner: !result.GetValue(commonOptions.NoBanner),
                insecure: result.GetValue(insecureOption), trackScan: true,
                acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report"),
                credentialVariable: result.GetValue(credentialOptions.NtHashEnvironment)), cancellationToken);
        });

        return command;
    }

    private static Command CreateMicrosoft365Command(Option<bool> insecureOption)
    {
        var options = CreateMicrosoft365Options();
        var command = new Command("m365", "Scan accessible Microsoft 365 storage and service workloads.\nExample (SharePoint): sift m365 --sharepoint-url https://contoso.sharepoint.com --config Workloads=storage")
        {
            options.Config,
            options.TenantId,
            options.ClientId,
            options.ClientSecret,
            options.Interactive,
            options.DeviceCode,
            options.RequestAdditionalPermissions,
            options.SiteUrls,
            options.SharePointUrl,
            options.DriveIds,
            options.Binary,
            options.EnumOnly,
            options.LlmValidate,
            options.LlmSensitiveOnly,
            options.LlmFilter,
            options.OllamaUrl,
            options.OllamaModel,
            options.LlmTimeoutSeconds,
            options.LlmThinkingLevel,
            options.SnafflerMode,
            options.Verbose,
            options.NoBanner,
            options.Rules,
            options.Output,
            options.OutputFormat,
            options.Resume
        };
        AddResumeValidator(command, options.Resume, options.EnumOnly);

        command.SetAction(async (result, cancellationToken) =>
        {
            var connectorConfig = CliConnectorConfiguration.BuildConnectorConfig(
                CommonConstants.ConnectorProviders.Microsoft365,
                result.GetValue(options.Config),
                result.GetValue(options.TenantId),
                result.GetValue(options.ClientId),
                result.GetValue(options.ClientSecret),
                result.GetValue(options.Interactive),
                result.GetValue(options.DeviceCode),
                result.GetValue(options.SiteUrls),
                result.GetValue(options.SharePointUrl),
                result.GetValue(options.DriveIds));
            if (result.GetValue(options.RequestAdditionalPermissions))
                connectorConfig["RequestAdditionalPermissions"] = "true";

            return await ExecuteAsync(() => CliScanRunner.RunConnectorScanAsync(
                CommonConstants.ConnectorProviders.Microsoft365,
                connectorConfig,
                result.GetValue(options.Binary),
                result.GetValue(options.EnumOnly),
                result.GetValue(options.Rules),
                BuildLlmOptions(result, options.LlmValidate, options.LlmSensitiveOnly, options.LlmFilter, options.OllamaUrl,
                    options.OllamaModel, options.LlmTimeoutSeconds, options.LlmThinkingLevel),
                BuildOutputOptions(result, options.Output, options.OutputFormat, options.SnafflerMode, options.Verbose),
                fullScan: !result.GetValue(options.Resume),
                cancellationToken: cancellationToken,
                showBanner: !result.GetValue(options.NoBanner),
                insecure: result.GetValue(insecureOption), trackScan: true,
                acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report")), cancellationToken);
        });

        return command;
    }

    private static Command CreateSlackCommand(Option<bool> insecureOption)
    {
        var tokenOption = new Option<string>("--token")
        {
            Description = "Slack bot/user token. Prefer the SLACK_BOT_TOKEN environment variable to avoid shell history."
        };
        tokenOption.Aliases.Add("-t");
        var browserOption = new Option<bool>("--browser")
        {
            Description = "Authenticate in an isolated browser and scan all public channels plus private channels and DMs the user belongs to, without installing an app or joining channels."
        };
        browserOption.Aliases.Add("--browser-login");
        var workspaceUrlOption = new Option<string>("--workspace-url")
        {
            Description = "Optional Slack workspace URL to open for browser authentication, for example https://example.slack.com."
        };
        workspaceUrlOption.Validators.Add(result =>
        {
            var value = result.GetValue(workspaceUrlOption);
            if (!string.IsNullOrWhiteSpace(value)
                && (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
                    || uri.Scheme != Uri.UriSchemeHttps
                    || !(uri.Host.Equals("slack.com", StringComparison.OrdinalIgnoreCase)
                         || uri.Host.EndsWith(".slack.com", StringComparison.OrdinalIgnoreCase))))
            {
                result.AddError("The --workspace-url value must be an HTTPS slack.com URL.");
            }
        });
        var browserChannelOption = new Option<string>("--browser-channel")
        {
            Description = "Installed browser channel for interactive Slack authentication: msedge or chrome.",
            DefaultValueFactory = _ => OperatingSystem.IsWindows() ? "msedge" : "chrome"
        };
        browserChannelOption.Validators.Add(result =>
        {
            var value = result.GetValue(browserChannelOption);
            if (value is not null
                && !value.Equals("msedge", StringComparison.OrdinalIgnoreCase)
                && !value.Equals("chrome", StringComparison.OrdinalIgnoreCase))
            {
                result.AddError("The --browser-channel value must be 'msedge' or 'chrome'.");
            }
        });
        var channelOption = new Option<string[]>("--channel")
        {
            Description = "Channel name or ID to scan. Repeat to select multiple channels; omit to scan all accessible channels, including unjoined public channels in browser mode.",
            AllowMultipleArgumentsPerToken = true
        };
        channelOption.Aliases.Add("-c");
        var fullScanOption = new Option<bool>("--full-scan")
        {
            Description = "Ignore saved Slack checkpoints and rescan all accessible message history so existing findings are reported again. This is the default.",
            DefaultValueFactory = _ => CliScanRunner.DefaultFullScan
        };
        var configOption = new Option<string[]>("--config")
        {
            Description = "Additional connector configuration as Key=Value entries.",
            AllowMultipleArgumentsPerToken = true
        };
        var common = CreateCommonScanOptions();
        var command = new Command("slack", "Scan accessible Slack messages and attachments.\nExample: sift slack --token YOUR_SLACK_TOKEN --output findings.log")
        {
            tokenOption, browserOption, workspaceUrlOption, browserChannelOption, channelOption, fullScanOption, configOption, common.Resume,
            common.Binary, common.EnumOnly, common.LlmValidate, common.LlmSensitiveOnly, common.LlmFilter,
            common.OllamaUrl, common.OllamaModel, common.LlmTimeoutSeconds, common.LlmThinkingLevel, common.SnafflerMode, common.Verbose,
            common.NoBanner, common.Rules, common.Output, common.OutputFormat
        };
        AddResumeValidator(command, common.Resume, common.EnumOnly);
        command.Validators.Add(result =>
        {
#if SIFT_NATIVE_AOT
            if (result.GetValue(browserOption))
            {
                result.AddError("Interactive browser authentication is not included in Native AOT builds. Supply a Slack token instead.");
                return;
            }
#endif
            if (!result.GetValue(browserOption))
            {
                return;
            }

            var config = CliConnectorConfiguration.ParseConnectorConfig(result.GetValue(configOption));
            if (!string.IsNullOrWhiteSpace(result.GetValue(tokenOption)) || config.ContainsKey("Token"))
            {
                result.AddError("Use either --browser or a Slack token, not both.");
            }
        });

        command.SetAction(async (result, cancellationToken) =>
        {
            return await ExecuteAsync(async () =>
            {
                var config = CliConnectorConfiguration.ParseConnectorConfig(result.GetValue(configOption));
                AddConnectorValues(config, "Channel", result.GetValue(channelOption));
                var insecure = result.GetValue(insecureOption);
                if (result.GetValue(browserOption))
                {
#if SIFT_NATIVE_AOT
                    throw new PlatformNotSupportedException("Interactive browser authentication is not included in Native AOT builds. Supply a Slack token instead.");
#else
                    SetConnectorValue(config, "BrowserChannel", result.GetValue(browserChannelOption));
                    SetConnectorValue(config, "WorkspaceUrl", result.GetValue(workspaceUrlOption));
                    await using var browserConnector = new SlackBrowserConnector(insecure);
                    return await CliScanRunner.RunConnectorScanAsync(
                        CommonConstants.ConnectorProviders.Slack,
                        config,
                        result.GetValue(common.Binary),
                        result.GetValue(common.EnumOnly),
                        result.GetValue(common.Rules),
                        BuildLlmOptions(result, common),
                        BuildOutputOptions(result, common),
                        connectorOverride: browserConnector,
                        fullScan: result.GetValue(fullScanOption) && !result.GetValue(common.Resume),
                        cancellationToken: cancellationToken,
                        showBanner: !result.GetValue(common.NoBanner),
                        insecure: insecure, trackScan: true,
                        acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                        acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report"), browser: true);
#endif
                }

                SetConnectorValue(config, "Token", result.GetValue(tokenOption));
                return await CliScanRunner.RunConnectorScanAsync(
                    CommonConstants.ConnectorProviders.Slack,
                    config,
                    result.GetValue(common.Binary),
                    result.GetValue(common.EnumOnly),
                    result.GetValue(common.Rules),
                    BuildLlmOptions(result, common),
                    BuildOutputOptions(result, common),
                    fullScan: result.GetValue(fullScanOption) && !result.GetValue(common.Resume),
                    cancellationToken: cancellationToken,
                    showBanner: !result.GetValue(common.NoBanner),
                    insecure: insecure, trackScan: true,
                    acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                    acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report"));
            }, cancellationToken);
        });

        return command;
    }

    private static Command CreateAtlassianCommand(Option<bool> insecureOption)
    {
        var urlOption = new Option<string>("--url")
        {
            Description = "Atlassian Cloud site URL, for example https://example.atlassian.net. Alternatively set ATLASSIAN_URL."
        };
        var emailOption = new Option<string>("--email")
        {
            Description = "Atlassian account email for API-token authentication. Alternatively set ATLASSIAN_EMAIL."
        };
        var cloudIdOption = new Option<string>("--cloud-id")
        {
            Description = "Cloud ID for OAuth bearer tokens only; auto-discovered if omitted. Or set ATLASSIAN_CLOUD_ID."
        };
        var tokenOption = new Option<string>("--token")
        {
            Description = "Unscoped API token with --email, or OAuth bearer token without it. Prefer ATLASSIAN_API_TOKEN to avoid shell history."
        };
        tokenOption.Aliases.Add("-t");
        var projectOption = new Option<string[]>("--project")
        {
            Description = "Jira project key or ID (repeatable); omit for all accessible projects. Does not filter Confluence.",
            AllowMultipleArgumentsPerToken = true
        };
        projectOption.Aliases.Add("-p");
        var spaceOption = new Option<string[]>("--space")
        {
            Description = "Confluence space key or ID (repeatable); omit for all accessible spaces. Does not filter Jira.",
            AllowMultipleArgumentsPerToken = true
        };
        spaceOption.Aliases.Add("-s");
        var jqlOption = new Option<string>("--jql")
        {
            Description = "Additional JQL filter applied within each selected project."
        };
        var fullScanOption = new Option<bool>("--full-scan")
        {
            Description = "Ignore saved Atlassian checkpoints and rescan all accessible Jira and Confluence content. This is the default.",
            DefaultValueFactory = _ => CliScanRunner.DefaultFullScan
        };
        var configOption = new Option<string[]>("--config")
        {
            Description = "Additional connector configuration as Key=Value entries.",
            AllowMultipleArgumentsPerToken = true
        };
        var common = CreateCommonScanOptions();
        var command = new Command("atlassian", "Scan accessible Jira and Confluence content.\nExample: sift atlassian --url https://example.atlassian.net --email YOUR_EMAIL --token YOUR_API_TOKEN")
        {
            urlOption, emailOption, cloudIdOption, tokenOption, projectOption, spaceOption, jqlOption,
            fullScanOption, common.Resume, configOption,
            common.Binary, common.EnumOnly, common.LlmValidate, common.LlmSensitiveOnly, common.LlmFilter,
            common.OllamaUrl, common.OllamaModel, common.LlmTimeoutSeconds, common.LlmThinkingLevel, common.SnafflerMode, common.Verbose,
            common.NoBanner, common.Rules, common.Output, common.OutputFormat
        };
        AddResumeValidator(command, common.Resume, common.EnumOnly);
        command.SetAction(async (result, cancellationToken) =>
        {
            var config = CliConnectorConfiguration.ParseConnectorConfig(result.GetValue(configOption));
            SetConnectorValue(config, "Url", result.GetValue(urlOption));
            SetConnectorValue(config, "Email", result.GetValue(emailOption));
            SetConnectorValue(config, "CloudId", result.GetValue(cloudIdOption));
            SetConnectorValue(config, "Token", result.GetValue(tokenOption));
            SetConnectorValue(config, "Jql", result.GetValue(jqlOption));
            AddConnectorValues(config, "Project", result.GetValue(projectOption));
            AddConnectorValues(config, "Space", result.GetValue(spaceOption));
            return await ExecuteAsync(() => CliScanRunner.RunConnectorScanAsync(
                CommonConstants.ConnectorProviders.Atlassian,
                config,
                result.GetValue(common.Binary),
                result.GetValue(common.EnumOnly),
                result.GetValue(common.Rules),
                BuildLlmOptions(result, common),
                BuildOutputOptions(result, common),
                fullScan: result.GetValue(fullScanOption) && !result.GetValue(common.Resume),
                cancellationToken: cancellationToken,
                showBanner: !result.GetValue(common.NoBanner),
                insecure: result.GetValue(insecureOption), trackScan: true,
                acceptRuleChange: result.GetValue<bool>("--accept-rule-change"),
                acceptIncompleteReport: result.GetValue<bool>("--accept-incomplete-report")), cancellationToken);
        });

        return command;
    }

    private static async Task<int> ExecuteAsync(Func<Task<int>> action, CancellationToken cancellationToken)
    {
        try
        {
            return await action();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Console.Error.WriteLine("Scan cancelled.");
            return CliExitCodes.Cancelled;
        }
        catch (Exception exception) when (exception is CliRuleLoadException or IOException or UnauthorizedAccessException
            or InvalidOperationException or ArgumentException or System.Text.Json.JsonException)
        {
            Console.Error.WriteLine($"Error: {exception.Message}");
            return CliExitCodes.Failed;
        }
    }

    private static void SetConnectorValue(IDictionary<string, string> config, string key, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            config[key] = value;
        }
    }

    private static void AddConnectorValues(IDictionary<string, string> config, string key, IEnumerable<string>? values)
    {
        foreach (var value in values ?? [])
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            config[key] = config.TryGetValue(key, out var existing)
                ? string.Concat(existing, Environment.NewLine, value)
                : value;
        }
    }

    private static Option<bool> CreateLegacySensitiveOnlyOption(string name, Option<bool>? llmValidate = null)
    {
        // Keep legacy scripts and scan commands able to select the same checkpoint settings.
        var option = new Option<bool>(name) { Hidden = true };
        if (llmValidate is not null)
        {
            option.Validators.Add(result =>
            {
                if (result.GetValue(option) && !result.GetValue(llmValidate))
                    result.AddError($"The {name} option requires --llm-validate.");
            });
        }
        return option;
    }

    private static Option<string> CreateLlmFilterOption(Option<bool> legacySensitiveOnly, Option<bool>? enumOnly = null)
    {
        var option = new Option<string>("--llm-filter")
        {
            Description = "Use Ollama to keep findings that meet your criteria. Example: 'Keep payroll records with bank details.'",
            HelpName = "criteria"
        };
        option.Validators.Add(result =>
        {
            if (string.IsNullOrWhiteSpace(result.GetValue(option)))
                result.AddError("Provide criteria for --llm-filter.");
            else if (result.GetValue(legacySensitiveOnly))
                result.AddError($"Remove {legacySensitiveOnly.Name} when using --llm-filter.");
            else if (enumOnly is not null && result.GetValue(enumOnly))
                result.AddError("--llm-filter requires a scan that produces findings. Remove --enum-only.");
        });
        return option;
    }

    private static Option<int?> CreateLlmTimeoutOption(string description = "Optional timeout in seconds for each Ollama generation request. Default: 0 (no deadline).")
    {
        var option = new Option<int?>("--llm-timeout-seconds") { Description = description };
        option.Validators.Add(result =>
        {
            if (result.GetValue(option) is < 0)
                result.AddError("--llm-timeout-seconds must be zero or greater.");
        });
        return option;
    }

    private static Option<LlmThinkingLevel> CreateLlmThinkingLevelOption()
    {
        var option = new Option<LlmThinkingLevel>("--llm-think")
        {
            Description = "Ollama thinking: off, on, low, medium, high, or xhigh. Named levels require model support.",
            HelpName = "off|on|low|medium|high|xhigh",
            DefaultValueFactory = _ => LlmThinkingLevel.Off
        };
        option.Validators.Add(result =>
        {
            if (result.Tokens.Count == 1 && !Enum.GetNames<LlmThinkingLevel>().Contains(result.Tokens[0].Value, StringComparer.OrdinalIgnoreCase))
            {
                result.AddError("The --llm-think value must be off, on, low, medium, high, or xhigh.");
            }
        });
        return option;
    }

    private static CommonScanOptions CreateCommonScanOptions()
    {
        var outputFormatOption = new Option<string>("--output-format")
        {
            Description = "Output file format. Supported values: cli, json."
        };
        outputFormatOption.Aliases.Add("-f");
        outputFormatOption.Validators.Add(result =>
        {
            var value = result.GetValue(outputFormatOption);
            if (!string.IsNullOrWhiteSpace(value) && !IsValidOutputFormat(value))
            {
                result.AddError("The --output-format value must be either 'cli' or 'json'.");
            }
        });

        var binaryOption = new Option<bool>("--binary")
        {
            Description = "Include binary files in scan."
        };
        binaryOption.Aliases.Add("-b");

        var enumOnlyOption = new Option<bool>("--enum-only")
        {
            Description = "Enumerate discovered drives, shares, or roots and exit without scanning file content."
        };
        enumOnlyOption.Aliases.Add("-e");

        var llmValidateOption = new Option<bool>("--llm-validate")
        {
            Description = "Validate content and metadata findings with a local Ollama model."
        };

        var llmSensitiveOnlyOption = CreateLegacySensitiveOnlyOption("--llm-sensitive-only", llmValidateOption);
        var llmFilterOption = CreateLlmFilterOption(llmSensitiveOnlyOption, enumOnlyOption);

        var ollamaUrlOption = new Option<string>("--ollama-url")
        {
            Description = "Base URL for the Ollama server.",
            DefaultValueFactory = _ => "http://localhost:11434"
        };

        var ollamaModelOption = new Option<string>("--ollama-model")
        {
            Description = "Ollama model for reviewing findings. If omitted, Sift prompts when interactive."
        };

        var llmThinkingLevelOption = CreateLlmThinkingLevelOption();

        var llmTimeoutSecondsOption = CreateLlmTimeoutOption();

        var snafflerModeOption = new Option<bool>("--snaffler-mode")
        {
            Description = "Render console and CLI text output in Snaffler's logging style."
        };
        snafflerModeOption.Aliases.Add("--snaffler");
        var verboseOption = new Option<bool>("--verbose") { Description = "Include owner and last edit time in findings." };

        var noBannerOption = new Option<bool>("--no-banner")
        {
            Description = "Hide the Sift banner in console output."
        };

        var rulesOption = new Option<string>("--rules")
        {
            Description = "Path to a folder containing sifting rules (JSON). If not provided, bundled defaults are used."
        };
        rulesOption.Aliases.Add("-r");

        var outputOption = new Option<string>("--output")
        {
            Description = "Write scan output to a file. Resumed scans append; new scans replace it."
        };
        outputOption.Aliases.Add("-o");

        var resumeOption = CreateResumeOption();

        return new CommonScanOptions(
            binaryOption,
            enumOnlyOption,
            llmValidateOption,
            llmSensitiveOnlyOption,
            llmFilterOption,
            ollamaUrlOption,
            ollamaModelOption,
            llmTimeoutSecondsOption,
            llmThinkingLevelOption,
            snafflerModeOption,
            verboseOption,
            noBannerOption,
            rulesOption,
            outputOption,
            outputFormatOption,
            resumeOption);
    }

    private static WindowsCredentialOptions CreateWindowsCredentialOptions(string domainShortAlias)
    {
        var userNameOption = new Option<string>("--username")
        {
            Description = "Windows username for SMB/LDAP impersonation. Accepts user, domain\\user, or user@domain."
        };
        userNameOption.Aliases.Add("-u");

        var passwordOption = new Option<string>("--password")
        {
            Description = "Windows password for SMB/LDAP impersonation."
        };
        passwordOption.Aliases.Add("-p");

        var ntHashOption = new Option<string>("--nt-hash")
        {
            Description = "NT hash for NTLMv2 SMB authentication: NTHASH, :NTHASH, LMHASH:NTHASH, or a pwdump record. Command-line values may be retained in shell history or process listings."
        };
        ntHashOption.Aliases.Add("-H");

        var ntHashEnvironmentOption = new Option<string>("--nt-hash-env")
        {
            Description = "Read the NT hash from the named environment variable instead of exposing it as a command-line value."
        };

        var domainOption = new Option<string>("--domain")
        {
            Description = "Windows/AD domain for impersonation when --username is not already qualified."
        };
        domainOption.Aliases.Add(domainShortAlias);

        var localOption = new Option<bool>("--local")
        {
            Description = "Use the local machine account namespace instead of a domain account."
        };
        localOption.Aliases.Add("-l");

        return new WindowsCredentialOptions(
            userNameOption,
            passwordOption,
            ntHashOption,
            ntHashEnvironmentOption,
            domainOption,
            localOption);
    }

    private static FilesystemPerformanceOptions CreateFilesystemPerformanceOptions()
    {
        var threads = new Option<int>("--threads")
        {
            Description = "Filesystem scan workers. Use 0 to select automatically.",
            DefaultValueFactory = _ => 0
        };
        threads.Validators.Add(result =>
        {
            var value = result.GetValue(threads);
            if (value is < 0 or > 256)
            {
                result.AddError("The --threads value must be between 0 and 256.");
            }
        });

        var maxReadMiBPerSecond = new Option<long>("--max-read-mib-per-second")
        {
            Description = "Maximum aggregate filesystem read rate in MiB/s. Use 0 for unlimited.",
            DefaultValueFactory = _ => 0
        };
        maxReadMiBPerSecond.Validators.Add(result =>
        {
            if (result.GetValue(maxReadMiBPerSecond) < 0)
            {
                result.AddError("The --max-read-mib-per-second value cannot be negative.");
            }
        });

        var diagnosticsOutput = new Option<string>("--diagnostics-output")
        {
            Description = "Write scan performance diagnostics to a JSON file."
        };

        return new FilesystemPerformanceOptions(threads, maxReadMiBPerSecond, diagnosticsOutput);
    }

    private static CliFilesystemPerformanceOptions BuildFilesystemPerformanceOptions(
        ParseResult result,
        FilesystemPerformanceOptions options,
        Option<int>? smbTimeoutOption = null)
    {
        var readMiB = result.GetValue(options.MaxReadMiBPerSecond);
        long readBytes;
        try
        {
            readBytes = checked(readMiB * 1024L * 1024L);
        }
        catch (OverflowException)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                "The filesystem read-rate limit is too large.");
        }

        return new CliFilesystemPerformanceOptions(
            result.GetValue(options.Threads),
            readBytes,
            result.GetValue(options.DiagnosticsOutput),
            smbTimeoutOption == null ? SmbKerberosService.DefaultOperationTimeoutSeconds : result.GetValue(smbTimeoutOption));
    }

    private static Option<int> CreateSmbTimeoutOption()
    {
        var option = new Option<int>("--smb-timeout")
        {
            Description = "Maximum time for an SMB operation: 20s, 2m, 1h, or bare seconds (1-3600). Failed work remains pending for resume; transient file opens may retry.",
            HelpName = "duration",
            Arity = ArgumentArity.ExactlyOne,
            DefaultValueFactory = _ => SmbKerberosService.DefaultOperationTimeoutSeconds,
            CustomParser = result =>
            {
                if (result.Tokens.Count == 1)
                {
                    var value = result.Tokens[0].Value.Trim();
                    var multiplier = 1;
                    if (value.EndsWith("s", StringComparison.OrdinalIgnoreCase)) value = value[..^1];
                    else if (value.EndsWith("m", StringComparison.OrdinalIgnoreCase)) { value = value[..^1]; multiplier = 60; }
                    else if (value.EndsWith("h", StringComparison.OrdinalIgnoreCase)) { value = value[..^1]; multiplier = 3600; }
                    if (int.TryParse(value, System.Globalization.NumberStyles.Integer,
                        System.Globalization.CultureInfo.InvariantCulture, out var amount)
                        && amount > 0 && amount <= 3600 / multiplier)
                        return amount * multiplier;
                }
                result.AddError("The --smb-timeout value must be between 1s and 1h. Use whole seconds, minutes or hours, for example 20s, 2m, 1h, or 20.");
                return 0;
            }
        };
        option.Aliases.Add("--smb-timeout-seconds");
        return option;
    }

    private static Option<bool> CreateKerberosOption()
    {
        var option = new Option<bool>("--kerberos")
        {
            Description = "Require Kerberos for LDAP and SMB authentication and reject the default per-host NTLM fallback. DNS hostnames are retained for service principals even when --dns-server supplies the connection address."
        };
        option.Aliases.Add("-k");
        return option;
    }

    private static Option<string> CreateDnsServerOption()
    {
        var option = new Option<string>("--dns-server")
        {
            Description = "DNS server IPv4 or IPv6 address for direct A, AAAA, PTR, and AD SRV queries. When supplied, local DNS is not consulted or used as fallback."
        };
        option.Validators.Add(result =>
        {
            var value = result.GetValue(option);
            if (!string.IsNullOrWhiteSpace(value) && !CliDnsResolver.IsValidServer(value))
            {
                result.AddError("The --dns-server value must be an IPv4 or IPv6 address without a hostname, scheme, port, or path.");
            }
        });
        return option;
    }

    private static IPAddress? ParseDnsServer(ParseResult result, Option<string> option)
    {
        var value = result.GetValue(option);
        return string.IsNullOrWhiteSpace(value) ? null : IPAddress.Parse(value.Trim());
    }

    private static Option<bool> CreateResumeOption()
    {
        var option = new Option<bool>("--resume")
        {
            Description = "Continue matching saved progress with the same target, credentials, rules, and scan settings. Fails if nothing matches."
        };
        return option;
    }

    private static void AddResumeValidator(Command command, Option<bool> resumeOption, Option<bool> enumerateOnlyOption)
    {
        var acceptRules = new Option<bool>("--accept-rule-change") { Description = "Allow --resume to continue after the rules changed." };
        var acceptReport = new Option<bool>("--accept-incomplete-report") { Description = "Allow --resume when earlier legacy findings are unavailable." };
        command.Add(acceptRules);
        command.Add(acceptReport);
        command.Validators.Add(result =>
        {
            if (result.GetValue(resumeOption) && result.GetValue(enumerateOnlyOption))
            {
                result.AddError("--resume cannot be combined with --enum-only because enumeration does not process or checkpoint content.");
            }
            if (!result.GetValue(resumeOption) && (result.GetValue(acceptRules) || result.GetValue(acceptReport)))
                result.AddError("The resume acceptance flags require --resume.");
        });
    }

    private static void AddKerberosValidators(
        Command command,
        WindowsCredentialOptions credentialOptions,
        Option<bool> kerberosOption,
        bool supportsNtHash)
    {
        command.Validators.Add(result =>
        {
            if (!result.GetValue(kerberosOption))
            {
                return;
            }

            var ntHash = result.GetValue(credentialOptions.NtHash);
            var ntHashEnvironment = result.GetValue(credentialOptions.NtHashEnvironment);
            if (!string.IsNullOrWhiteSpace(ntHash) || !string.IsNullOrWhiteSpace(ntHashEnvironment))
            {
                if (!string.IsNullOrWhiteSpace(ntHash) && !string.IsNullOrWhiteSpace(ntHashEnvironment))
                {
                    return;
                }

                var resolvedNtHash = string.IsNullOrWhiteSpace(ntHashEnvironment)
                    ? ntHash
                    : Environment.GetEnvironmentVariable(ntHashEnvironment.Trim());
                if (supportsNtHash &&
                    CliWindowsCredential.IsValidNtHash(resolvedNtHash?.Trim()) &&
                    string.IsNullOrWhiteSpace(result.GetValue(credentialOptions.Password)))
                {
                    result.AddError("--kerberos cannot be combined with --nt-hash because pass-the-hash uses NTLMv2.");
                }

                return;
            }

            if (result.GetValue(credentialOptions.Local))
            {
                result.AddError("--kerberos cannot be combined with --local because Kerberos requires an Active Directory account.");
            }
        });
    }

    private static void AddCredentialValidators(
        Command command,
        WindowsCredentialOptions credentialOptions,
        bool supportsNtHash)
    {
        command.Validators.Add(result =>
        {
            var username = result.GetValue(credentialOptions.UserName);
            var password = result.GetValue(credentialOptions.Password);
            var ntHash = result.GetValue(credentialOptions.NtHash);
            var ntHashEnvironment = result.GetValue(credentialOptions.NtHashEnvironment);
            var domain = result.GetValue(credentialOptions.Domain);
            var useLocal = result.GetValue(credentialOptions.Local);

            var hasUsername = !string.IsNullOrWhiteSpace(username);
            var hasPassword = !string.IsNullOrWhiteSpace(password);
            var hasDirectNtHash = !string.IsNullOrWhiteSpace(ntHash);
            var hasNtHashEnvironment = !string.IsNullOrWhiteSpace(ntHashEnvironment);
            var hasNtHash = hasDirectNtHash || hasNtHashEnvironment;
            var hasDomain = !string.IsNullOrWhiteSpace(domain);
            var hasSecret = hasPassword || hasNtHash;

            if (hasNtHash && !supportsNtHash)
            {
                result.AddError("--nt-hash is supported by targeted network host and subnet scans. Domain-wide discovery uses LDAP and requires a password, Kerberos ticket, or the current Windows identity.");
                return;
            }

            if (hasDirectNtHash && hasNtHashEnvironment)
            {
                result.AddError("Use either --nt-hash or --nt-hash-env, not both.");
                return;
            }

            var resolvedNtHash = hasNtHashEnvironment
                ? Environment.GetEnvironmentVariable(ntHashEnvironment!.Trim())
                : ntHash;
            if (hasNtHashEnvironment && string.IsNullOrWhiteSpace(resolvedNtHash))
            {
                result.AddError($"The environment variable '{ntHashEnvironment!.Trim()}' is not set or is empty.");
                return;
            }

            if (hasNtHash && !CliWindowsCredential.IsValidNtHash(resolvedNtHash!.Trim()))
            {
                result.AddError(CliWindowsCredential.NtHashFormatError);
                return;
            }

            if (hasPassword && hasNtHash)
            {
                result.AddError("Use either --password or --nt-hash, not both.");
                return;
            }

            if (hasUsername != hasSecret)
            {
                result.AddError("Specify --username with exactly one of --password or --nt-hash when supplying SMB credentials.");
            }

            if (hasDomain && (!hasUsername || !hasSecret))
            {
                result.AddError("--domain requires --username and either --password or --nt-hash.");
            }

            if (useLocal && (!hasUsername || !hasSecret))
            {
                result.AddError("--local requires --username and either --password or --nt-hash.");
            }

            if (useLocal && hasDomain)
            {
                result.AddError("Use either --domain or --local, not both.");
            }

            if (hasDomain && hasUsername &&
                (username!.Contains('\\', StringComparison.Ordinal) || username.Contains('@', StringComparison.Ordinal)))
            {
                result.AddError("Use either a qualified --username or --domain, not both.");
            }

            if (useLocal && hasUsername &&
                (username!.Contains('\\', StringComparison.Ordinal) || username.Contains('@', StringComparison.Ordinal)))
            {
                result.AddError("Use either a qualified --username or --local, not both.");
            }

            if (hasNtHash && hasUsername && !useLocal && !hasDomain &&
                !username!.Contains('\\', StringComparison.Ordinal) && !username.Contains('@', StringComparison.Ordinal))
            {
                result.AddError("--nt-hash requires --domain, a qualified --username, or --local so the NTLM identity is unambiguous.");
            }
        });
    }

    private static string? ResolveNtHash(ParseResult result, WindowsCredentialOptions credentialOptions)
    {
        var environmentVariable = result.GetValue(credentialOptions.NtHashEnvironment);
        return string.IsNullOrWhiteSpace(environmentVariable)
            ? result.GetValue(credentialOptions.NtHash)
            : Environment.GetEnvironmentVariable(environmentVariable.Trim());
    }

    private static Microsoft365CommandOptions CreateMicrosoft365Options()
    {
        var outputFormatOption = new Option<string>("--output-format")
        {
            Description = "Output file format. Supported values: cli, json."
        };
        outputFormatOption.Aliases.Add("-f");
        outputFormatOption.Validators.Add(result =>
        {
            var value = result.GetValue(outputFormatOption);
            if (!string.IsNullOrWhiteSpace(value) && !IsValidOutputFormat(value))
            {
                result.AddError("The --output-format value must be either 'cli' or 'json'.");
            }
        });

        var configOption = new Option<string[]>("--config")
        {
            Description = "Configuration key-value pairs. Storage and all supported workloads use existing access by default. Use ExcludeWorkloads=... to exclude services, Workloads=... to restrict them, SharedMailbox=... for shared mail, or ScanStorage=false for workload-only scans.",
            Arity = ArgumentArity.ZeroOrMore,
            AllowMultipleArgumentsPerToken = true
        };
        configOption.Aliases.Add("-g");

        var tenantIdOption = new Option<string>("--tenant-id")
        {
            Description = "Tenant ID for Microsoft 365 authentication. Optional for delegated auth; omitted values are discovered from sign-in."
        };
        tenantIdOption.Aliases.Add("-t");

        var clientIdOption = new Option<string>("--client-id")
        {
            Description = "Client ID for Microsoft 365 Graph auth. Optional for delegated SharePoint-native CLI scans when --sharepoint-url or --site-url is supplied."
        };
        clientIdOption.Aliases.Add("-c");

        var clientSecretOption = new Option<string>("--client-secret")
        {
            Description = "Client secret for app-only Microsoft 365 scans."
        };
        clientSecretOption.Aliases.Add("-S");

        var interactiveOption = new Option<bool>("--interactive")
        {
            Description = "Use interactive browser authentication. This is the default unless app-only credentials are supplied."
        };
        interactiveOption.Aliases.Add("-i");

        var deviceCodeOption = new Option<bool>("--device-code")
        {
            Description = "Use device code authentication."
        };
        var requestPermissionsOption = new Option<bool>("--request-additional-permissions")
        {
            Description = "Allow requesting additional read permissions through consent. Without this option, workloads use existing grants and skip sources that require new consent."
        };

        var siteUrlOption = new Option<string[]>("--site-url")
        {
            Description = "Target SharePoint site, library, or folder URLs (repeatable). Limits storage only; use --config Workloads=storage for storage-only scans.",
            Arity = ArgumentArity.ZeroOrMore
        };
        siteUrlOption.Aliases.Add("-s");

        var sharePointUrlOption = new Option<string>("--sharepoint-url")
        {
            Description = "Root SharePoint URL for delegated SharePoint-native discovery when --client-id is omitted, for example https://contoso.sharepoint.com"
        };
        sharePointUrlOption.Aliases.Add("-p");

        var driveIdOption = new Option<string[]>("--drive-id")
        {
            Description = "Target one or more Microsoft Graph drive IDs.",
            Arity = ArgumentArity.ZeroOrMore
        };
        driveIdOption.Aliases.Add("-d");

        var binaryOption = new Option<bool>("--binary")
        {
            Description = "Include binary files in scan."
        };
        binaryOption.Aliases.Add("-b");

        var enumOnlyOption = new Option<bool>("--enum-only")
        {
            Description = "List discovered storage and selected workload sources, then exit without reading their content."
        };
        enumOnlyOption.Aliases.Add("-e");

        var llmValidateOption = new Option<bool>("--llm-validate")
        {
            Description = "Validate content and metadata findings with a local Ollama model."
        };

        var llmSensitiveOnlyOption = CreateLegacySensitiveOnlyOption("--llm-sensitive-only", llmValidateOption);
        var llmFilterOption = CreateLlmFilterOption(llmSensitiveOnlyOption, enumOnlyOption);

        var ollamaUrlOption = new Option<string>("--ollama-url")
        {
            Description = "Base URL for the Ollama server.",
            DefaultValueFactory = _ => "http://localhost:11434"
        };

        var ollamaModelOption = new Option<string>("--ollama-model")
        {
            Description = "Ollama model for reviewing findings. If omitted, Sift prompts when interactive."
        };

        var llmThinkingLevelOption = CreateLlmThinkingLevelOption();

        var llmTimeoutSecondsOption = CreateLlmTimeoutOption();

        var snafflerModeOption = new Option<bool>("--snaffler-mode")
        {
            Description = "Render console and CLI text output in Snaffler's logging style."
        };
        snafflerModeOption.Aliases.Add("--snaffler");
        var verboseOption = new Option<bool>("--verbose") { Description = "Include owner and last edit time in findings." };

        var noBannerOption = new Option<bool>("--no-banner")
        {
            Description = "Hide the Sift banner in console output."
        };

        var rulesOption = new Option<string>("--rules")
        {
            Description = "Path to a folder containing sifting rules (JSON). If not provided, bundled defaults are used."
        };
        rulesOption.Aliases.Add("-r");

        var outputOption = new Option<string>("--output")
        {
            Description = "Write scan output to a file. Resumed scans append; new scans replace it."
        };
        outputOption.Aliases.Add("-o");

        var resumeOption = CreateResumeOption();

        return new Microsoft365CommandOptions(
            configOption,
            tenantIdOption,
            clientIdOption,
            clientSecretOption,
            interactiveOption,
            deviceCodeOption,
            requestPermissionsOption,
            siteUrlOption,
            sharePointUrlOption,
            driveIdOption,
            binaryOption,
            enumOnlyOption,
            llmValidateOption,
            llmSensitiveOnlyOption,
            llmFilterOption,
            ollamaUrlOption,
            ollamaModelOption,
            llmTimeoutSecondsOption,
            llmThinkingLevelOption,
            snafflerModeOption,
            verboseOption,
            noBannerOption,
            rulesOption,
            outputOption,
            outputFormatOption,
            resumeOption);
    }

    private static CliOutputOptions? BuildOutputOptions(ParseResult result, CommonScanOptions options)
    {
        return BuildOutputOptions(result, options.Output, options.OutputFormat, options.SnafflerMode, options.Verbose);
    }

    private static bool IsValidOutputFormat(string value)
    {
        return string.Equals(value, "cli", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(value, "json", StringComparison.OrdinalIgnoreCase);
    }

    private static CliOutputOptions? BuildOutputOptions(ParseResult result, Option<string> outputOption, Option<string> outputFormatOption, Option<bool> snafflerModeOption, Option<bool> verboseOption)
    {
        var outputPath = result.GetValue(outputOption);
        var formatValue = result.GetValue(outputFormatOption);
        var format = string.IsNullOrWhiteSpace(formatValue)
            ? CliOutputFormat.Cli
            : Enum.Parse<CliOutputFormat>(formatValue, ignoreCase: true);
        var style = result.GetValue(snafflerModeOption)
            ? CliOutputStyle.Snaffler
            : CliOutputStyle.Default;

        return new CliOutputOptions(outputPath, format, style, Verbose: result.GetValue(verboseOption));
    }

    private static CliLlmOptions? BuildLlmOptions(ParseResult result, CommonScanOptions options)
    {
        return BuildLlmOptions(result, options.LlmValidate, options.LlmSensitiveOnly, options.LlmFilter, options.OllamaUrl,
            options.OllamaModel, options.LlmTimeoutSeconds, options.LlmThinkingLevel);
    }

    private static CliLlmOptions? BuildLlmOptions(ParseResult result, Option<bool> llmValidate, Option<bool> sensitiveOnly,
        Option<string> llmFilter, Option<string> ollamaUrl, Option<string> ollamaModel, Option<int?> llmTimeoutSeconds,
        Option<LlmThinkingLevel> llmThinkingLevel)
    {
        var filter = result.GetValue(llmFilter)?.Trim();
        if (!result.GetValue(llmValidate) && filter is null)
        {
            return null;
        }

        return new CliLlmOptions(
            true,
            result.GetValue(ollamaUrl) ?? "http://localhost:11434",
            result.GetValue(ollamaModel) ?? string.Empty,
            result.GetValue(llmTimeoutSeconds) ?? 0,
            result.GetValue(sensitiveOnly),
            result.GetValue(llmThinkingLevel),
            filter);
    }

    private sealed record CommonScanOptions(
        Option<bool> Binary,
        Option<bool> EnumOnly,
        Option<bool> LlmValidate,
        Option<bool> LlmSensitiveOnly,
        Option<string> LlmFilter,
        Option<string> OllamaUrl,
        Option<string> OllamaModel,
        Option<int?> LlmTimeoutSeconds,
        Option<LlmThinkingLevel> LlmThinkingLevel,
        Option<bool> SnafflerMode,
        Option<bool> Verbose,
        Option<bool> NoBanner,
        Option<string> Rules,
        Option<string> Output,
        Option<string> OutputFormat,
        Option<bool> Resume);
    private sealed record FilesystemPerformanceOptions(
        Option<int> Threads,
        Option<long> MaxReadMiBPerSecond,
        Option<string> DiagnosticsOutput);
    private sealed record WindowsCredentialOptions(
        Option<string> UserName,
        Option<string> Password,
        Option<string> NtHash,
        Option<string> NtHashEnvironment,
        Option<string> Domain,
        Option<bool> Local);

    private sealed record Microsoft365CommandOptions(
        Option<string[]> Config,
        Option<string> TenantId,
        Option<string> ClientId,
        Option<string> ClientSecret,
        Option<bool> Interactive,
        Option<bool> DeviceCode,
        Option<bool> RequestAdditionalPermissions,
        Option<string[]> SiteUrls,
        Option<string> SharePointUrl,
        Option<string[]> DriveIds,
        Option<bool> Binary,
        Option<bool> EnumOnly,
        Option<bool> LlmValidate,
        Option<bool> LlmSensitiveOnly,
        Option<string> LlmFilter,
        Option<string> OllamaUrl,
        Option<string> OllamaModel,
        Option<int?> LlmTimeoutSeconds,
        Option<LlmThinkingLevel> LlmThinkingLevel,
        Option<bool> SnafflerMode,
        Option<bool> Verbose,
        Option<bool> NoBanner,
        Option<string> Rules,
        Option<string> Output,
        Option<string> OutputFormat,
        Option<bool> Resume);
}
