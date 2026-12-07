using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Stratus.Sift.Cli;
using Stratus.Sift.Connectors.Interfaces;
using Stratus.Sift.Core.Enums;

namespace Stratus.Sift.Cli.Tests;

public sealed class CliResumeValidationTests
{
    [Theory]
    [InlineData("pass", false, true)]
    [InlineData("pass", true, false)]
    [InlineData("^pass$", false, false)]
    public async Task CustomMetadataRules_OnlyVersionCheckpointsWithChangedMatching(string pattern, bool literal, bool changed)
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            await File.WriteAllTextAsync(Path.Combine(directory, "rule.json"), $$"""
                {
                  "Name": "Filename rule",
                  "Severity": "Low",
                  "Matches": [{ "Target": "FileName", "Patterns": ["{{pattern}}"], "IsLiteral": {{(literal ? "true" : "false")}} }]
                }
                """);
            var original = CliResumeIdentity.CreateRuleFingerprint(directory);
            await using var session = await CliScannerBootstrap.InitializeScannerAsync(directory, () => Program.CreateHost());

            Assert.Equal(changed, original != session.RuleFingerprint);
            Assert.Equal(changed ? new[] { original } : Array.Empty<string>(), session.LegacyRuleFingerprints);
            if (changed)
            {
                Assert.False(CliResumeIdentity.RulesMatch(original, session.RuleFingerprint));
                Assert.Contains((original, null), CliResumeIdentity.GetCompatibleRuleFingerprints(
                    "Atlassian", directory, session.RuleFingerprint, includeLegacyCandidates: true,
                    legacyFingerprints: session.LegacyRuleFingerprints));
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task BundledLlmRuns_RequireConfirmationForThePriorValidationBehavior()
    {
        await using var session = await CliScannerBootstrap.InitializeScannerAsync(null, () => Program.CreateHost(), validateWithLlm: true);
        var previous = CliResumeIdentity.BundledRulesFromLegacyReleases;

        var previousPrompt = CliResumeIdentity.VersionRuleFingerprint(previous, "classifier-validation.v5");
        Assert.Equal(new[] { previousPrompt, previous }, session.LegacyRuleFingerprints);
        Assert.False(CliResumeIdentity.RulesMatch(previous, session.RuleFingerprint));
        Assert.False(CliResumeIdentity.RulesMatch(previousPrompt, session.RuleFingerprint));
        Assert.Single(CliResumeIdentity.GetCompatibleRuleFingerprints("Atlassian", null, session.RuleFingerprint,
            includeLegacyCandidates: true, legacyFingerprints: session.LegacyRuleFingerprints), candidate => candidate.Fingerprint == previous);
    }

    [Fact]
    public async Task SavedAtlassianResume_KeepsOldCheckpointAfterRuleChange()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var (store, journals) = CreateStores(directory);
            var drive = new UncalledDrive();
            var config = new Dictionary<string, string> { ["Token"] = "fixture-atlassian-credential" };
            var oldRules = CliResumeIdentity.GetCompatibleRuleFingerprints("Atlassian", null, CliResumeIdentity.CreateRuleFingerprint(null))
                .Single(option => option.Release == "v0.1.68").Fingerprint;
            var scope = CliResumeIdentity.CreateConnectorScope("Atlassian", config, "", oldRules, false, null);
            store.SetRemoteDriveToken($"{scope}:{drive.ConnectionId}", "legacy-token");

            var output = Path.Combine(directory, "previous.json");
            await File.WriteAllTextAsync(output, "{\"SchemaVersion\":\"1.0\",\"Findings\":1,\"FindingsList\":[{\"RuleName\":\"prior finding\"}]}");
            var original = new CliOutputOptions(output, CliOutputFormat.Json, CliOutputStyle.Default);
            Assert.Equal(CliExitCodes.Success, await CliScanRunner.RunConnectorScanAsync("Atlassian", config, false, false, null,
                outputOptions: original, connectorOverride: new SingleDriveConnector(drive, "Atlassian"), fullScan: false, showBanner: false,
                checkpointStoreOverride: store, resumeStoreOverride: journals, trackScan: true));
            var saved = Assert.Single(store.GetSavedScans());
            Assert.False(saved.LegacyReportIncomplete);
            Assert.DoesNotContain(config["Token"], await File.ReadAllTextAsync(store.FilePath));
            Assert.Equal("legacy-token", drive.LastDeltaToken);

            saved = saved with { RuleFingerprint = "earlier-rule-version" };
            store.SaveScan(saved);
            var resumedDrive = new UncalledDrive(drive.Id);
            var newPath = Path.Combine(directory, "regenerated.json");
            Assert.Equal(CliExitCodes.Success, await CliScanRunner.RunConnectorScanAsync("Atlassian", config, false, false, null,
                outputOptions: original with { Path = newPath }, connectorOverride: new SingleDriveConnector(resumedDrive, "Atlassian"),
                fullScan: false, showBanner: false, checkpointStoreOverride: store, resumeStoreOverride: journals,
                trackScan: true, savedScan: saved, acceptRuleChange: true));
            Assert.Equal("token", resumedDrive.LastDeltaToken);
            Assert.Equal("prior finding", Assert.Single((await CliAnalysisRunner.LoadAsync(newPath)).FindingsList).RuleName);
            Assert.Equal(saved.Id, Assert.Single(store.GetSavedScans()).Id);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task ConnectorResume_WithNoMatchingProgress_FailsBeforeScanning()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var output = Path.Combine(directory, "findings.json");
            var drive = new UncalledDrive();
            var connector = new SingleDriveConnector(drive);
            var (checkpointStore, resumeStore) = CreateStores(directory);
            var exit = await CliScanRunner.RunConnectorScanAsync(
                "TestResume", [], includeBinary: false, enumerateOnly: false, rulesPath: null,
                outputOptions: new CliOutputOptions(output, CliOutputFormat.Json, CliOutputStyle.Default),
                connectorOverride: connector, fullScan: false, showBanner: false,
                checkpointStoreOverride: checkpointStore, resumeStoreOverride: resumeStore);

            Assert.Equal(CliExitCodes.Failed, exit);
            Assert.False(connector.WasDiscovered);
            Assert.False(drive.WasScanned);
            using var result = JsonDocument.Parse(await File.ReadAllTextAsync(output));
            Assert.Contains(result.RootElement.GetProperty("Events").EnumerateArray(), item =>
                item.GetProperty("Message").GetString()!.Contains("no saved checkpoint or completed items match", StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task ConnectorResume_WithOnlyAnotherScopesIndexedJournal_FailsBeforeDiscovery()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var (checkpointStore, resumeStore) = CreateStores(directory);
            const string otherScope = "other-scope";
            const string otherKey = "other-scope:drive";
            checkpointStore.RegisterRemoteDrives(otherScope, [otherKey]);
            await using (var journal = resumeStore.OpenSession($"remote:{otherKey}", resume: false))
            {
                await journal.MarkRemoteCompletedAsync("drive", "item", "/item", 1,
                    _ => Task.CompletedTask, CancellationToken.None);
                await journal.CommitAsync(_ => Task.CompletedTask, CancellationToken.None);
            }
            checkpointStore = CreateStores(directory).Checkpoints;

            var connector = new SingleDriveConnector(new UncalledDrive());
            var exit = await CliScanRunner.RunConnectorScanAsync(
                "TestResume", [], includeBinary: false, enumerateOnly: false, rulesPath: null,
                connectorOverride: connector, fullScan: false, showBanner: false,
                checkpointStoreOverride: checkpointStore, resumeStoreOverride: resumeStore);

            Assert.Equal(CliExitCodes.Failed, exit);
            Assert.False(connector.WasDiscovered);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData("v0.1.68", "067f4fcebedfb07ed4df6b40a16d80dbe409b46f8e6f6f720f7f71abbab939a4")]
    [InlineData("v0.1.72", "514d6578a49eabaf8c0928849108aadfebc6e45160a5483bd787dc5f01ca4918")]
    [InlineData("v0.1.73", "531ea20b6b90b4cf783dacf8611895d100b24a853b58b56106a2cb8011bfcd7e")]
    public void AtlassianLegacyScope_MatchesPublishedWindowsX64Release(string release, string expectedScope)
    {
        var rules = CliResumeIdentity.CreateRuleFingerprint(null);
        Assert.Equal(CliResumeIdentity.BundledRulesFromLegacyReleases, rules);
        var fingerprint = Assert.Single(CliResumeIdentity.GetCompatibleRuleFingerprints("Atlassian", null, rules),
            option => option.Release == release).Fingerprint;
        var config = new Dictionary<string, string>
        {
            ["Url"] = "https://localhost:8765",
            ["Email"] = "test@stratus.security",
            ["Token"] = "dummy",
            ["Project"] = "TEST"
        };

        Assert.Equal(expectedScope, CliResumeIdentity.CreateConnectorScope(
            "Atlassian", config, "61a876944ed3f91eaf566d0e73d132b9", fingerprint, false, null));
        Assert.True(CliResumeIdentity.RulesMatch(fingerprint, rules));
        Assert.Single(CliResumeIdentity.GetCompatibleRuleFingerprints("Atlassian", null, "changed-rules"));
    }

    [Fact]
    public async Task AtlassianResume_UsesMatchingLegacyCheckpoint()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var (checkpointStore, resumeStore) = CreateStores(directory);
            var drive = new UncalledDrive();
            var connector = new SingleDriveConnector(drive, "Atlassian");
            var rules = CliResumeIdentity.CreateRuleFingerprint(null);
            var legacyFingerprint = Assert.Single(
                CliResumeIdentity.GetCompatibleRuleFingerprints("Atlassian", null, rules),
                option => option.Release == "v0.1.68").Fingerprint;
            var scope = CliResumeIdentity.CreateConnectorScope(
                "Atlassian", new Dictionary<string, string>(), string.Empty, legacyFingerprint, false, null);
            checkpointStore.SetRemoteDriveToken($"{scope}:{drive.ConnectionId}", "legacy-token");

            var exit = await CliScanRunner.RunConnectorScanAsync(
                "Atlassian", [], includeBinary: false, enumerateOnly: false, rulesPath: null,
                connectorOverride: connector, fullScan: false, showBanner: false,
                checkpointStoreOverride: checkpointStore, resumeStoreOverride: resumeStore);

            Assert.Equal(CliExitCodes.Success, exit);
            Assert.Equal("legacy-token", drive.LastDeltaToken);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task AtlassianResume_UsesLegacyJournalWithoutSourceCheckpoint()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var (checkpointStore, resumeStore) = CreateStores(directory);
            var drive = new UncalledDrive();
            var legacyFingerprint = Assert.Single(
                CliResumeIdentity.GetCompatibleRuleFingerprints("Atlassian", null, CliResumeIdentity.CreateRuleFingerprint(null)),
                option => option.Release == "v0.1.68").Fingerprint;
            var scope = CliResumeIdentity.CreateConnectorScope(
                "Atlassian", new Dictionary<string, string>(), string.Empty, legacyFingerprint, false, null);
            var key = $"{scope}:{drive.ConnectionId}";
            await using (var journal = resumeStore.OpenSession($"remote:{key}", resume: false))
            {
                await journal.MarkRemoteCompletedAsync(drive.ConnectionId, "item", "/item", 1,
                    _ => Task.CompletedTask, CancellationToken.None);
                await journal.CommitAsync(_ => Task.CompletedTask, CancellationToken.None);
            }

            var exit = await CliScanRunner.RunConnectorScanAsync(
                "Atlassian", [], includeBinary: false, enumerateOnly: false, rulesPath: null,
                connectorOverride: new SingleDriveConnector(drive, "Atlassian"), fullScan: false, showBanner: false,
                checkpointStoreOverride: checkpointStore, resumeStoreOverride: resumeStore);

            Assert.Equal(CliExitCodes.Success, exit);
            Assert.True(drive.WasScanned);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void LegacyCheckpointFile_RemainsReadableWithoutJournalIndex()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            File.WriteAllText(Path.Combine(directory, "checkpoints.json"),
                """{"remoteDriveTokens":{"old-scope:drive":"token"}}""");
            var (checkpointStore, _) = CreateStores(directory);

            Assert.True(checkpointStore.HasRemoteDriveTokenForScope("old-scope"));
            Assert.Empty(checkpointStore.GetRemoteJournalHashes("old-scope"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConnectorResume_WithJournalOnly_DiscoversMatchingDrive(bool indexed)
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var (checkpointStore, resumeStore) = CreateStores(directory);
            var drive = new UncalledDrive();
            var connector = new SingleDriveConnector(drive);
            var scope = CliResumeIdentity.CreateConnectorScope("TestResume", new Dictionary<string, string>(), string.Empty,
                CliResumeIdentity.CreateRuleFingerprint(null), false, null);
            var key = $"{scope}:{drive.ConnectionId}";
            await using (var journal = resumeStore.OpenSession($"remote:{key}", resume: false))
            {
                await journal.MarkRemoteCompletedAsync(drive.ConnectionId, "item", "/item", 1,
                    _ => Task.CompletedTask, CancellationToken.None);
                await journal.CommitAsync(_ => Task.CompletedTask, CancellationToken.None);
            }
            if (indexed)
            {
                checkpointStore.RegisterRemoteDrives(scope, [key]);
                checkpointStore = CreateStores(directory).Checkpoints;
            }

            var exit = await CliScanRunner.RunConnectorScanAsync(
                "TestResume", [], includeBinary: false, enumerateOnly: false, rulesPath: null,
                connectorOverride: connector, fullScan: false, showBanner: false,
                checkpointStoreOverride: checkpointStore, resumeStoreOverride: resumeStore);

            Assert.Equal(CliExitCodes.Success, exit);
            Assert.True(connector.WasDiscovered);
            Assert.True(drive.WasScanned);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task LocalResume_WithNoCompletedItems_FailsWithFeedback()
    {
        var directory = CreateTemporaryDirectory();
        try
        {
            var output = Path.Combine(directory, "findings.json");
            var exit = await CliScanRunner.RunScanAsync(
                new FileSystemScanTarget(FileSystemScanMode.Folder, directory),
                includeBinary: false, rulesPath: null, enumerateOnly: false,
                outputOptions: new CliOutputOptions(output, CliOutputFormat.Json, CliOutputStyle.Default),
                fullScan: false, showBanner: false);

            Assert.Equal(CliExitCodes.Failed, exit);
            using var result = JsonDocument.Parse(await File.ReadAllTextAsync(output));
            Assert.Contains(result.RootElement.GetProperty("Events").EnumerateArray(), item =>
                item.GetProperty("Message").GetString()!.Contains("no completed items match this local scan", StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static string CreateTemporaryDirectory()
    {
        var path = Path.Combine(Path.GetTempPath(), $"sift-resume-validation-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static (CliCheckpointStore Checkpoints, CliResumeStore Journals) CreateStores(string directory)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ContentScanner:CheckpointPath"] = Path.Combine(directory, "checkpoints.json"),
            ["ContentScanner:ResumeDirectory"] = Path.Combine(directory, "resume")
        }).Build();
        return (new CliCheckpointStore(configuration, NullLogger<CliCheckpointStore>.Instance),
            new CliResumeStore(configuration, NullLogger<CliResumeStore>.Instance));
    }

    private sealed class SingleDriveConnector(UncalledDrive drive, string providerName = "TestResume") : IConnector
    {
        public bool WasDiscovered { get; private set; }
        public string ProviderName => providerName;
        public Task InitializeAsync(Dictionary<string, string> configuration, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public Task<IEnumerable<IRemoteDrive>> GetDrivesAsync(CancellationToken cancellationToken = default)
        {
            WasDiscovered = true;
            return Task.FromResult<IEnumerable<IRemoteDrive>>([drive]);
        }
    }

    private sealed class UncalledDrive(string? id = null) : IRemoteDrive
    {
        public bool WasScanned { get; private set; }
        public string? LastDeltaToken { get; private set; }
        public string Id { get; } = id ?? Guid.NewGuid().ToString("N");
        public string Name => "No checkpoint";
        public string ConnectionId => $"test-resume://{Id}";
        public string WebUrl => "https://example.test/";
        public DatastoreType DriveType => DatastoreType.Jira;
        public long? TotalSize => null;
        public long? UsedSize => null;
        public Task<(IEnumerable<IRemoteFile> Changes, string NewDeltaToken)> GetChangesAsync(
            string? deltaToken, CancellationToken cancellationToken = default)
        {
            WasScanned = true;
            LastDeltaToken = deltaToken;
            return Task.FromResult(((IEnumerable<IRemoteFile>)[], "token"));
        }
    }
}

[CollectionDefinition("Saved scan environment", DisableParallelization = true)]
public sealed class SavedScanEnvironment;

[Collection("Saved scan environment")]
public sealed class CliSavedScanCommandTests
{
    [Fact]
    public async Task ResumeWithoutFlags_UsesSavedTargetAndCanExportFindingsFromEveryAttempt()
    {
        using var state = new IsolatedState();
        await File.WriteAllTextAsync(Path.Combine(state.Target, "first.txt"), "token=AKIA1234567890ABCDEF");
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["local", "--path", state.Target, "--no-banner"]));
        await File.WriteAllTextAsync(Path.Combine(state.Target, "second.txt"), "token=AKIAABCDEFGHIJKLMNOP");
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["resume"]));

        var checkpointPath = Path.Combine(state.Directory, "checkpoints.json");
        var legacyState = JsonNode.Parse(await File.ReadAllTextAsync(checkpointPath))!.AsObject();
        var legacyScan = Assert.Single(legacyState["SavedScans"]!.AsObject());
        legacyScan.Value!.AsObject().Remove("Number");
        await File.WriteAllTextAsync(checkpointPath, legacyState.ToJsonString());

        var output = Path.Combine(state.Directory, "export.json");
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["resume", "LOCAL-1", "--output", output, "--output-format", "json"]));
        var findings = (await CliAnalysisRunner.LoadAsync(output)).FindingsList.Where(finding => finding.RuleName == "AWS Access Key ID");
        Assert.Equal(new[] { "first.txt", "second.txt" }, findings.Select(finding => Path.GetFileName(finding.ResourcePath)).Order());

        var existing = Path.Combine(state.Directory, "existing.txt");
        await File.WriteAllTextAsync(existing, "existing report");
        Assert.Equal(CliExitCodes.Failed, await Program.RunAsync(["resume", "--output", existing]));
        Assert.Equal("existing report", await File.ReadAllTextAsync(existing));

        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["local", "--path", state.Target, "--no-banner"]));
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["resume", "local-2"]));
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["resume", legacyScan.Key]));
    }

    [Fact]
    public async Task OriginalResumeCommand_RegistersLegacyLocalProgressAndImportsItsTextReport()
    {
        using var state = new IsolatedState();
        var output = Path.Combine(state.Directory, "original.log");
        await File.WriteAllTextAsync(Path.Combine(state.Target, "first.txt"), "token=AKIA1234567890ABCDEF");
        Assert.Equal(CliExitCodes.Success, await CliScanRunner.RunScanAsync(new FileSystemScanTarget(FileSystemScanMode.Folder, state.Target),
            false, null, false, outputOptions: new CliOutputOptions(output, CliOutputFormat.Cli, CliOutputStyle.Default), showBanner: false));
        Assert.Equal(CliExitCodes.Failed, await Program.RunAsync(["resume"]));

        await File.WriteAllTextAsync(Path.Combine(state.Target, "second.txt"), "token=AKIAABCDEFGHIJKLMNOP");
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["local", "--path", state.Target, "--output", output, "--resume", "--no-banner"]));
        var changedPath = Path.Combine(state.Directory, "moved.log");
        Assert.Equal(CliExitCodes.Success, await Program.RunAsync(["resume", "--output", changedPath]));
        var findings = (await CliAnalysisRunner.LoadAsync(changedPath)).FindingsList.Where(finding => finding.RuleName == "AWS Access Key ID");
        Assert.Equal(new[] { "first.txt", "second.txt" }, findings.Select(finding => Path.GetFileName(finding.ResourcePath)).Order());
    }

    private sealed class IsolatedState : IDisposable
    {
        private const string CheckpointVariable = "ContentScanner__CheckpointPath";
        private const string ResumeVariable = "ContentScanner__ResumeDirectory";
        private readonly string? _oldCheckpoint = Environment.GetEnvironmentVariable(CheckpointVariable);
        private readonly string? _oldResume = Environment.GetEnvironmentVariable(ResumeVariable);

        public string Directory { get; } = System.IO.Directory.CreateTempSubdirectory("sift-resume-").FullName;
        public string Target { get; }

        public IsolatedState()
        {
            Target = System.IO.Directory.CreateDirectory(Path.Combine(Directory, "scan")).FullName;
            Environment.SetEnvironmentVariable(CheckpointVariable, Path.Combine(Directory, "checkpoints.json"));
            Environment.SetEnvironmentVariable(ResumeVariable, Path.Combine(Directory, "resume"));
        }

        public void Dispose()
        {
            Environment.SetEnvironmentVariable(CheckpointVariable, _oldCheckpoint);
            Environment.SetEnvironmentVariable(ResumeVariable, _oldResume);
            System.IO.Directory.Delete(Directory, recursive: true);
        }
    }
}
