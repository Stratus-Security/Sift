using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Stratus.Sift.Cli;
using Stratus.Sift.Connectors.Interfaces;
using Stratus.Sift.Core.Enums;

namespace Stratus.Sift.Cli.Tests;

public sealed class CliResumeValidationTests
{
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

    private sealed class SingleDriveConnector(UncalledDrive drive) : IConnector
    {
        public bool WasDiscovered { get; private set; }
        public string ProviderName => "TestResume";
        public Task InitializeAsync(Dictionary<string, string> configuration, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public Task<IEnumerable<IRemoteDrive>> GetDrivesAsync(CancellationToken cancellationToken = default)
        {
            WasDiscovered = true;
            return Task.FromResult<IEnumerable<IRemoteDrive>>([drive]);
        }
    }

    private sealed class UncalledDrive : IRemoteDrive
    {
        public bool WasScanned { get; private set; }
        public string Id { get; } = Guid.NewGuid().ToString("N");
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
            return Task.FromResult(((IEnumerable<IRemoteFile>)[], "token"));
        }
    }
}
