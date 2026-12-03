using System.Text.Json;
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
            var exit = await CliScanRunner.RunConnectorScanAsync(
                "TestResume", [], includeBinary: false, enumerateOnly: false, rulesPath: null,
                outputOptions: new CliOutputOptions(output, CliOutputFormat.Json, CliOutputStyle.Default),
                connectorOverride: new SingleDriveConnector(drive), fullScan: false, showBanner: false);

            Assert.Equal(CliExitCodes.Failed, exit);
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

    private sealed class SingleDriveConnector(UncalledDrive drive) : IConnector
    {
        public string ProviderName => "TestResume";
        public Task InitializeAsync(Dictionary<string, string> configuration, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public Task<IEnumerable<IRemoteDrive>> GetDrivesAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IEnumerable<IRemoteDrive>>([drive]);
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
