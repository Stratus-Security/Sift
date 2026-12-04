using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Stratus.Sift.Cli;

/// <summary>
/// Persists scanner continuation tokens and opaque journal lookup hashes under scoped keys.
/// It deliberately contains no credentials, agent identity, enrolment, tenant, command, or
/// management state.
/// </summary>
internal sealed class CliCheckpointStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private readonly Dictionary<string, string> _remoteDriveTokens;
    private readonly Dictionary<string, HashSet<string>> _remoteJournalHashesByScope;
    private readonly ILogger<CliCheckpointStore> _logger;
    private readonly string _filePath;
    private readonly object _sync = new();

    public CliCheckpointStore(
        IConfiguration configuration,
        ILogger<CliCheckpointStore> logger)
    {
        _logger = logger;
        _filePath = configuration["ContentScanner:CheckpointPath"]
            ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Stratus",
                "ContentScanner",
                "checkpoints.json");
        var state = Load();
        _remoteDriveTokens = new Dictionary<string, string>(
            state?.RemoteDriveTokens ?? new Dictionary<string, string>(), StringComparer.Ordinal);
        _remoteJournalHashesByScope = (state?.RemoteJournalHashesByScope ?? new Dictionary<string, string[]>())
            .ToDictionary(
                pair => pair.Key,
                pair => (pair.Value ?? []).Where(IsJournalHash).ToHashSet(StringComparer.Ordinal),
                StringComparer.Ordinal);
    }

    public string? GetRemoteDriveToken(string driveId)
    {
        lock (_sync)
        {
            return _remoteDriveTokens.TryGetValue(driveId, out var token) ? token : null;
        }
    }

    public bool HasRemoteDriveTokenForScope(string scope)
    {
        var prefix = scope + ":";
        lock (_sync)
        {
            return _remoteDriveTokens.Any(pair => pair.Key.StartsWith(prefix, StringComparison.Ordinal)
                && !string.IsNullOrWhiteSpace(pair.Value));
        }
    }

    public IReadOnlyList<string> GetRemoteJournalHashes(string scope)
    {
        lock (_sync)
        {
            return _remoteJournalHashesByScope.TryGetValue(scope, out var hashes) ? hashes.ToArray() : [];
        }
    }

    public IReadOnlySet<string> GetAllRemoteJournalHashes()
    {
        lock (_sync)
        {
            return _remoteJournalHashesByScope.Values.SelectMany(hashes => hashes).ToHashSet(StringComparer.Ordinal);
        }
    }

    public void RegisterRemoteDrives(string scope, IEnumerable<string> checkpointKeys)
    {
        lock (_sync)
        {
            if (!_remoteJournalHashesByScope.TryGetValue(scope, out var hashes))
            {
                hashes = new HashSet<string>(StringComparer.Ordinal);
                _remoteJournalHashesByScope.Add(scope, hashes);
            }

            var changed = false;
            foreach (var key in checkpointKeys)
            {
                changed |= hashes.Add(CliResumeIdentity.Hash($"remote:{key}"));
            }
            if (changed) Save();
        }
    }

    private static bool IsJournalHash(string? value)
        => value is { Length: 32 }
           && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    public void SetRemoteDriveToken(string driveId, string token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(driveId);
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        lock (_sync)
        {
            _remoteDriveTokens[driveId] = token;
            Save();
        }
    }

    public void ClearRemoteDriveToken(string driveId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(driveId);

        lock (_sync)
        {
            if (_remoteDriveTokens.Remove(driveId))
            {
                Save();
            }
        }
    }

    private CliCheckpointState? Load()
    {
        try
        {
            if (!File.Exists(_filePath))
            {
                return null;
            }

            var state = JsonSerializer.Deserialize(
                File.ReadAllText(_filePath),
                CliJsonContext.Default.CliCheckpointState);
            return state;
        }
        catch (Exception exception)
        {
            _logger.LogWarning(exception, "Could not read scanner checkpoints from {Path}", _filePath);
            return null;
        }
    }

    private void Save()
    {
        try
        {
            var directory = Path.GetDirectoryName(_filePath)
                ?? throw new InvalidOperationException("The checkpoint path has no parent directory.");
            Directory.CreateDirectory(directory);

            var temporaryPath = _filePath + ".tmp";
            var state = new CliCheckpointState(
                new Dictionary<string, string>(_remoteDriveTokens),
                _remoteJournalHashesByScope.ToDictionary(
                    pair => pair.Key, pair => pair.Value.ToArray(), StringComparer.Ordinal));
            File.WriteAllText(temporaryPath, JsonSerializer.Serialize(state, CliJsonContext.Default.CliCheckpointState));

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    temporaryPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(temporaryPath, _filePath, overwrite: true);
        }
        catch (Exception exception)
        {
            _logger.LogWarning(exception, "Could not persist scanner checkpoints to {Path}", _filePath);
        }
    }

}

internal sealed record CliCheckpointState(
    Dictionary<string, string> RemoteDriveTokens,
    Dictionary<string, string[]>? RemoteJournalHashesByScope = null);
