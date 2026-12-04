using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Stratus.Sift.Cli;

/// <summary>
/// Persists continuation tokens, journal lookup hashes, and local scan settings without credentials.
/// </summary>
internal sealed class CliCheckpointStore
{
    private Dictionary<string, string> _remoteDriveTokens = new(StringComparer.Ordinal);
    private Dictionary<string, HashSet<string>> _remoteJournalHashesByScope = new(StringComparer.Ordinal);
    private Dictionary<string, CliSavedScan> _savedScans = new(StringComparer.OrdinalIgnoreCase);
    private Exception? _readError;
    private readonly ILogger<CliCheckpointStore> _logger;
    private readonly string _filePath;
    private readonly string _mutexName;
    private readonly object _sync = new();

    public CliCheckpointStore(
        IConfiguration configuration,
        ILogger<CliCheckpointStore> logger)
    {
        _logger = logger;
        _filePath = Path.GetFullPath(configuration["ContentScanner:CheckpointPath"]
            ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Stratus",
                "ContentScanner",
                "checkpoints.json"));
        _mutexName = "sift-checkpoints-" + CliResumeIdentity.Hash(
            OperatingSystem.IsWindows() ? _filePath.ToUpperInvariant() : _filePath);
        Reload();
    }

    private void Reload()
    {
        var state = Load();
        _remoteDriveTokens = new Dictionary<string, string>(
            state?.RemoteDriveTokens ?? new Dictionary<string, string>(), StringComparer.Ordinal);
        _remoteJournalHashesByScope = (state?.RemoteJournalHashesByScope ?? new Dictionary<string, string[]>())
            .ToDictionary(
                pair => pair.Key,
                pair => (pair.Value ?? []).Where(IsJournalHash).ToHashSet(StringComparer.Ordinal),
                StringComparer.Ordinal);
        _savedScans = new Dictionary<string, CliSavedScan>(state?.SavedScans ?? [], StringComparer.OrdinalIgnoreCase);
        AssignMissingScanNumbers();
    }

    public string FilePath => _filePath;

    public IReadOnlyList<CliSavedScan> GetSavedScans(bool refresh = false)
    {
        lock (_sync)
        {
            if (refresh) Reload();
            ThrowIfUnreadable();
            return _savedScans.Values.ToArray();
        }
    }

    public bool HasLegacyProgress => _remoteDriveTokens.Keys.Any(key => !key.StartsWith("scan-", StringComparison.Ordinal))
        || _remoteJournalHashesByScope.Keys.Any(key => !key.StartsWith("scan-", StringComparison.Ordinal));

    public CliSavedScan SaveScan(CliSavedScan scan)
    {
        Mutate(() =>
        {
            var number = _savedScans.TryGetValue(scan.Id, out var existing) ? existing.Number : HighestScanNumber(scan.Settings.IdPrefix) + 1;
            scan = scan with { Number = number };
            _savedScans[scan.Id] = scan;
            return true;
        });
        return scan;
    }

    private void AssignMissingScanNumbers()
    {
        // Older records still use their original keys for reports and journals. Give them
        // stable display IDs on read and persist those numbers with the next state write.
        var unnumbered = _savedScans.Values.Where(scan => scan.Number <= 0).OrderBy(scan => scan.Id, StringComparer.Ordinal).ToArray();
        foreach (var group in unnumbered.GroupBy(scan => scan.Settings.IdPrefix))
        {
            var number = HighestScanNumber(group.Key);
            foreach (var scan in group)
                _savedScans[scan.Id] = scan with { Number = ++number };
        }
    }

    private int HighestScanNumber(string prefix) => _savedScans.Values.Where(scan => scan.Settings.IdPrefix == prefix)
        .Select(scan => scan.Number).DefaultIfEmpty(0).Max();

    private void ThrowIfUnreadable()
    {
        if (_readError is { } error)
            throw new IOException($"Could not read scanner checkpoints at '{_filePath}'. {error.Message}", error);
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

    public IReadOnlySet<string> GetIndexedJournalHashes()
    {
        lock (_sync)
        {
            return _remoteJournalHashesByScope.Values.SelectMany(hashes => hashes)
                .Concat(_savedScans.Values.SelectMany(scan => scan.Sources.Values).Select(source => CliResumeIdentity.Hash(source.Journal)))
                .ToHashSet(StringComparer.Ordinal);
        }
    }

    public void RegisterRemoteDrives(string scope, IEnumerable<string> checkpointKeys)
    {
        Mutate(() =>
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
            return changed;
        });
    }

    private static bool IsJournalHash(string? value)
        => value is { Length: 32 }
           && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    public void SetRemoteDriveToken(string driveId, string token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(driveId);
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        Mutate(() =>
        {
            _remoteDriveTokens[driveId] = token;
            return true;
        });
    }

    public void ClearRemoteDriveToken(string driveId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(driveId);

        Mutate(() => _remoteDriveTokens.Remove(driveId));
    }

    private CliCheckpointState? Load()
    {
        _readError = null;
        try
        {
            using var stream = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var state = JsonSerializer.Deserialize(stream, CliJsonContext.Default.CliCheckpointState);
            return state ?? throw new JsonException("The checkpoint file has no state.");
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            _readError = exception;
            _logger.LogWarning(exception, "Could not read scanner checkpoints from {Path}", _filePath);
            return null;
        }
    }

    private void Mutate(Func<bool> change)
    {
        lock (_sync)
        {
            using var mutex = new Mutex(false, _mutexName);
            try
            {
                if (!mutex.WaitOne(TimeSpan.FromSeconds(5)))
                    throw new IOException("The checkpoint file is busy. Try again after the other scan finishes saving.");
            }
            catch (AbandonedMutexException)
            {
                // The previous writer exited. Reload the last atomically replaced state.
            }
            try
            {
                Reload();
                ThrowIfUnreadable();
                if (change()) Save();
            }
            finally
            {
                mutex.ReleaseMutex();
            }
        }
    }

    private void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_filePath)!);
        var temporaryPath = _filePath + ".tmp";
        var state = new CliCheckpointState(_remoteDriveTokens,
            _remoteJournalHashesByScope.ToDictionary(pair => pair.Key, pair => pair.Value.ToArray(), StringComparer.Ordinal),
            _savedScans);
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var stream = new FileStream(temporaryPath, options))
        {
            JsonSerializer.Serialize(stream, state, CliJsonContext.Default.CliCheckpointState);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temporaryPath, _filePath, overwrite: true);
    }
}

internal sealed record CliCheckpointState(
    Dictionary<string, string> RemoteDriveTokens,
    Dictionary<string, string[]>? RemoteJournalHashesByScope = null,
    Dictionary<string, CliSavedScan>? SavedScans = null);
