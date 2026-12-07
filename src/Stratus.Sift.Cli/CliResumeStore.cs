using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Net;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Stratus.Sift.Core.Defaults;
using Stratus.Sift.Core.Enums;
using Stratus.Sift.Core.Validation;
using Stratus.Sift.FileSystem;
using Classifier = Stratus.Sift.Core.Models.Classifier;

namespace Stratus.Sift.Cli;

internal sealed class CliResumeStore
{
    private const int DefaultRetentionDays = 30;
    private const long DefaultMaxJournalBytes = 128L * 1024 * 1024;
    private const long DefaultMaxDirectoryBytes = 512L * 1024 * 1024;

    private readonly string _directoryPath;
    private readonly ILogger<CliResumeStore> _logger;
    private readonly TimeSpan _retention;
    private readonly long _maxJournalBytes;
    private readonly long _maxDirectoryBytes;
    private readonly System.Threading.Lock _cleanupLock = new();
    private DateTime _nextCleanupAtUtc;

    public CliResumeStore(IConfiguration configuration, ILogger<CliResumeStore> logger)
    {
        _logger = logger;
        var checkpointPath = configuration["ContentScanner:CheckpointPath"]
            ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Stratus",
                "ContentScanner",
                "checkpoints.json");
        _directoryPath = configuration["ContentScanner:ResumeDirectory"]
            ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(checkpointPath))!, "resume");
        _retention = TimeSpan.FromDays(ReadPositiveInt(
            configuration["ContentScanner:ResumeRetentionDays"],
            DefaultRetentionDays,
            maximum: 3650));
        _maxJournalBytes = ReadPositiveMiB(
            configuration["ContentScanner:ResumeMaxJournalMiB"],
            DefaultMaxJournalBytes);
        _maxDirectoryBytes = Math.Max(
            _maxJournalBytes,
            ReadPositiveMiB(
                configuration["ContentScanner:ResumeMaxDiskMiB"],
                DefaultMaxDirectoryBytes));
    }

    public CliResumeSession OpenSession(string scope, bool resume)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);
        Directory.CreateDirectory(_directoryPath);
        var path = GetJournalPath(scope);
        Cleanup(path);
        return CliResumeSession.Open(path, resume, _maxJournalBytes, _logger);
    }

    public bool HasDurableItems(string scope)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scope);
        return CliResumeSession.HasDurableItems(GetJournalPath(scope), _maxJournalBytes);
    }

    public bool HasDurableItemsByHash(string hash)
        => hash.Length == 32 && hash.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f')
           && CliResumeSession.HasDurableItems(Path.Combine(_directoryPath, $"{hash}.bin"), _maxJournalBytes);

    // Older scans have no connector-scope index. Their journals must still be
    // checked against discovered drives rather than rejected during preflight.
    public bool HasUnindexedJournals(IReadOnlySet<string> indexedHashes)
        => Directory.Exists(_directoryPath) && Directory.EnumerateFiles(_directoryPath, "*.bin")
            .Any(path => !indexedHashes.Contains(Path.GetFileNameWithoutExtension(path)));

    internal string GetReportPath(string id)
    {
        if (id.Length != 8 || !id.All(Uri.IsHexDigit)) throw new ArgumentException("Invalid saved scan ID.", nameof(id));
        return Path.Combine(Path.GetFullPath(_directoryPath), $"scan-{id}.json");
    }

    internal bool IsStatePath(string path)
    {
        var directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_directoryPath)) + Path.DirectorySeparatorChar;
        return path.StartsWith(directory, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    private string GetJournalPath(string scope)
        => Path.Combine(_directoryPath, $"{CliResumeIdentity.Hash(scope)}.bin");

    private void Cleanup(string protectedPath)
    {
        lock (_cleanupLock)
        {
            var now = DateTime.UtcNow;
            var removeExpired = now >= _nextCleanupAtUtc;
            if (removeExpired)
            {
                _nextCleanupAtUtc = now.AddMinutes(10);
            }
            FileInfo[] journals;
            try
            {
                journals = new DirectoryInfo(_directoryPath).GetFiles("*.bin", SearchOption.TopDirectoryOnly);
            }
            catch (Exception exception)
            {
                _logger.LogDebug(exception, "Could not inspect the resume checkpoint directory.");
                return;
            }

            foreach (var journal in journals.Where(file =>
                         removeExpired
                         && !PathsEqual(file.FullName, protectedPath)
                         && now - file.LastWriteTimeUtc > _retention))
            {
                TryDelete(journal);
            }

            journals = journals.Where(file => file.Exists).ToArray();
            var totalBytes = journals.Sum(file => file.Length);
            foreach (var journal in journals
                         .Where(file => !PathsEqual(file.FullName, protectedPath))
                         .OrderBy(file => file.LastWriteTimeUtc))
            {
                if (totalBytes <= _maxDirectoryBytes)
                {
                    break;
                }

                var length = journal.Length;
                if (TryDelete(journal))
                {
                    totalBytes -= length;
                }
            }
        }
    }

    private bool TryDelete(FileInfo journal)
    {
        try
        {
            journal.Delete();
            _logger.LogDebug("Removed expired or excess resume checkpoint {Path}.", journal.FullName);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            _logger.LogDebug(exception, "Could not remove resume checkpoint {Path}.", journal.FullName);
            return false;
        }
    }

    private static bool PathsEqual(string left, string right)
        => string.Equals(
            Path.GetFullPath(left),
            Path.GetFullPath(right),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static int ReadPositiveInt(string? value, int fallback, int maximum)
        => int.TryParse(value, out var parsed) && parsed > 0
            ? Math.Min(parsed, maximum)
            : fallback;

    private static long ReadPositiveMiB(string? value, long fallbackBytes)
        => int.TryParse(value, out var parsed) && parsed > 0
            ? checked((long)Math.Min(parsed, 16 * 1024) * 1024 * 1024)
            : fallbackBytes;
}

internal sealed class CliResumeSession : IAsyncDisposable
{
    private static ReadOnlySpan<byte> CurrentMagic => "SIFTRES3"u8;
    private static ReadOnlySpan<byte> LegacyMagic => "SIFTRES2"u8;
    private const int SlotSize = sizeof(ulong) * 3;
    private const int HeaderSize = 8 + (SlotSize * 2);
    private const int RecordSize = 16;
    private const int StageRecordThreshold = 16_384;
    private const ulong SlotChecksumSalt = 0x5349465452455333;
    private static readonly TimeSpan CommitInterval = TimeSpan.FromSeconds(30);

    private readonly FileStream _stream;
    private readonly HashSet<CliResumeFingerprint> _completed;
    private readonly System.Threading.Lock _completedLock = new();
    private readonly List<CliResumeFingerprint> _pending = new(StageRecordThreshold);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Stopwatch _sinceCommit = Stopwatch.StartNew();
    private readonly ILogger _logger;
    private readonly long _maxRecords;
    private long _committedRecords;
    private long _stagedRecords;
    private ulong _generation;
    private bool _capacityWarningWritten;
    private bool _disposed;

    private CliResumeSession(
        FileStream stream,
        HashSet<CliResumeFingerprint> completed,
        long committedRecords,
        ulong generation,
        long maxRecords,
        ILogger logger)
    {
        _stream = stream;
        _completed = completed;
        _committedRecords = committedRecords;
        _stagedRecords = committedRecords;
        _generation = generation;
        _maxRecords = maxRecords;
        _logger = logger;
    }

    public int CompletedCount
    {
        get { lock (_completedLock) return _completed.Count; }
    }

    internal static CliResumeSession Open(string path, bool resume, long maxJournalBytes, ILogger logger)
    {
        if (!resume && File.Exists(path))
        {
            File.Delete(path);
        }

        var completed = new HashSet<CliResumeFingerprint>();
        var stream = new FileStream(
            path,
            FileMode.OpenOrCreate,
            FileAccess.ReadWrite,
            FileShare.Read,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            var maxRecords = Math.Max(1, (maxJournalBytes - HeaderSize) / RecordSize);
            ulong generation = 1;
            if (stream.Length == 0)
            {
                WriteSnapshot(stream, completed, generation);
            }
            else if (!TryLoad(stream, completed, maxRecords, out generation, out var requiresRewrite))
            {
                logger.LogWarning("Resume checkpoint {Path} was invalid and has been reset.", path);
                completed.Clear();
                generation = 1;
                WriteSnapshot(stream, completed, generation);
            }
            else if (requiresRewrite)
            {
                logger.LogWarning(
                    "Resume checkpoint {Path} used an older format or exceeded the configured size and has been compacted.",
                    path);
                generation = 1;
                WriteSnapshot(stream, completed, generation);
            }
            else
            {
                stream.SetLength(checked(HeaderSize + (completed.Count * RecordSize)));
                stream.Position = stream.Length;
            }

            try
            {
                File.SetLastWriteTimeUtc(path, DateTime.UtcNow);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                logger.LogDebug(exception, "Could not update resume checkpoint access time for {Path}.", path);
            }

            return new CliResumeSession(
                stream,
                completed,
                completed.Count,
                generation,
                maxRecords,
                logger);
        }
        catch
        {
            try
            {
                stream.Dispose();
            }
            catch (Exception exception)
            {
                logger.LogDebug(exception, "Could not close failed resume checkpoint {Path}.", path);
            }
            throw;
        }
    }

    internal static bool HasDurableItems(string path, long maxJournalBytes)
    {
        if (!File.Exists(path)) return false;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.SequentialScan);
        var completed = new HashSet<CliResumeFingerprint>();
        var maxRecords = Math.Max(1, (maxJournalBytes - HeaderSize) / RecordSize);
        return TryLoad(stream, completed, maxRecords, out _, out _) && completed.Count > 0;
    }

    public bool Contains(FileScanCandidate candidate)
        => ContainsFingerprint(CliResumeIdentity.ForFile(candidate));

    public bool ContainsRemote(string driveConnectionId, string itemId, string path, long? size, string? version = null)
        => ContainsFingerprint(CliResumeIdentity.ForRemoteItem(driveConnectionId, itemId, path, size, version));

    private bool ContainsFingerprint(CliResumeFingerprint fingerprint)
    {
        lock (_completedLock) return _completed.Contains(fingerprint);
    }

    // System.Threading.Lock scopes must stay in synchronous methods.
    private bool TryAddCompletedFingerprint(CliResumeFingerprint fingerprint, out bool capacityExceeded)
    {
        lock (_completedLock)
        {
            capacityExceeded = false;
            if (!_completed.Add(fingerprint)) return false;
            if (_completed.Count <= _maxRecords) return true;

            _completed.Remove(fingerprint);
            capacityExceeded = true;
            return false;
        }
    }

    private void ClearCompletedFingerprints()
    {
        lock (_completedLock) _completed.Clear();
    }

    public ValueTask MarkCompletedAsync(
        FileScanCandidate candidate,
        Func<CancellationToken, Task> beforeCommit,
        CancellationToken cancellationToken)
        => MarkCompletedAsync(CliResumeIdentity.ForFile(candidate), beforeCommit, cancellationToken);

    public ValueTask MarkRemoteCompletedAsync(
        string driveConnectionId,
        string itemId,
        string path,
        long? size,
        Func<CancellationToken, Task> beforeCommit,
        CancellationToken cancellationToken,
        string? version = null)
        => MarkCompletedAsync(
            CliResumeIdentity.ForRemoteItem(driveConnectionId, itemId, path, size, version),
            beforeCommit,
            cancellationToken);

    public async ValueTask CommitAsync(
        Func<CancellationToken, Task> beforeCommit,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            await CommitCoreAsync(beforeCommit, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            ClearCompletedFingerprints();
            _pending.Clear();
            _committedRecords = 0;
            _stagedRecords = 0;
            _generation = 1;
            cancellationToken.ThrowIfCancellationRequested();
            WriteSnapshot(_stream, _completed, _generation);
            _sinceCommit.Restart();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await _stream.DisposeAsync();
        _gate.Dispose();
    }

    private async ValueTask MarkCompletedAsync(
        CliResumeFingerprint fingerprint,
        Func<CancellationToken, Task> beforeCommit,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (!TryAddCompletedFingerprint(fingerprint, out var capacityExceeded))
            {
                if (capacityExceeded && !_capacityWarningWritten)
                {
                    _capacityWarningWritten = true;
                    _logger.LogWarning(
                        "The resume journal reached its configured size limit. The scan will continue, but items beyond the limit may be repeated after an interruption.");
                }

                return;
            }

            _pending.Add(fingerprint);
            if (_pending.Count >= StageRecordThreshold)
            {
                await StagePendingAsync(cancellationToken);
            }

            if (_sinceCommit.Elapsed >= CommitInterval)
            {
                await CommitCoreAsync(beforeCommit, cancellationToken);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async ValueTask CommitCoreAsync(
        Func<CancellationToken, Task> beforeCommit,
        CancellationToken cancellationToken)
    {
        if (_pending.Count == 0 && _stagedRecords == _committedRecords)
        {
            return;
        }

        await beforeCommit(cancellationToken);
        await StagePendingAsync(cancellationToken);
        _generation++;
        var slot = CreateSlot(_generation, checked((ulong)_stagedRecords));
        _stream.Position = GetSlotOffset(_generation);
        await _stream.WriteAsync(slot, cancellationToken);
        _stream.Flush(flushToDisk: true);
        _committedRecords = _stagedRecords;
        _stream.Position = checked(HeaderSize + (_stagedRecords * RecordSize));
        _sinceCommit.Restart();
    }

    private async ValueTask StagePendingAsync(CancellationToken cancellationToken)
    {
        if (_pending.Count == 0)
        {
            return;
        }

        var length = checked(_pending.Count * RecordSize);
        var buffer = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            var span = buffer.AsSpan(0, length);
            for (var index = 0; index < _pending.Count; index++)
            {
                var destination = span.Slice(index * RecordSize, RecordSize);
                BinaryPrimitives.WriteUInt64LittleEndian(destination, _pending[index].First);
                BinaryPrimitives.WriteUInt64LittleEndian(destination[sizeof(ulong)..], _pending[index].Second);
            }

            _stream.Position = checked(HeaderSize + (_stagedRecords * RecordSize));
            await _stream.WriteAsync(buffer.AsMemory(0, length), cancellationToken);
            _stagedRecords += _pending.Count;
            _pending.Clear();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, length));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool TryLoad(
        FileStream stream,
        HashSet<CliResumeFingerprint> completed,
        long maxRecords,
        out ulong generation,
        out bool requiresRewrite)
    {
        generation = 1;
        requiresRewrite = false;
        if (stream.Length < 8)
        {
            return false;
        }

        Span<byte> magic = stackalloc byte[8];
        stream.Position = 0;
        if (stream.Read(magic) != magic.Length)
        {
            return false;
        }

        long committedRecords;
        var recordsOffset = HeaderSize;
        if (magic.SequenceEqual(LegacyMagic))
        {
            if ((stream.Length - LegacyMagic.Length) % RecordSize != 0)
            {
                return false;
            }

            committedRecords = (stream.Length - LegacyMagic.Length) / RecordSize;
            recordsOffset = LegacyMagic.Length;
            requiresRewrite = true;
        }
        else if (magic.SequenceEqual(CurrentMagic))
        {
            if (stream.Length < HeaderSize)
            {
                return false;
            }

            Span<byte> slots = stackalloc byte[SlotSize * 2];
            if (stream.Read(slots) != slots.Length)
            {
                return false;
            }

            var first = ReadSlot(slots[..SlotSize]);
            var second = ReadSlot(slots[SlotSize..]);
            var selected = SelectNewestValidSlot(first, second);
            if (selected is null || selected.Value.Count > (ulong)((long.MaxValue - HeaderSize) / RecordSize))
            {
                return false;
            }

            generation = selected.Value.Generation;
            committedRecords = checked((long)selected.Value.Count);
            if (stream.Length < checked(HeaderSize + (committedRecords * RecordSize)))
            {
                return false;
            }
        }
        else
        {
            return false;
        }

        var recordsToLoad = Math.Min(committedRecords, maxRecords);
        requiresRewrite |= recordsToLoad != committedRecords;
        stream.Position = recordsOffset;
        Span<byte> record = stackalloc byte[RecordSize];
        for (long index = 0; index < recordsToLoad; index++)
        {
            if (stream.Read(record) != RecordSize)
            {
                return false;
            }

            completed.Add(new CliResumeFingerprint(
                BinaryPrimitives.ReadUInt64LittleEndian(record),
                BinaryPrimitives.ReadUInt64LittleEndian(record[sizeof(ulong)..])));
        }

        return true;
    }

    private static void WriteSnapshot(
        FileStream stream,
        IReadOnlyCollection<CliResumeFingerprint> completed,
        ulong generation)
    {
        stream.SetLength(0);
        Span<byte> header = stackalloc byte[HeaderSize];
        CurrentMagic.CopyTo(header);
        CreateSlot(generation, checked((ulong)completed.Count)).CopyTo(header[GetSlotOffset(generation)..]);
        stream.Write(header);

        const int batchRecords = 16_384;
        var buffer = ArrayPool<byte>.Shared.Rent(batchRecords * RecordSize);
        try
        {
            var bufferedRecords = 0;
            foreach (var fingerprint in completed)
            {
                var destination = buffer.AsSpan(bufferedRecords * RecordSize, RecordSize);
                BinaryPrimitives.WriteUInt64LittleEndian(destination, fingerprint.First);
                BinaryPrimitives.WriteUInt64LittleEndian(destination[sizeof(ulong)..], fingerprint.Second);
                bufferedRecords++;
                if (bufferedRecords == batchRecords)
                {
                    stream.Write(buffer, 0, bufferedRecords * RecordSize);
                    bufferedRecords = 0;
                }
            }

            if (bufferedRecords > 0)
            {
                stream.Write(buffer, 0, bufferedRecords * RecordSize);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }

        stream.Flush(flushToDisk: true);
        stream.Position = stream.Length;
    }

    private static byte[] CreateSlot(ulong generation, ulong count)
    {
        var slot = new byte[SlotSize];
        BinaryPrimitives.WriteUInt64LittleEndian(slot, generation);
        BinaryPrimitives.WriteUInt64LittleEndian(slot.AsSpan(sizeof(ulong)), count);
        BinaryPrimitives.WriteUInt64LittleEndian(
            slot.AsSpan(sizeof(ulong) * 2),
            ~(generation ^ count ^ SlotChecksumSalt));
        return slot;
    }

    private static ResumeSlot? ReadSlot(ReadOnlySpan<byte> slot)
    {
        var generation = BinaryPrimitives.ReadUInt64LittleEndian(slot);
        var count = BinaryPrimitives.ReadUInt64LittleEndian(slot[sizeof(ulong)..]);
        var checksum = BinaryPrimitives.ReadUInt64LittleEndian(slot[(sizeof(ulong) * 2)..]);
        return generation > 0 && checksum == ~(generation ^ count ^ SlotChecksumSalt)
            ? new ResumeSlot(generation, count)
            : null;
    }

    private static ResumeSlot? SelectNewestValidSlot(ResumeSlot? first, ResumeSlot? second)
        => first is null
            ? second
            : second is null || first.Value.Generation >= second.Value.Generation
                ? first
                : second;

    private static int GetSlotOffset(ulong generation)
        => 8 + (generation % 2 == 1 ? 0 : SlotSize);

    private readonly record struct ResumeSlot(ulong Generation, ulong Count);
}

internal readonly record struct CliResumeFingerprint(ulong First, ulong Second);

internal static class CliResumeIdentity
{
    // These Windows x64 releases used Core's build ID for the same bundled rules.
    internal const string BundledRulesFromLegacyReleases = "2aaaeea92969a64e0cc111d4b3da6b112c8c41903babdddab99841ce33ff1260";
    // Removing the rule-level LLM switch preserves detection. LLM scans version their validation separately.
    private const string BundledRulesWithEquivalentDefaults = "ef42e3d1f68de7c876f2fa0fcc5f1d57aedfa6e668dd371224ca9380053c92fe";
    private static readonly (string Fingerprint, string Release)[] LegacyWindowsRuleFingerprints =
    [
        ("f69c2648bcbc4bf5ba0f39b173b89859", "v0.1.73"),
        ("76bfef42f3534acf87f5384f26e9f149", "v0.1.72"),
        ("3eb2436cfd814213b3a0fe637ca3a92f", "v0.1.68")
    ];

    internal static string Hash(string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(bytes, digest);
            return Convert.ToHexString(digest[..16]).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static CliResumeFingerprint ForFile(FileScanCandidate candidate)
        => CreateFingerprint(
            candidate.Path,
            candidate.Name,
            candidate.Size,
            candidate.Modified.ToUniversalTime().Ticks,
            candidate.IsDirectory ? "directory" : "file");

    internal static CliResumeFingerprint ForRemoteItem(
        string driveConnectionId,
        string itemId,
        string path,
        long? size,
        string? version = null)
        => CreateFingerprint(driveConnectionId, itemId, size ?? -1, 0,
            version is null ? path : $"{path}\0{version}");

    internal static string CreateRuleFingerprint(string? rulesPath)
    {
        if (string.IsNullOrWhiteSpace(rulesPath))
        {
            using var bundledHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            // Bump this version when scanner behavior changes require a fresh pass.
            Append(bundledHash, "bundled-rules-v1");
            var assembly = typeof(Classifier).Assembly;
            foreach (var resource in CliRuleCatalogLoader.GetBundledResourceNames(assembly))
            {
                Append(bundledHash, resource);
                using var stream = assembly.GetManifestResourceStream(resource)
                    ?? throw new InvalidOperationException($"Embedded resource '{resource}' was not found.");
                using var buffer = new MemoryStream();
                stream.CopyTo(buffer);
                var text = Encoding.UTF8.GetString(buffer.ToArray()).Replace("\r\n", "\n").Replace('\r', '\n');
                bundledHash.AppendData(Encoding.UTF8.GetBytes(text));
            }
            var fingerprint = Convert.ToHexString(bundledHash.GetHashAndReset()).ToLowerInvariant();
            return fingerprint == BundledRulesWithEquivalentDefaults ? BundledRulesFromLegacyReleases : fingerprint;
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var root = Path.GetFullPath(rulesPath);
        foreach (var file in Directory.EnumerateFiles(root, "*.json", SearchOption.AllDirectories)
                     .OrderBy(path => path, StringComparer.OrdinalIgnoreCase))
        {
            Append(hash, Path.GetRelativePath(root, file).Replace('\\', '/'));
            hash.AppendData(File.ReadAllBytes(file));
        }

        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    internal static string ApplyMetadataRegexVersion(string fingerprint, IEnumerable<Classifier> classifiers)
    {
        // Earlier versions inferred literal matching for some metadata rules. Version only catalogs affected by that change.
        var changed = DataPolicyConventions.EnumerateClassifiers(classifiers).Any(classifier =>
            classifier.Matches?.Any(match => !match.IsLiteral && (match.Target switch
            {
                RuleTarget.FileExtension or RuleTarget.ShareName => match.Patterns is { Count: > 0 },
                RuleTarget.FileName or RuleTarget.DirectoryName or RuleTarget.DirectoryPath => match.Patterns?.Any(
                    pattern => pattern is not null && !ClassifierConventions.LooksLikeRegexPattern(pattern)) == true,
                _ => false
            })) == true);

        if (!changed) return fingerprint;

        return VersionRuleFingerprint(fingerprint, "metadata-regex-v2");
    }

    internal static string VersionRuleFingerprint(string fingerprint, string version)
    {
        var bytes = Encoding.UTF8.GetBytes($"{version}\0{fingerprint}");
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    internal static IReadOnlyList<(string Fingerprint, string? Release)> GetCompatibleRuleFingerprints(
        string providerName, string? rulesPath, string currentFingerprint, bool includeLegacyCandidates = false,
        IReadOnlyList<string>? legacyFingerprints = null)
    {
        if (includeLegacyCandidates)
        {
            var candidates = new List<(string, string?)> { (currentFingerprint, null) };
            foreach (var fingerprint in legacyFingerprints ?? []) candidates.Add((fingerprint, null));
            if (candidates.All(candidate => candidate.Item1 != BundledRulesFromLegacyReleases))
                candidates.Add((BundledRulesFromLegacyReleases, null));
            foreach (var candidate in LegacyWindowsRuleFingerprints) candidates.Add(candidate);
            return candidates;
        }
        if (!providerName.Equals(Stratus.Sift.Core.CommonConstants.ConnectorProviders.Atlassian, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrWhiteSpace(rulesPath)
            || currentFingerprint != BundledRulesFromLegacyReleases)
        {
            return [(currentFingerprint, null)];
        }

        return [(currentFingerprint, null), .. LegacyWindowsRuleFingerprints];
    }

    internal static bool RulesMatch(string saved, string current) => saved == current
        || (current == BundledRulesFromLegacyReleases && LegacyWindowsRuleFingerprints.Any(candidate => candidate.Fingerprint == saved));

    internal static string CreateFilesystemScope(
        FileSystemScanTarget target,
        string rootPath,
        string ruleFingerprint,
        bool includeBinary,
        CliLlmOptions? llmOptions,
        CliWindowsCredential? credential,
        bool strictKerberos,
        IPAddress? dnsServer,
        Stratus.Sift.Scanner.Models.ScanOptions? contentOptions = null)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(hash, "filesystem-v2");
        Append(hash, target.Mode.ToString());
        Append(hash, Path.GetFullPath(rootPath).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        Append(hash, ruleFingerprint);
        Append(hash, includeBinary.ToString());
        if (includeBinary) { Append(hash, "binary-extraction-v4"); Append(hash, CliContentOptions.Fingerprint(contentOptions)); }
        Append(hash, strictKerberos.ToString());
        Append(hash, dnsServer?.ToString() ?? "system-dns");
        AppendLlmSettings(hash, llmOptions);
        Append(hash, credential?.QualifiedUserName ?? $"current:{Environment.UserDomainName}\\{Environment.UserName}");
        Append(hash, credential?.UsesNtHash == true
            ? Convert.ToHexString(credential.NtHash!)
            : credential?.Password ?? string.Empty);
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    internal static string CreateConnectorScope(
        string providerName,
        IReadOnlyDictionary<string, string> configuration,
        string runtimeIdentity,
        string ruleFingerprint,
        bool includeBinary,
        CliLlmOptions? llmOptions,
        Stratus.Sift.Scanner.Models.ScanOptions? contentOptions = null)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Append(hash, providerName.Equals(Stratus.Sift.Core.CommonConstants.ConnectorProviders.Microsoft365, StringComparison.OrdinalIgnoreCase)
            ? "connector-m365-v10"
            : "connector-v2");
        Append(hash, providerName);
        Append(hash, runtimeIdentity);
        Append(hash, ruleFingerprint);
        Append(hash, includeBinary.ToString());
        if (includeBinary) { Append(hash, "binary-extraction-v4"); Append(hash, CliContentOptions.Fingerprint(contentOptions)); }
        AppendLlmSettings(hash, llmOptions);
        foreach (var item in configuration.OrderBy(item => item.Key, StringComparer.OrdinalIgnoreCase))
        {
            Append(hash, item.Key.ToUpperInvariant());
            Append(hash, item.Value.Trim());
        }

        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    private static void AppendLlmSettings(IncrementalHash hash, CliLlmOptions? options)
    {
        Append(hash, options?.Enabled == true ? "llm" : "no-llm");
        Append(hash, options?.SensitiveOnly == true ? "sensitive-only" : "all-findings");
        Append(hash, options?.OllamaModel ?? string.Empty);
        if (options?.Enabled != true) return;

        Append(hash, "llm-thinking-v1");
        Append(hash, options.ThinkingLevel.ToString());
        if (options.Filter is { } filter)
        {
            Append(hash, OllamaLlmClassifierValidator.FilterPromptVersion);
            Append(hash, filter);
        }
    }

    private static CliResumeFingerprint CreateFingerprint(
        string first,
        string second,
        long firstNumber,
        long secondNumber,
        string final)
    {
        var byteCount = checked(
            Encoding.UTF8.GetByteCount(first)
            + Encoding.UTF8.GetByteCount(second)
            + Encoding.UTF8.GetByteCount(final)
            + (sizeof(long) * 2)
            + 3);
        var buffer = ArrayPool<byte>.Shared.Rent(byteCount);
        try
        {
            var offset = 0;
            Write(first);
            Write(second);
            BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset), firstNumber);
            offset += sizeof(long);
            BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(offset), secondNumber);
            offset += sizeof(long);
            Write(final);

            Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(buffer.AsSpan(0, offset), digest);
            return new CliResumeFingerprint(
                BinaryPrimitives.ReadUInt64LittleEndian(digest),
                BinaryPrimitives.ReadUInt64LittleEndian(digest[sizeof(ulong)..]));

            void Write(string value)
            {
                offset += Encoding.UTF8.GetBytes(value, buffer.AsSpan(offset));
                buffer[offset++] = 0;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, byteCount));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void Append(IncrementalHash hash, string value)
    {
        var byteCount = Encoding.UTF8.GetByteCount(value);
        var buffer = ArrayPool<byte>.Shared.Rent(byteCount + 1);
        try
        {
            var written = Encoding.UTF8.GetBytes(value, buffer);
            buffer[written] = 0;
            hash.AppendData(buffer.AsSpan(0, written + 1));
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, written + 1));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
