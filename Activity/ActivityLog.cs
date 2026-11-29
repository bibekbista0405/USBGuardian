using System.Text.Json;

namespace USBGuardian.Activity;

/// <summary>Append-only local activity history. Records operation outcomes, never PINs or answers.</summary>
public sealed class ActivityLog
{
    private readonly string _path;
    private readonly SemaphoreSlim _gate = new(1, 1);
    public ActivityLog(string? path = null) => _path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "USBGuardian", "activity.jsonl");
    public async Task RecordAsync(string operation, string outcome, string? vaultPath = null, string? detail = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(operation) || string.IsNullOrWhiteSpace(outcome)) throw new ArgumentException("Operation and outcome are required.");
        var record = new ActivityRecord(DateTimeOffset.UtcNow, operation, outcome, vaultPath is null ? null : Path.GetFileName(vaultPath), detail);
        var line = JsonSerializer.Serialize(record) + Environment.NewLine;
        await _gate.WaitAsync(ct);
        try { Directory.CreateDirectory(Path.GetDirectoryName(_path)!); await File.AppendAllTextAsync(_path, line, ct); }
        finally { _gate.Release(); }
    }
    public async Task<IReadOnlyList<ActivityRecord>> ReadRecentAsync(int limit = 200, CancellationToken ct = default)
    {
        if (limit is < 1 or > 5000) throw new ArgumentOutOfRangeException(nameof(limit));
        if (!File.Exists(_path)) return [];
        await _gate.WaitAsync(ct);
        try { var lines = await File.ReadAllLinesAsync(_path, ct); return lines.TakeLast(limit).Select(x => JsonSerializer.Deserialize<ActivityRecord>(x)).Where(x => x != null).Cast<ActivityRecord>().Reverse().ToArray(); }
        finally { _gate.Release(); }
    }
}
public sealed record ActivityRecord(DateTimeOffset TimestampUtc, string Operation, string Outcome, string? VaultFile, string? Detail);
