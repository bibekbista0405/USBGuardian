using System.Text.Json;

namespace USBGuardian.Recovery.Transactions;

/// <summary>Read-only journal discovery. It intentionally does not automatically move/delete files.</summary>
public sealed class TransactionReviewService
{
    public IReadOnlyList<TransactionReview> Scan(string root)
    {
        if (!Directory.Exists(root)) return [];
        var reviews = new List<TransactionReview>();
        foreach (var file in Directory.EnumerateFiles(root, "*.txn", SearchOption.AllDirectories))
        {
            try
            {
                var journal = JsonSerializer.Deserialize<TransactionJournal>(File.ReadAllText(file));
                if (journal is null) { reviews.Add(new(file, "Unreadable", "Journal is empty or invalid; manual review required.")); continue; }
                var sourceExists = Directory.Exists(journal.SourceFolder);
                var stagedExists = Directory.Exists(journal.StagedOriginal);
                var tempVaultExists = File.Exists(journal.TemporaryVault);
                var finalVaultExists = File.Exists(journal.FinalVault);
                var assessment = journal.Phase switch
                {
                    "Encrypting" => "Incomplete encryption; original folder is expected to remain intact. Verify paths before cleanup.",
                    "Encrypted" => "Temporary encrypted vault exists; verification/commit may not have finished.",
                    "OriginalStaged" => "Original is staged. Check final vault and staged plaintext before deciding recovery.",
                    "VaultFinalized" or "PlaintextCleanupPending" => "Vault may be committed; staged plaintext cleanup may be pending.",
                    "Completed" => "Completed transaction journal remains; verify before removing it.",
                    _ => "Unknown transaction phase; manual review required."
                };
                reviews.Add(new(file, journal.Phase, assessment, sourceExists, stagedExists, tempVaultExists, finalVaultExists));
            }
            catch (Exception ex) { reviews.Add(new(file, "Error", "Could not read journal: " + ex.GetType().Name)); }
        }
        return reviews;
    }
}
public sealed record TransactionReview(string JournalPath, string Phase, string Assessment, bool SourceFolderExists = false, bool StagedOriginalExists = false, bool TemporaryVaultExists = false, bool FinalVaultExists = false);
internal sealed class TransactionJournal { public string SourceFolder { get; set; } = ""; public string StagedOriginal { get; set; } = ""; public string TemporaryVault { get; set; } = ""; public string FinalVault { get; set; } = ""; public string Phase { get; set; } = ""; public string? LastError { get; set; } }
