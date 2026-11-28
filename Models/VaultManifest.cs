namespace USBGuardian.Models;

public sealed class VaultManifest
{
    public int FormatVersion { get; set; } = 1;
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public List<VaultFileEntry> Files { get; set; } = [];
}

public sealed class VaultFileEntry
{
    public string RelativePath { get; set; } = "";
    public long Length { get; set; }
    public int ChunkCount { get; set; }
    public string Sha256 { get; set; } = "";
}
