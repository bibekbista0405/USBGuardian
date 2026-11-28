namespace USBGuardian.Vault;

internal static class VaultFormat
{
    public static readonly byte[] Magic = "UGVAULT2"u8.ToArray();
    public const int Version = 2;
    public const int ChunkSize = 4 * 1024 * 1024;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int MasterKeySize = 32;
    public const int MaxManifestBytes = 64 * 1024 * 1024;
    public const int MaxPathChars = 32_768;
}
