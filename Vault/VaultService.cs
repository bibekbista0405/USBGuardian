using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using USBGuardian.Crypto;
using USBGuardian.Models;

namespace USBGuardian.Vault;

/// <summary>
/// Version 2 vault container. A random 256-bit master key encrypts the manifest
/// and every file chunk with AES-256-GCM. The user's PIN derives a wrapping key
/// using Argon2id; it does not directly encrypt the file data.
/// </summary>
public sealed class VaultService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public event EventHandler<VaultProgressEventArgs>? ProgressChanged;

    public async Task LockFolderAsync(string sourceFolder, string vaultPath, string pin,
        CancellationToken cancellationToken = default)
    {
        sourceFolder = Path.GetFullPath(sourceFolder);
        vaultPath = Path.GetFullPath(vaultPath);
        if (!Directory.Exists(sourceFolder)) throw new DirectoryNotFoundException(sourceFolder);
        if (IsSameOrChild(vaultPath, sourceFolder))
            throw new InvalidOperationException("The vault must be saved outside the folder being protected.");
        if (File.Exists(vaultPath)) throw new IOException("A vault already exists at the destination.");
        if (Directory.Exists(vaultPath)) throw new IOException("The vault destination is a directory.");

        ValidatePin(pin);
        var sourceRoot = new DirectoryInfo(sourceFolder);
        RejectReparsePoints(sourceRoot);
        var files = EnumerateSafeFiles(sourceRoot).ToList();
        if (files.Count == 0) throw new InvalidOperationException("The selected folder contains no files.");

        var parent = Path.GetDirectoryName(vaultPath)!;
        var sourceParent = Path.GetDirectoryName(sourceFolder.TrimEnd(Path.DirectorySeparatorChar))!;
        Directory.CreateDirectory(parent);
        var tempVault = vaultPath + ".creating-" + Guid.NewGuid().ToString("N");
        var verifyRoot = Path.Combine(parent, ".ug-verify-" + Guid.NewGuid().ToString("N"));
        // Stage beside the source so this rename is guaranteed to remain on the
        // source volume, even when the final vault is saved to another drive.
        var stagedOriginal = Path.Combine(sourceParent, "." + Path.GetFileName(sourceFolder) + ".ug-staged-" + Guid.NewGuid().ToString("N"));
        var journalPath = Path.Combine(sourceParent, ".usbguardian-" + Guid.NewGuid().ToString("N") + ".txn");
        var journal = new VaultTransactionJournal
        {
            SourceFolder = sourceFolder,
            StagedOriginal = stagedOriginal,
            TemporaryVault = tempVault,
            FinalVault = vaultPath,
            Phase = "Encrypting"
        };

        byte[] masterKey = RandomNumberGenerator.GetBytes(VaultFormat.MasterKeySize);
        try
        {
            await WriteJournalAsync(journalPath, journal, cancellationToken);
            await WriteVaultAsync(sourceRoot, files, tempVault, pin, masterKey, cancellationToken);
            journal.Phase = "Encrypted";
            await WriteJournalAsync(journalPath, journal, cancellationToken);

            // Full decrypt-to-staging verification while originals are still untouched.
            // Verify by unwrapping the master key from the supplied PIN, not by
            // trusting the in-memory key used during encryption.
            await DecryptCoreAsync(tempVault, verifyRoot, pin, null, cancellationToken, verifyOnly: true);
            if (Directory.Exists(verifyRoot)) Directory.Delete(verifyRoot, recursive: true);

            // Atomic same-volume rename of original folder. No plaintext deletion yet.
            Directory.Move(sourceFolder, stagedOriginal);
            journal.Phase = "OriginalStaged";
            await WriteJournalAsync(journalPath, journal, cancellationToken);

            // Finalize vault by atomic rename in the destination directory.
            File.Move(tempVault, vaultPath);
            TrySetHidden(vaultPath);
            journal.Phase = "VaultFinalized";
            await WriteJournalAsync(journalPath, journal, cancellationToken);

            // Only after vault is finalized and verified do we remove the staged plaintext.
            // If deletion fails, the encrypted vault remains valid and plaintext is left in
            // a hidden staging directory for manual recovery; we never silently discard it.
            try
            {
                Directory.Delete(stagedOriginal, recursive: true);
                journal.Phase = "Completed";
                await WriteJournalAsync(journalPath, journal, cancellationToken);
                File.Delete(journalPath);
            }
            catch (Exception cleanupError)
            {
                journal.Phase = "PlaintextCleanupPending";
                journal.LastError = cleanupError.Message;
                await WriteJournalAsync(journalPath, journal, CancellationToken.None);
                TrySetHidden(stagedOriginal);
                throw new IOException(
                    $"Vault was safely created at '{vaultPath}', but the original folder could not be fully removed. " +
                    $"Plaintext remains in '{stagedOriginal}'. Do not share the drive until you review it.", cleanupError);
            }
        }
        catch
        {
            // Best-effort rollback only when the final vault has not been committed.
            if (!File.Exists(vaultPath) && Directory.Exists(stagedOriginal) && !Directory.Exists(sourceFolder))
                Directory.Move(stagedOriginal, sourceFolder);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            if (Directory.Exists(verifyRoot))
            {
                try { Directory.Delete(verifyRoot, recursive: true); } catch { }
            }
            if (File.Exists(tempVault))
            {
                try { File.Delete(tempVault); } catch { }
            }
            // Keep transaction journal on incomplete states for manual recovery.
        }
    }

    public async Task UnlockVaultAsync(string vaultPath, string destinationFolder, string pin,
        CancellationToken cancellationToken = default)
    {
        vaultPath = Path.GetFullPath(vaultPath);
        destinationFolder = Path.GetFullPath(destinationFolder);
        if (!File.Exists(vaultPath)) throw new FileNotFoundException("Vault not found.", vaultPath);
        if (Directory.Exists(destinationFolder) && Directory.EnumerateFileSystemEntries(destinationFolder).Any())
            throw new IOException("Choose an empty destination folder. Existing files will not be overwritten.");
        if (File.Exists(destinationFolder)) throw new IOException("The destination is a file.");

        var parent = Path.GetDirectoryName(destinationFolder)!;
        Directory.CreateDirectory(parent);
        var tempRestore = destinationFolder + ".restoring-" + Guid.NewGuid().ToString("N");
        try
        {
            await DecryptCoreAsync(vaultPath, tempRestore, pin, null, cancellationToken, verifyOnly: false);
            cancellationToken.ThrowIfCancellationRequested();
            if (Directory.Exists(destinationFolder) && !Directory.EnumerateFileSystemEntries(destinationFolder).Any())
                Directory.Delete(destinationFolder);
            Directory.Move(tempRestore, destinationFolder);
        }
        catch
        {
            if (Directory.Exists(tempRestore))
            {
                try { Directory.Delete(tempRestore, recursive: true); } catch { }
            }
            throw;
        }
    }

    public async Task VerifyVaultAsync(string vaultPath, string pin, CancellationToken cancellationToken = default)
    {
        var temp = Path.Combine(Path.GetTempPath(), "ug-verify-" + Guid.NewGuid().ToString("N"));
        try
        {
            await DecryptCoreAsync(vaultPath, temp, pin, null, cancellationToken, verifyOnly: true);
        }
        finally
        {
            if (Directory.Exists(temp))
            {
                try { Directory.Delete(temp, recursive: true); } catch { }
            }
        }
    }

    private async Task WriteVaultAsync(DirectoryInfo root, List<FileInfo> files, string outputPath,
        string pin, byte[] masterKey, CancellationToken ct)
    {
        var manifest = new VaultManifest();
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            var relative = Path.GetRelativePath(root.FullName, file.FullName).Replace('\\', '/');
            var chunks = checked((int)((file.Length + VaultFormat.ChunkSize - 1) / VaultFormat.ChunkSize));
            manifest.Files.Add(new VaultFileEntry
            {
                RelativePath = relative,
                Length = file.Length,
                ChunkCount = chunks,
                Sha256 = await ComputeSha256Async(file.FullName, ct)
            });
        }

        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);
        if (manifestBytes.Length > VaultFormat.MaxManifestBytes)
            throw new InvalidOperationException("Folder metadata is too large for this vault format.");

        var salt = PinKeyDerivation.CreateSalt();
        var wrapNonce = RandomNumberGenerator.GetBytes(VaultFormat.NonceSize);
        var wrappedKey = new byte[VaultFormat.MasterKeySize];
        var wrapTag = new byte[VaultFormat.TagSize];
        var manifestNonce = RandomNumberGenerator.GetBytes(VaultFormat.NonceSize);
        var manifestCipher = new byte[manifestBytes.Length];
        var manifestTag = new byte[VaultFormat.TagSize];

        var wrappingKey = PinKeyDerivation.Derive(pin, salt);
        try
        {
            using (var aes = new AesGcm(wrappingKey, VaultFormat.TagSize))
                aes.Encrypt(wrapNonce, masterKey, wrappedKey, wrapTag, BuildWrapAad());

            using (var aes = new AesGcm(masterKey, VaultFormat.TagSize))
                aes.Encrypt(manifestNonce, manifestBytes, manifestCipher, manifestTag, BuildManifestAad());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
            CryptographicOperations.ZeroMemory(manifestBytes);
        }

        await using var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.WriteThrough);
        using var writer = new BinaryWriter(output, System.Text.Encoding.UTF8, leaveOpen: true);
        writer.Write(VaultFormat.Magic);
        writer.Write(VaultFormat.Version);
        writer.Write(PinKeyDerivation.MemoryKiB);
        writer.Write(PinKeyDerivation.Iterations);
        writer.Write(PinKeyDerivation.DegreeOfParallelism);
        writer.Write(salt);
        writer.Write(wrapNonce);
        writer.Write(wrappedKey);
        writer.Write(wrapTag);
        writer.Write(manifestNonce);
        writer.Write(manifestCipher.Length);
        writer.Write(manifestCipher);
        writer.Write(manifestTag);
        writer.Flush();

        var buffer = ArrayPool<byte>.Shared.Rent(VaultFormat.ChunkSize);
        try
        {
            for (var fileIndex = 0; fileIndex < files.Count; fileIndex++)
            {
                ct.ThrowIfCancellationRequested();
                var file = files[fileIndex];
                await using var input = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read,
                    VaultFormat.ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long totalRead = 0;
                for (var chunkIndex = 0; chunkIndex < manifest.Files[fileIndex].ChunkCount; chunkIndex++)
                {
                    var wanted = (int)Math.Min(VaultFormat.ChunkSize, file.Length - totalRead);
                    await ReadExactlyAsync(input, buffer.AsMemory(0, wanted), ct);
                    hash.AppendData(buffer, 0, wanted);
                    var nonce = RandomNumberGenerator.GetBytes(VaultFormat.NonceSize);
                    var cipher = new byte[wanted];
                    var tag = new byte[VaultFormat.TagSize];
                    using (var aes = new AesGcm(masterKey, VaultFormat.TagSize))
                        aes.Encrypt(nonce, buffer.AsSpan(0, wanted), cipher, tag,
                            BuildChunkAad(fileIndex, chunkIndex, wanted));
                    writer.Write(wanted);
                    writer.Write(nonce);
                    writer.Write(tag);
                    writer.Write(cipher);
                    totalRead += wanted;
                    CryptographicOperations.ZeroMemory(cipher);
                    Report(fileIndex + 1, files.Count, $"Encrypting {file.Name}");
                }
                if (totalRead != file.Length || !CryptographicOperations.FixedTimeEquals(
                    hash.GetHashAndReset(), Convert.FromHexString(manifest.Files[fileIndex].Sha256)))
                    throw new IOException($"Source file changed while being encrypted: {file.FullName}");
            }
            writer.Flush();
            await output.FlushAsync(ct);
            output.Flush(flushToDisk: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task DecryptCoreAsync(string vaultPath, string destination, string pin, byte[]? knownMasterKey,
        CancellationToken ct, bool verifyOnly)
    {
        ValidatePin(pin);
        await using var input = new FileStream(vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var reader = new BinaryReader(input, System.Text.Encoding.UTF8, leaveOpen: true);

        try
        {
            var magic = reader.ReadBytes(VaultFormat.Magic.Length);
            if (!magic.SequenceEqual(VaultFormat.Magic)) throw new VaultFormatException("Not a supported USB Guardian vault.");
            if (reader.ReadInt32() != VaultFormat.Version) throw new VaultFormatException("Unsupported vault version.");
            var memory = reader.ReadInt32();
            var iterations = reader.ReadInt32();
            var parallelism = reader.ReadInt32();
            if (memory is < 32768 or > 262144 || iterations is < 2 or > 10 || parallelism is < 1 or > 8)
                throw new VaultFormatException("Unsafe or unsupported key-derivation parameters.");

            var salt = ReadExact(reader, PinKeyDerivation.SaltSize);
            var wrapNonce = ReadExact(reader, VaultFormat.NonceSize);
            var wrappedKey = ReadExact(reader, VaultFormat.MasterKeySize);
            var wrapTag = ReadExact(reader, VaultFormat.TagSize);
            var manifestNonce = ReadExact(reader, VaultFormat.NonceSize);
            var manifestLength = reader.ReadInt32();
            if (manifestLength < 0 || manifestLength > VaultFormat.MaxManifestBytes)
                throw new VaultFormatException("Invalid manifest size.");
            var manifestCipher = ReadExact(reader, manifestLength);
            var manifestTag = ReadExact(reader, VaultFormat.TagSize);

            var wrappingKey = DeriveWithStoredParams(pin, salt, memory, iterations, parallelism);
            byte[] masterKey = knownMasterKey ?? new byte[VaultFormat.MasterKeySize];
            try
            {
                if (knownMasterKey is null)
                {
                    using var aesWrap = new AesGcm(wrappingKey, VaultFormat.TagSize);
                    aesWrap.Decrypt(wrapNonce, wrappedKey, wrapTag, masterKey, BuildWrapAad());
                }
                var manifestBytes = new byte[manifestLength];
                using (var aes = new AesGcm(masterKey, VaultFormat.TagSize))
                    aes.Decrypt(manifestNonce, manifestCipher, manifestTag, manifestBytes, BuildManifestAad());

                var manifest = JsonSerializer.Deserialize<VaultManifest>(manifestBytes, JsonOptions)
                    ?? throw new VaultFormatException("Vault manifest is empty.");
                CryptographicOperations.ZeroMemory(manifestBytes);
                ValidateManifest(manifest);

                Directory.CreateDirectory(destination);
                var buffer = ArrayPool<byte>.Shared.Rent(VaultFormat.ChunkSize);
                try
                {
                    for (var fileIndex = 0; fileIndex < manifest.Files.Count; fileIndex++)
                    {
                        ct.ThrowIfCancellationRequested();
                        var entry = manifest.Files[fileIndex];
                        var target = SafeCombine(destination, entry.RelativePath);
                        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        await using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                            VaultFormat.ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
                        long total = 0;
                        for (var chunkIndex = 0; chunkIndex < entry.ChunkCount; chunkIndex++)
                        {
                            var length = reader.ReadInt32();
                            if (length <= 0 || length > VaultFormat.ChunkSize ||
                                (chunkIndex < entry.ChunkCount - 1 && length != VaultFormat.ChunkSize))
                                throw new VaultFormatException("Invalid encrypted chunk length.");
                            var nonce = ReadExact(reader, VaultFormat.NonceSize);
                            var tag = ReadExact(reader, VaultFormat.TagSize);
                            var cipher = ReadExact(reader, length);
                            var plain = new byte[length];
                            try
                            {
                                using var aes = new AesGcm(masterKey, VaultFormat.TagSize);
                                aes.Decrypt(nonce, cipher, tag, plain, BuildChunkAad(fileIndex, chunkIndex, length));
                                await output.WriteAsync(plain, ct);
                                hash.AppendData(plain);
                                total += length;
                            }
                            finally
                            {
                                CryptographicOperations.ZeroMemory(cipher);
                                CryptographicOperations.ZeroMemory(plain);
                            }
                        }
                        await output.FlushAsync(ct);
                        output.Flush(flushToDisk: true);
                        var actualHash = Convert.ToHexString(hash.GetHashAndReset());
                        if (total != entry.Length || !CryptographicOperations.FixedTimeEquals(
                            Convert.FromHexString(actualHash), Convert.FromHexString(entry.Sha256)))
                            throw new VaultAuthenticationException($"File integrity verification failed: {entry.RelativePath}");
                        Report(fileIndex + 1, manifest.Files.Count, $"Verifying {Path.GetFileName(entry.RelativePath)}");
                    }
                    if (input.Position != input.Length)
                        throw new VaultFormatException("Unexpected trailing data in vault.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(buffer);
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrappingKey);
                if (knownMasterKey is null) CryptographicOperations.ZeroMemory(masterKey);
            }
        }
        catch (CryptographicException ex)
        {
            throw new VaultAuthenticationException("PIN is incorrect, or the vault has been modified or corrupted.", ex);
        }
        catch (EndOfStreamException ex)
        {
            throw new VaultFormatException("Vault ended unexpectedly; it may be incomplete or damaged.", ex);
        }
        catch
        {
            throw;
        }
        finally
        {
            if (verifyOnly && Directory.Exists(destination))
            {
                try { Directory.Delete(destination, recursive: true); } catch { }
            }
        }
    }

    private static byte[] DeriveWithStoredParams(string pin, byte[] salt, int memory, int iterations, int parallelism)
    {
        if (pin.Length < 8 || pin.Length > 128) throw new ArgumentException("PIN must contain 8–128 characters.");
        var argon = new Konscious.Security.Cryptography.Argon2id(System.Text.Encoding.UTF8.GetBytes(pin))
        {
            Salt = salt,
            MemorySize = memory,
            Iterations = iterations,
            DegreeOfParallelism = parallelism
        };
        return argon.GetBytes(PinKeyDerivation.KeySize);
    }

    private static void ValidatePin(string pin)
    {
        if (string.IsNullOrWhiteSpace(pin) || pin.Length < 8 || pin.Length > 128)
            throw new ArgumentException("Use a PIN/passphrase between 8 and 128 characters.");
    }

    private static byte[] BuildWrapAad() => System.Text.Encoding.ASCII.GetBytes("USBGuardian|v2|master-key-wrap");
    private static byte[] BuildManifestAad() => System.Text.Encoding.ASCII.GetBytes("USBGuardian|v2|manifest");
    private static byte[] BuildChunkAad(int file, int chunk, int length) =>
        System.Text.Encoding.ASCII.GetBytes($"USBGuardian|v2|file:{file}|chunk:{chunk}|length:{length}");

    private static async Task<string> ComputeSha256Async(string path, CancellationToken ct)
    {
        await using var stream = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(stream, ct);
        return Convert.ToHexString(hash);
    }

    private static IEnumerable<FileInfo> EnumerateSafeFiles(DirectoryInfo root)
    {
        foreach (var directory in root.EnumerateDirectories())
        {
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException($"Symbolic links/reparse points are not supported: {directory.FullName}");
            foreach (var file in EnumerateSafeFiles(directory)) yield return file;
        }
        foreach (var file in root.EnumerateFiles())
        {
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException($"Symbolic links/reparse points are not supported: {file.FullName}");
            yield return file;
        }
    }

    private static void RejectReparsePoints(DirectoryInfo root)
    {
        if ((root.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("The selected folder is a symbolic link or reparse point.");
    }

    private static bool IsSameOrChild(string candidate, string folder)
    {
        var fullCandidate = Path.GetFullPath(candidate).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var fullFolder = Path.GetFullPath(folder).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(fullFolder, StringComparison.OrdinalIgnoreCase);
    }

    private static string SafeCombine(string root, string relative)
    {
        if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative) ||
            relative.Contains(':') || relative.Split('/', '\\').Any(p => p is "" or "." or ".."))
            throw new VaultFormatException("Vault contains an unsafe file path.");
        var fullRoot = Path.GetFullPath(root) + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar)));
        if (!full.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
            throw new VaultFormatException("Vault path escapes the destination folder.");
        return full;
    }

    private static void ValidateManifest(VaultManifest manifest)
    {
        if (manifest.FormatVersion != 1 || manifest.Files.Count > 1_000_000)
            throw new VaultFormatException("Unsupported or unreasonable manifest.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in manifest.Files)
        {
            if (entry.Length < 0 || entry.ChunkCount < 0 ||
                entry.ChunkCount != (int)((entry.Length + VaultFormat.ChunkSize - 1) / VaultFormat.ChunkSize) ||
                entry.Sha256.Length != 64 || !seen.Add(entry.RelativePath))
                throw new VaultFormatException("Invalid file metadata in vault.");
            _ = SafeCombine(Path.GetTempPath(), entry.RelativePath);
        }
    }

    private static byte[] ReadExact(BinaryReader reader, int length)
    {
        var bytes = reader.ReadBytes(length);
        if (bytes.Length != length) throw new EndOfStreamException();
        return bytes;
    }

    private static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[offset..], ct);
            if (read == 0) throw new EndOfStreamException("Source file changed or ended unexpectedly.");
            offset += read;
        }
    }

    private static async Task WriteJournalAsync(string path, VaultTransactionJournal journal, CancellationToken ct)
    {
        var temp = path + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(journal, JsonOptions);
        await using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None,
            4096, FileOptions.Asynchronous | FileOptions.WriteThrough))
        {
            await stream.WriteAsync(bytes, ct);
            await stream.FlushAsync(ct);
            stream.Flush(true);
        }
        File.Move(temp, path, overwrite: true);
    }

    private static void TrySetHidden(string path)
    {
        try { File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.Hidden); } catch { }
    }

    private void Report(int current, int total, string message) =>
        ProgressChanged?.Invoke(this, new VaultProgressEventArgs(current, total, message));
}

public sealed class VaultProgressEventArgs(int current, int total, string message) : EventArgs
{
    public int Current { get; } = current;
    public int Total { get; } = total;
    public string Message { get; } = message;
}

internal sealed class VaultTransactionJournal
{
    public string SourceFolder { get; set; } = "";
    public string StagedOriginal { get; set; } = "";
    public string TemporaryVault { get; set; } = "";
    public string FinalVault { get; set; } = "";
    public string Phase { get; set; } = "";
    public string? LastError { get; set; }
}
