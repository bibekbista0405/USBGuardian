using System.Security.Cryptography;
using USBGuardian.Crypto;
using USBGuardian.Recovery;
using USBGuardian.Vault;
using Xunit;

namespace USBGuardian.Tests;

public sealed class VaultServiceTests
{
    [Fact]
    public void PinKeyDerivation_RejectsShortPin()
    {
        Assert.Throws<ArgumentException>(() => PinKeyDerivation.Derive("1234", PinKeyDerivation.CreateSalt()));
    }

    [Fact]
    public void PinKeyDerivation_SamePinAndSaltProducesSameKey()
    {
        var salt = PinKeyDerivation.CreateSalt();
        var a = PinKeyDerivation.Derive("correct-horse-7", salt);
        var b = PinKeyDerivation.Derive("correct-horse-7", salt);
        try { Assert.Equal(a, b); }
        finally
        {
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
        }
    }

    [Fact]
    public void PinKeyDerivation_DifferentSaltsProduceDifferentKeys()
    {
        var a = PinKeyDerivation.Derive("correct-horse-7", PinKeyDerivation.CreateSalt());
        var b = PinKeyDerivation.Derive("correct-horse-7", PinKeyDerivation.CreateSalt());
        try { Assert.NotEqual(a, b); }
        finally
        {
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
        }
    }

    [Fact]
    public async Task Vault_RoundTripsNestedFilesAndEmptyFiles()
    {
        var root = Path.Combine(Path.GetTempPath(), "ug-test-" + Guid.NewGuid().ToString("N"));
        var source = Path.Combine(root, "source");
        var restored = Path.Combine(root, "restored");
        var vault = Path.Combine(root, "test.ugvault");
        Directory.CreateDirectory(Path.Combine(source, "nested"));
        Directory.CreateDirectory(root);
        await File.WriteAllTextAsync(Path.Combine(source, "nested", "hello.txt"), "USB Guardian test payload");
        await File.WriteAllBytesAsync(Path.Combine(source, "empty.bin"), []);
        var service = new VaultService();

        try
        {
            // LockFolderAsync removes source only after verification. Restore into a fresh folder.
            await service.LockFolderAsync(source, vault, "correct-horse-7");
            await service.UnlockVaultAsync(vault, restored, "correct-horse-7");
            Assert.Equal("USB Guardian test payload", await File.ReadAllTextAsync(Path.Combine(restored, "nested", "hello.txt")));
            Assert.Empty(await File.ReadAllBytesAsync(Path.Combine(restored, "empty.bin")));
            Assert.False(Directory.Exists(source));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public async Task Vault_RejectsWrongPinWithoutChangingVault()
    {
        var root = Path.Combine(Path.GetTempPath(), "ug-test-" + Guid.NewGuid().ToString("N"));
        var source = Path.Combine(root, "source");
        var vault = Path.Combine(root, "test.ugvault");
        Directory.CreateDirectory(source);
        Directory.CreateDirectory(root);
        await File.WriteAllTextAsync(Path.Combine(source, "file.txt"), "secret");
        var service = new VaultService();
        try
        {
            await service.LockFolderAsync(source, vault, "correct-horse-7");
            var before = await File.ReadAllBytesAsync(vault);
            await Assert.ThrowsAsync<VaultAuthenticationException>(() =>
                service.UnlockVaultAsync(vault, Path.Combine(root, "restored"), "wrong-pin-99"));
            Assert.Equal(before, await File.ReadAllBytesAsync(vault));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }
    [Fact]
    public void RecoveryAnswers_NormalizeCaseAndWhitespace() => Assert.Equal(RecoveryKeyProtector.NormalizeAnswer(" hello "), RecoveryKeyProtector.NormalizeAnswer("HELLO"));
    [Fact]
    public void RecoveryWrap_RoundTripsMasterKey() { var salt=RandomNumberGenerator.GetBytes(16); var ans=new[]{"one","two","three","four"}; var k=RecoveryKeyProtector.DeriveRecoveryKey("recovery-pin-123",ans,salt); var master=RandomNumberGenerator.GetBytes(32); var slot=RecoveryKeyProtector.WrapMasterKey(k,master); var restored=RecoveryKeyProtector.UnwrapMasterKey(k,slot.nonce,slot.wrappedMasterKey,slot.tag); Assert.Equal(master,restored); }
    [Fact]
    public void RecoveryWrap_WrongCredentialFails() { var salt=RandomNumberGenerator.GetBytes(16);var ans=new[]{"one","two","three","four"};var k=RecoveryKeyProtector.DeriveRecoveryKey("recovery-pin-123",ans,salt);var master=RandomNumberGenerator.GetBytes(32);var slot=RecoveryKeyProtector.WrapMasterKey(k,master);var wrong=RecoveryKeyProtector.DeriveRecoveryKey("wrong-pin-123",ans,salt);Assert.Throws<CryptographicException>(()=>RecoveryKeyProtector.UnwrapMasterKey(wrong,slot.nonce,slot.wrappedMasterKey,slot.tag)); }

}

public sealed class Phase4Tests
{
    [Fact]
    public async Task ActivityLog_RecordsAndReadsRecentEntries()
    {
        var root = Path.Combine(Path.GetTempPath(), "ug-activity-" + Guid.NewGuid().ToString("N"));
        var log = new USBGuardian.Activity.ActivityLog(Path.Combine(root, "history.jsonl"));
        try { await log.RecordAsync("Test", "Success", "vault.ugvault"); var records = await log.ReadRecentAsync(); Assert.Single(records); Assert.Equal("Success", records[0].Outcome); }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
