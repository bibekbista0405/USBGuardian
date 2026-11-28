using Konscious.Security.Cryptography;
using System.Security.Cryptography;
using System.Text;

namespace USBGuardian.Crypto;

/// <summary>
/// Argon2id PIN key derivation. Parameters are versioned in the vault format.
/// The PIN is never persisted by this class.
/// </summary>
public static class PinKeyDerivation
{
    public const int SaltSize = 16;
    public const int KeySize = 32;
    public const int MemoryKiB = 65536; // 64 MiB
    public const int Iterations = 3;
    public const int DegreeOfParallelism = 2;

    public static byte[] CreateSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    public static byte[] Derive(string pin, byte[] salt)
    {
        ArgumentNullException.ThrowIfNull(pin);
        ArgumentNullException.ThrowIfNull(salt);
        if (pin.Length < 8 || pin.Length > 128)
            throw new ArgumentException("PIN must contain between 8 and 128 characters.", nameof(pin));
        if (salt.Length != SaltSize)
            throw new ArgumentException("Invalid salt length.", nameof(salt));

        var argon2 = new Argon2id(Encoding.UTF8.GetBytes(pin))
        {
            Salt = salt,
            DegreeOfParallelism = DegreeOfParallelism,
            Iterations = Iterations,
            MemorySize = MemoryKiB
        };
        return argon2.GetBytes(KeySize);
    }
}
