namespace USBGuardian.Vault;

public sealed class VaultAuthenticationException : Exception
{
    public VaultAuthenticationException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class VaultFormatException : Exception
{
    public VaultFormatException(string message, Exception? inner = null) : base(message, inner) { }
}
