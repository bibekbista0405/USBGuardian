# USB Guardian — Phase 2

Phase 2 adds a real encrypted vault container and keeps the Phase 1 WPF dashboard, removable-drive detection, folder selection, and theme switching.

## Implemented in this source
- AES-256-GCM authenticated encryption
- Random 256-bit master key generated independently per vault
- Argon2id PIN-based key derivation (64 MiB, 3 iterations, parallelism 2)
- Master-key wrapping using a PIN-derived key
- Encrypted manifest with relative file paths, sizes, chunk counts and SHA-256 hashes
- Authenticated 4 MiB file chunks, each with a fresh random 96-bit nonce and 128-bit tag
- Multiple independent `.ugvault` files
- Lock workflow writes a temporary vault, fully decrypts/verifies it while originals remain, stages the original folder by same-volume rename, finalizes the vault, then removes the staged plaintext
- Unlock restores into a temporary sibling directory and only renames into the requested empty destination after all authentication and hashes pass
- Rejects symlinks/reparse points and path traversal
- Existing destination files are never overwritten
- Progress reporting and basic automated tests

## Important operational limitations
- **This is a Phase 2 development build, not yet a security-audited product.**
- Phase 3 recovery questions, recovery PIN, and backup/restore UI are not implemented yet.
- Phase 4 persistent activity history and a full crash-recovery UI are not implemented yet. A transaction journal is written beside the source folder during lock operations. If power is lost mid-transaction, inspect the journal and any `.ug-staged-*` / `.creating-*` artifacts manually; automatic journal reconciliation is still future work.
- The lock workflow requires enough free space for the encrypted vault plus a full temporary verification restore. It intentionally retains the original folder until the verification pass succeeds. Staging the original folder is performed beside the source so the rename stays on the source volume, even if the vault destination is on another drive.
- After the vault is finalized, original plaintext cleanup is attempted. If cleanup fails, the application reports the remaining staged plaintext location and retains a transaction journal; do not share the USB until this is resolved.
- USB flash storage wear-leveling means deleting originals cannot guarantee forensic erasure.
- Current removable-drive discovery uses `DriveType.Removable`; some USB SSDs and flash devices report as fixed disks and may not appear in the detected count.
- PIN minimum is 8 characters. Prefer a long, unique passphrase. A short numeric PIN is not suitable for offline-resistant vault security.
- This build uses .NET 10 and a third-party Argon2 implementation from NuGet. Keep dependencies updated and obtain an independent cryptographic review before storing high-value data.

## Build requirements
- Windows 10/11
- .NET 10 SDK
- NuGet package restore access

## Build and run
```powershell
dotnet restore
dotnet run
```

## Run tests
```powershell
dotnet test Tests/USBGuardian.Tests.csproj
```

## Publish portable Windows executable
```powershell
dotnet publish -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true
```

## Vault format outline
- Magic: `UGVAULT2`
- Version and Argon2id parameters
- Salt + nonce + wrapped master key + GCM tag
- Encrypted manifest nonce/length/ciphertext/tag
- For each manifest file, a sequence of records: plaintext chunk length, random nonce, GCM tag, ciphertext
- 4 MiB chunks except the final chunk of each file
- AAD binds the vault version, file index, chunk index and chunk length

## Git commit message
```text
feat(usb-guardian): add authenticated chunked vault encryption
```
