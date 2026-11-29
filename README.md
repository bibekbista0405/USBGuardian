# USB Guardian Phase 3 work package

## Format review
Phase 2 uses a v2 header with PIN salt, PIN-wrapped random master key, authenticated encrypted manifest, then AES-GCM file chunks. The master key is distinct from the PIN-derived key.

## Added
- Recovery-answer normalization and four-answer + recovery-PIN Argon2id derivation prototype (96 MiB, 4 iterations, parallelism 2).
- AES-GCM master-key wrap/unwrap primitives.
- Non-overwriting verified backup/restore API for existing v2 vaults: authenticate source, stage copy, compare bytes, verify staged copy, and finalize without overwrite.
- Added unit test source for normalization and wrapping.

## Not integrated/not complete
- Recovery questions and recovery PIN are not persisted in the v2 vault; these are crypto primitives only.
- No question setup UI, recovery UI, recovery slot migration, actual master-key recovery or PIN reset is implemented.
- Backup APIs are not connected to dashboard controls.
- The v2 format and main vault operations remain unchanged; compatibility is preserved.

## Build and test
Windows 10/11 and .NET 10 SDK. `dotnet restore`, `dotnet test Tests/USBGuardian.Tests.csproj`, `dotnet run`. Build/tests were not run in this environment; ZIP integrity was checked.

Commit: `feat(usb-guardian): add verified backup and recovery primitives`
