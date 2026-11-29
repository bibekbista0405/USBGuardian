# USB Guardian — Phase 4 working delivery

This delivery is based on the Phase 3 working ZIP/source. Phase 4 adds a persistent local activity log for lock/unlock outcomes and a read-only transaction journal review service. The activity log stores operation, outcome, timestamp, vault filename (not full path), and limited error detail; it does not store PINs or recovery answers. Activity History is surfaced through the app UI.

## Important Phase 3 status
Phase 3 is **not fully complete** in this baseline. The recovery derivation and master-key wrapping primitives remain prototypes and are not integrated into the actual v2 vault header. Four questions/recovery PIN persistence, master-key recovery flow, PIN reset, and versioned vault migration are not yet functional. Backup API exists but is not surfaced in UI. Do not rely on recovery for a real vault.

## Phase 4 status
- Persistent activity history for lock/unlock success/failure is wired into the app.
- Activity history display is available in the UI.
- Read-only journal scan/review service added. It deliberately does not automatically rename, delete, or overwrite anything; ambiguous transaction states require manual inspection.
- Phase 2/3 v2 vault format is unchanged.
- Automated tests were added for activity logging. Existing tests are retained.

## Testing
ZIP integrity was checked after packaging. No .NET SDK/compiler was available in this environment, so build, automated tests, Windows runtime/USB-device tests were not run. The journal scanner is a read-only service but is not yet surfaced in dashboard UI. Full crash recovery orchestration, integrity UI, performance benchmarking, and security review remain outstanding.
