# Roadmap

## Status summary

| Phase | Status |
|---|---|
| 1 - Local vault and UI | Complete |
| 2 - Biometrics / platform security | Integrated later, not complete |
| 3 - Encrypted JSON file sync (file + WebDAV) | Backend, UI and automated tests implemented; real providers pending |
| 4 - Biometrics | Deferred |
| 5 - OTP/recovery | Deferred |
| 6 - `.vaultbackup` format/export/restore | Deferred; export of the current `.vault.json` implemented |
| 7 - Security testing/builds | In progress |

## Phase 3 - vault file sync

Implemented:

- `PersonalVault.vault.json` format and strict schema checks
- Atomic local file writes with SHA-256 optimistic concurrency
- HTTPS WebDAV GET/conditional PUT, retries, size limits and error mapping
- Encrypted JSON file merge engine with tombstones and conflict copies
- `Sync & Backup` UI for local/synced-file and WebDAV targets
- Export and restore preview/restore for file bytes and WebDAV
- WebDAV app-password encryption under the vault DEK

Not yet verified:

- A real paid or free WebDAV provider
- Android secure credential storage
- APK build and APK-to-EXE cross-device sync
- Periodic/background sync
