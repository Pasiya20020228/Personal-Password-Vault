# Personal Vault

A local-first, cross-platform password manager for Windows and Android. Version
0.3.1 replaces Google Sheets sync with an encrypted JSON vault file that can
live in a synced folder or on HTTPS WebDAV.

## Security model

- Argon2id derives the KEK from the master password.
- A random 256-bit DEK encrypts account records independently with AES-256-GCM.
- Unique random nonces and per-record AAD protect each record.
- Master-password changes re-wrap the DEK; they do not re-encrypt accounts.
- The portable JSON file contains ciphertext, key-wrapper metadata and
  bookkeeping only. It never contains plaintext account fields or the master
  password.
- WebDAV app passwords are encrypted under the vault DEK in local config.

## Storage choices

1. **Synced folder/file:** OneDrive, Google Drive, Dropbox, network shares or
   another local/cloud sync folder.
2. **HTTPS WebDAV:** Nextcloud, pCloud, Koofr, InfiniCLOUD or another WebDAV
   provider using an app password.

See [docs/SYNC_SETUP.md](docs/SYNC_SETUP.md) for setup and current limits. Settings also lets you view the local data folder or migrate the encrypted SQLite database to another folder. The Backup & Restore screen can save an encrypted JSON backup and preview/restore it on a fresh device.

## Download the Windows EXE

The latest packaged Windows build is attached to the [GitHub Releases](https://github.com/Pasiya20020228/Personal-Password-Vault/releases) page as `Personal Vault.exe`. This repository is private, so GitHub access is required to download it.

## Build the Windows EXE

Install dependencies into `.venv`, then run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build_windows.ps1
```

The executable is written to `dist\Personal Vault.exe` and uses the Apple Wallet icon in `assets/PersonalVault.ico`.

## Run locally

```powershell
.\.venv\Scripts\python.exe src\main.py
```

Tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q src tests
```

## Build status

- Windows and Android UI use the shared Flet 1.1.4 codebase.
- Windows EXE packaging requires PyInstaller / Flet packing.
- APK builds require Flutter, Android SDK/JDK and signing configuration.
- No real WebDAV provider or Android build is claimed until it is exercised.

Detailed documentation:

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/SECURITY.md](docs/SECURITY.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
- [docs/RECOVERY_BACKEND_SETUP.md](docs/RECOVERY_BACKEND_SETUP.md)
