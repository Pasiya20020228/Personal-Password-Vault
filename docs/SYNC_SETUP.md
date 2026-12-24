# Sync & Backup Setup

Personal Vault 0.3.1 has no Google/OAuth dependency. It stores the vault in one encrypted JSON file:

`PersonalVault.vault.json`

## Option 1: a synced folder

Place the file in a folder already synced by OneDrive, Google Drive, Dropbox, a
network share or a paid sync provider. Enter the complete file path in
**Settings > Sync & Backup**.

The app creates the file when it is first synced. Only ciphertext, public key
wrapper metadata and bookkeeping are written. Do not copy a plaintext database
or master password.

## Option 2: WebDAV

Use an HTTPS address and an app password for a WebDAV provider. A trailing `/`
means “folder”; Personal Vault appends `PersonalVault.vault.json`.

Examples of compatible provider types include Nextcloud, pCloud, Koofr and
InfiniCLOUD. Provider setup, account security and compatibility must be verified
by the user; no real provider integration has been exercised yet.

In the app, enter:

- WebDAV address (HTTPS only)
- Username
- App password (not the normal account password)

The app password is encrypted under the vault DEK in local config. It is not
stored plaintext and is removed if sync is disconnected.

## Export / restore

**Save a copy** writes an encrypted snapshot. The restore screen can read it
from a Windows file path or mobile file picker, or preview/download it from
WebDAV.

A restored device stays locked until the user enters the original master password
(or the latest password that wrapped the key on another device).

## Limits

- Sync is manual: press **Sync now**.
- The Android secure credential store is not implemented yet.
- Real WebDAV interoperability, paid-provider sync, and APK builds require
  provider credentials and a completed Android toolchain.
- The encrypted file does not hide metadata such as record IDs or timestamps.
