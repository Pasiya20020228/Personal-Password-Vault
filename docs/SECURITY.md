# Security

Personal Vault 0.3.1 uses client-side cryptography and an encrypted JSON vault
file. No Google/OAuth dependency remains.

## Cryptography

- Master password: never stored or written to the vault file.
- KEK: Argon2id with a unique random salt and versioned KDF parameters.
- DEK: random 256-bit key, unique per vault.
- Records: AES-256-GCM with a unique random nonce and AAD.
- Wrapping: AES-256-GCM wraps the DEK separately, preserving account ciphertext
  across master-password changes.
- Vault file: only ciphertext, key-wrapper public metadata, IDs and timestamps
  are stored. Account plaintext never crosses the storage boundary.

## Encrypted vault file

The file format is:

- Format marker `personal-vault`, version `1`
- Four sections: `VaultRecords`, `VaultConfig`, `RecoveryMetadata`, `SyncMetadata`
- Maximum size: 16 MiB

The `RecoveryMetadata` section is reserved for Phase 5 and is not populated by
existing recovery flows.

## Sync storage

- Synced-folder/local file: atomic temp file + `fsync` + `os.replace`, plus a
  SHA-256 content token for optimistic concurrency.
- WebDAV: HTTPS only, app password in Basic auth, conditional PUT with ETags,
  streaming 16 MiB cap, and status/network retry handling.
- WebDAV app passwords are AES-GCM sealed under the vault DEK in local config.

## Threat boundaries

The storage provider or synced-folder operator can see:

- the vault-file structure
- record count and tombstones
- timestamps, IDs and device names
- public key-wrapper and KDF metadata

They cannot derive plaintext account fields or the master password from the
ciphertext alone, assuming the password has sufficient entropy and the device
has not been compromised.

## Deferred / unverified

- Real-provider end-to-end sync
- Android Keystore-backed credential storage
- Biometrics
- OTP/recovery backend
- Independent security audit
- APK/EXE signing and real cross-device smoke tests
