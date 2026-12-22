# Architecture

Personal Vault is a local-first Flet application. It uses one shared UI codebase
for Windows and Android, with this layering:

```text
UI (app/views/components)
  -> core (VaultService, account workflows)
  -> security / database
  -> cloud (encrypted vault file sync)
```

## Packages

- `pvault/core`: unlocked vault state and account operations
- `pvault/security`: KDF, AES-GCM, nonce, wrapper and encoding primitives
- `pvault/database`: SQLite schema and repositories
- `pvault/cloud/models`: vault-file constants and public sync models
- `pvault/cloud/vault_file`: JSON document validation and gateway
- `pvault/cloud/stores`: local file and HTTPS WebDAV storage
- `pvault/cloud/sync`: two-device merge engine
- `pvault/cloud/service`: UI-facing sync, export and restore orchestration

## Vault file

One portable JSON file is the sync unit:

- `format = personal-vault`
- `format_version = 1`
- sections `VaultRecords`, `VaultConfig`, `RecoveryMetadata`, `SyncMetadata`

The `VaultGateway` protocol keeps the merge engine independent of storage:

- `get_info(target)`
- `read_values(target, range)`
- `batch_write_values(target, updates)`

A range is interpreted as an A1-style address over a JSON section.

## Storage backends

`LocalFileStore` writes atomically to the selected path and uses a SHA-256 content
revision token.

`WebDavStore` uses HTTPS only and conditional PUT. It supports ETag revisions,
fallback SHA-256 tokens, retries/backoff, size limits and Basic-auth app
password credentials.

## Two-device merge

The merge engine validates remote vault identity, layout and wrappers, merges
records by record ID/revision/digest, installs remote wrapper versions, and
uses local baseline state to detect modifications. Conflicting account versions
create separate conflict-copy records instead of silently losing data.

## Restore

New-device restore first validates the file/wrapper/records, then installs the
local vault and leaves it locked. A WebDAV app password supplied during restore
is held in memory until unlock, then encrypted under the vault DEK and persisted.
