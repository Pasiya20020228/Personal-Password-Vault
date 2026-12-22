"""Encrypted JSON vault file sync and backup.

Layers:
* :mod:`pvault.cloud.vault_file` - the portable JSON vault document, its format
  validation and the gateway the merge engine reads and writes.
* :mod:`pvault.cloud.stores` - where the file lives: a local path (for example
  inside a folder synced by OneDrive, Google Drive or Dropbox) or an HTTPS
  WebDAV server. Both enforce optimistic concurrency on writes.
* :mod:`pvault.cloud.sync` - the encrypted merge engine (push, pull,
  tombstones, conflict copies, tamper/schema checks).
* :mod:`pvault.cloud.service` - orchestration used by the UI (sync, export
  copy, new-device restore, encrypted WebDAV credential storage).

The vault file only ever holds ciphertext, nonces, public key-wrapper data and
bookkeeping metadata. See ``docs/SYNC_SETUP.md`` for the layout, storage
options and setup steps.
"""
