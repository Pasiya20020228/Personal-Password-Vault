"""Additional Authenticated Data (AAD) builders.

AAD is not secret, but it is authenticated by AES-GCM: changing a single bit
of the AAD makes decryption fail. Personal Vault binds every ciphertext to its
purpose, format version and owning object ID, so a ciphertext cannot be copied
to another record, another vault, or another wrapper version and still open.

Format (documented in docs/SECURITY.md):

    pvault|<purpose>|v<format version>|<canonical context JSON>
"""

from __future__ import annotations

from pvault.security.crypto import KdfParams
from pvault.security.encoding import b64e, canonical_json

AAD_FORMAT_VERSION = 1


def account_aad(account_id: str, schema_version: int = 1) -> bytes:
    """AAD for an encrypted account record."""
    if not account_id:
        raise ValueError("account_id is required")
    return f"pvault|account|v{schema_version}|{account_id}".encode("utf-8")


def sync_secret_aad(name: str) -> bytes:
    """AAD for a sync secret (for example a WebDAV app password) stored locally.

    The secret is encrypted under the vault DEK, which is unique per vault, and
    bound to its purpose name so one stored secret cannot be swapped for another.
    """
    if not isinstance(name, str) or not name or "|" in name:
        raise ValueError("A non-empty secret name without '|' is required")
    return f"pvault|sync_secret|v1|{name}".encode("utf-8")


def key_wrapper_aad(
    *,
    vault_id: str,
    wrapper_version: int,
    kdf: str,
    salt: bytes,
    kdf_params: KdfParams,
) -> bytes:
    """AAD for a master-password key wrapper.

    Binds the wrapper to its vault, version and KDF parameters so that a
    wrapper cannot be replayed into a different vault or silently downgraded.
    """
    if not vault_id or wrapper_version < 1:
        raise ValueError("vault_id and a positive wrapper_version are required")
    context = canonical_json(
        {
            "aad_format": AAD_FORMAT_VERSION,
            "vault_id": vault_id,
            "wrapper_version": wrapper_version,
            "kdf": kdf,
            "salt": b64e(salt),
            "kdf_params": kdf_params.to_dict(),
        }
    )
    return b"pvault|key_wrapper|v1|" + context
