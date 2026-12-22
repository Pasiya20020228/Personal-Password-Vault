"""Errors raised by the encrypted vault file sync layer.

Messages are written for the user and never include passwords, WebDAV
credentials, plaintext account fields or raw server responses. The UI shows
``str(exc)`` for :class:`CloudError` and keeps unexpected exceptions generic.
"""

from __future__ import annotations


class CloudError(Exception):
    """Base class for every sync / storage failure."""


class CloudConfigError(CloudError):
    """The sync target (file path or WebDAV settings) is missing or invalid."""


class CloudAuthError(CloudError):
    """The WebDAV server rejected the username or app password."""


class CloudNetworkError(CloudError):
    """The WebDAV server could not be reached or is temporarily unavailable."""


class CloudApiError(CloudError):
    """The WebDAV server answered with an unexpected error response."""


class SyncError(CloudError):
    """A sync could not be completed safely."""


class SyncSchemaError(SyncError):
    """The file is not a Personal Vault file, uses a newer format or has a wrong layout."""


class SyncRemoteVaultError(SyncError):
    """The vault file belongs to a different vault than the local one."""


class SyncTamperError(SyncError):
    """A record or wrapper in the vault file failed validation or authentication."""


class SyncConflictError(SyncError):
    """Two devices changed the same vault file at the same time, or created
    different key wrappers with the same version."""
