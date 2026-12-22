"""Storage backends for the encrypted JSON vault file.

Two backends are supported:

* :class:`LocalFileStore` — a file on this device, for example inside a folder
  synced by OneDrive, Google Drive, Dropbox or a network share.
* :class:`WebDavStore` — the same JSON file on any HTTPS WebDAV server
  (Nextcloud, pCloud, Koofr, InfiniCLOUD and similar), using an app password.
  It works the same on Windows and Android and needs no OAuth app registration.

Both stores return an opaque *revision token* with every read and require it on
write. That prevents a sync from silently overwriting a file that another
device changed after it was read (``If-Match`` on WebDAV, a content hash check
for local files).
"""

from __future__ import annotations

import hashlib
import os
import random
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit, urlunsplit

import requests

from pvault.cloud.errors import (
    CloudApiError,
    CloudAuthError,
    CloudConfigError,
    CloudNetworkError,
    SyncConflictError,
    SyncSchemaError,
)
from pvault.cloud.models import VAULT_FILE_MAX_BYTES, VAULT_FILE_NAME

DEFAULT_HTTP_TIMEOUT_SECONDS = 20.0
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
_DEFAULT_BACKOFF = 0.4
_MAX_BACKOFF = 4.0


def content_token(data: bytes) -> str:
    """Fallback revision token when a backend has no ETag."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


class VaultFileStore(Protocol):
    """Byte storage with optimistic concurrency control."""

    def read(self) -> tuple[bytes | None, str | None]:
        """Return ``(data, token)``; ``(None, None)`` when the file is absent."""
        ...

    def write(self, data: bytes, expected_token: str | None) -> str:
        """Store ``data`` only if the current token equals ``expected_token``.

        ``expected_token=None`` means "create a new file and fail if one already
        exists". Returns the new revision token.
        """
        ...


# ------------------------------------------------------------------ local file
class LocalFileStore:
    """Atomic JSON file storage on the local filesystem."""

    def __init__(self, path: str | os.PathLike[str], *, max_bytes: int = VAULT_FILE_MAX_BYTES) -> None:
        self._path = Path(path)
        self._max_bytes = max_bytes

    @property
    def path(self) -> Path:
        return self._path

    def read(self) -> tuple[bytes | None, str | None]:
        try:
            if not self._path.exists():
                return None, None
            if not self._path.is_file():
                raise CloudConfigError(
                    "The vault file path points to a folder or a special file, not a file."
                )
            if self._path.stat().st_size > self._max_bytes:
                raise SyncSchemaError(
                    "This file is too large to be a Personal Vault file."
                )
            data = self._path.read_bytes()
        except FileNotFoundError:
            return None, None
        except (CloudConfigError, SyncSchemaError):
            raise
        except OSError:
            raise CloudConfigError(
                "The vault file could not be read. Check that the folder exists and is readable."
            ) from None
        return data, content_token(data)

    def write(self, data: bytes, expected_token: str | None) -> str:
        if len(data) > self._max_bytes:
            raise SyncSchemaError("This file is too large to be a Personal Vault file.")
        current, current_token = self.read()
        if expected_token is None:
            if current is not None:
                raise SyncConflictError(
                    "A file already exists at that path. Sync again to merge with it instead "
                    "of overwriting it."
                )
        elif current is None or current_token != expected_token:
            raise SyncConflictError(
                "The vault file was changed by another program or device while syncing. "
                "Nothing was overwritten; sync again."
            )
        parent = self._path.parent
        if not parent.is_dir():
            raise CloudConfigError("The folder for the vault file does not exist.")
        temp_name: str | None = None
        try:
            fd, temp_name = tempfile.mkstemp(
                prefix="." + self._path.name + ".", suffix=".tmp", dir=str(parent)
            )
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, self._path)
            temp_name = None
        except OSError:
            raise CloudConfigError(
                "The vault file could not be saved. Check free disk space and folder permissions."
            ) from None
        finally:
            if temp_name is not None:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
        return content_token(data)


# --------------------------------------------------------------------- WebDAV
def normalize_webdav_url(value: str) -> str:
    """Validate and normalise a WebDAV address for the vault file.

    * Only ``https://`` is accepted: the app password travels with every request.
    * A trailing slash is treated as a folder; the default file name is appended.
    * Credentials must be entered in their own fields, not inside the URL.
    """
    if not isinstance(value, str) or not value.strip():
        raise CloudConfigError("Enter the WebDAV address of the vault file.")
    text = value.strip()
    try:
        parsed = urlsplit(text)
    except ValueError:
        raise CloudConfigError("That does not look like a valid WebDAV address.") from None
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise CloudConfigError(
            "Use an https:// WebDAV address. Sending your app password over an "
            "unencrypted connection is not allowed."
        )
    if not parsed.hostname:
        raise CloudConfigError("That does not look like a valid WebDAV address.")
    if parsed.username is not None or parsed.password is not None:
        raise CloudConfigError(
            "Enter the WebDAV username and app password in their own fields, not inside the address."
        )
    if parsed.query or parsed.fragment:
        raise CloudConfigError("The WebDAV address must not contain a query string or #fragment.")
    path = parsed.path or "/"
    if path.endswith("/"):
        path += VAULT_FILE_NAME
    netloc = parsed.netloc
    return urlunsplit(("https", netloc, path, "", ""))


def _header(headers: Any, name: str) -> str | None:
    """Case-insensitive header lookup that works for requests and plain dicts."""
    if headers is None:
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        value = getter(name)
        if value:
            return str(value)
    try:
        items = list(headers.items())
    except Exception:
        return None
    target = name.lower()
    for key, value in items:
        if str(key).lower() == target and value:
            return str(value)
    return None


class WebDavStore:
    """HTTPS WebDAV storage for the vault file (GET + conditional PUT)."""

    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        *,
        http_session: Any = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        max_attempts: int = 3,
        backoff_base: float = _DEFAULT_BACKOFF,
        max_backoff: float = _MAX_BACKOFF,
        sleep: Callable[[float], None] = time.sleep,
        random_source: Callable[[], float] = random.random,
        max_bytes: int = VAULT_FILE_MAX_BYTES,
    ) -> None:
        self._url = normalize_webdav_url(url)
        if not isinstance(username, str) or not username.strip():
            raise CloudConfigError("Enter the WebDAV username.")
        if not isinstance(password, str) or not password:
            raise CloudConfigError("Enter the WebDAV app password.")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self._username = username.strip()
        self._password = password
        self._owns_session = http_session is None
        self._session = http_session if http_session is not None else requests.Session()
        self._timeout = timeout
        self._max_attempts = max_attempts
        self._backoff_base = backoff_base
        self._max_backoff = max_backoff
        self._sleep = sleep
        self._random = random_source
        self._max_bytes = max_bytes

    @property
    def url(self) -> str:
        return self._url

    def close(self) -> None:
        if self._owns_session:
            try:
                self._session.close()
            except Exception:
                pass

    def __enter__(self) -> "WebDavStore":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # ------------------------------------------------------------------ read
    def read(self) -> tuple[bytes | None, str | None]:
        for attempt in range(1, self._max_attempts + 1):
            try:
                response = self._session.get(
                    self._url,
                    auth=(self._username, self._password),
                    headers={"Accept": "application/json"},
                    timeout=self._timeout,
                    allow_redirects=True,
                    stream=True,
                )
            except (requests.RequestException, TimeoutError, ConnectionError, OSError):
                if attempt < self._max_attempts:
                    self._sleep(self._backoff_delay(attempt))
                    continue
                raise CloudNetworkError(
                    "Could not reach the WebDAV server. Check your internet connection and try again."
                ) from None

            try:
                status = int(getattr(response, "status_code", 0) or 0)
                if status == 200:
                    try:
                        data = self._read_limited(response)
                    except CloudNetworkError:
                        if attempt < self._max_attempts:
                            self._sleep(self._backoff_delay(attempt))
                            continue
                        raise
                    etag = _header(getattr(response, "headers", None), "ETag")
                    token = f"etag:{etag}" if etag else content_token(data)
                    return data, token
                if status == 404:
                    return None, None
                if status in (401, 403):
                    raise CloudAuthError(
                        "The WebDAV server rejected the username or app password."
                    )
                if status in _RETRYABLE_STATUSES:
                    if attempt < self._max_attempts:
                        self._sleep(self._backoff_delay(attempt))
                        continue
                    raise CloudNetworkError(
                        "The WebDAV server is unavailable right now. Try again in a moment."
                    )
                raise CloudApiError(
                    f"The WebDAV server rejected the request (HTTP {status or 'unknown'})."
                )
            finally:
                self._close_response(response)
        raise CloudNetworkError(
            "Could not reach the WebDAV server. Check your internet connection and try again."
        )

    # ----------------------------------------------------------------- write
    def write(self, data: bytes, expected_token: str | None) -> str:
        if len(data) > self._max_bytes:
            raise SyncSchemaError("This file is too large to be a Personal Vault file.")
        headers: dict[str, str] = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        }
        if expected_token is None:
            headers["If-None-Match"] = "*"
        elif expected_token.startswith("etag:"):
            headers["If-Match"] = expected_token[len("etag:"):]
        # Without an ETag from the server there is no safe precondition header;
        # the write is attempted and the next sync merges by content.
        try:
            response = self._session.put(
                self._url,
                data=data,
                auth=(self._username, self._password),
                headers=headers,
                timeout=self._timeout,
                allow_redirects=True,
            )
        except (requests.RequestException, TimeoutError, ConnectionError, OSError):
            raise CloudNetworkError(
                "Could not upload the vault file to the WebDAV server. Check your internet "
                "connection and sync again."
            ) from None
        try:
            status = int(getattr(response, "status_code", 0) or 0)
            if status in (200, 201, 204):
                etag = _header(getattr(response, "headers", None), "ETag")
                return f"etag:{etag}" if etag else content_token(data)
            if status == 412:
                raise SyncConflictError(
                    "The vault file changed on the WebDAV server while syncing. Nothing was "
                    "overwritten; sync again."
                )
            if status in (401, 403):
                raise CloudAuthError(
                    "The WebDAV server rejected the username or app password."
                )
            if status in (404, 409):
                raise CloudApiError(
                    "The WebDAV folder was not found. Check the address and make sure the "
                    "folder exists."
                )
            if status == 413:
                raise CloudApiError("The vault file is too large for this WebDAV server.")
            if status == 507:
                raise CloudApiError("The WebDAV storage is full.")
            if status == 429 or status in _RETRYABLE_STATUSES:
                raise CloudNetworkError(
                    "The WebDAV server is unavailable right now. Try again in a moment."
                )
            raise CloudApiError(
                f"The WebDAV server rejected the upload (HTTP {status or 'unknown'})."
            )
        finally:
            self._close_response(response)

    # -------------------------------------------------------------- internals
    def _read_limited(self, response: Any) -> bytes:
        declared = _header(getattr(response, "headers", None), "Content-Length")
        if declared:
            try:
                if int(declared.strip()) > self._max_bytes:
                    raise SyncSchemaError(
                        "The vault file on the WebDAV server is too large to be a Personal Vault file."
                    )
            except ValueError:
                pass
        iterator = getattr(response, "iter_content", None)
        if callable(iterator):
            chunks = bytearray()
            try:
                for chunk in iterator(chunk_size=65536):
                    if not chunk:
                        continue
                    if len(chunks) + len(chunk) > self._max_bytes:
                        raise SyncSchemaError(
                            "The vault file on the WebDAV server is too large to be a "
                            "Personal Vault file."
                        )
                    chunks.extend(chunk)
            except SyncSchemaError:
                raise
            except (requests.RequestException, TimeoutError, ConnectionError, OSError):
                raise CloudNetworkError(
                    "The download from the WebDAV server was interrupted. Try again."
                ) from None
            return bytes(chunks)
        content = bytes(getattr(response, "content", b"") or b"")
        if len(content) > self._max_bytes:
            raise SyncSchemaError(
                "The vault file on the WebDAV server is too large to be a Personal Vault file."
            )
        return content

    def _backoff_delay(self, attempt: int) -> float:
        base = min(self._max_backoff, self._backoff_base * (2 ** (attempt - 1)))
        jitter = 0.5 + 0.5 * max(0.0, min(1.0, float(self._random())))
        return base * jitter

    @staticmethod
    def _close_response(response: Any) -> None:
        close = getattr(response, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass
