"""In-memory stand-ins for the encrypted vault file used by sync tests.

``FakeVaultGateway`` sits on top of the real :class:`VaultFileGateway` and an
in-memory :class:`MemoryStore`. Each target name maps to one vault file. Tests
can inspect the stored JSON document cell by cell (to prove only ciphertext is
present) and mutate it directly (to simulate another device, tampering or
schema drift).
"""

from __future__ import annotations

from typing import Any

from pvault.cloud.errors import CloudApiError, CloudNetworkError
from pvault.cloud.models import (
    ALL_TABS,
    RECORDS_HEADER,
    TAB_RECORDS,
    VAULT_FILE_TITLE,
)
from pvault.cloud.vault_file import (
    MemoryStore,
    VaultDocument,
    VaultFileGateway,
)


class FakeVaultView:
    """Test-facing view of one vault file's JSON document."""

    def __init__(self, gateway: "FakeVaultGateway", target: str) -> None:
        self._gateway = gateway
        self._target = target

    @property
    def _document(self) -> VaultDocument:
        return self._gateway._file(self._target).document

    @property
    def title(self) -> str:
        return self._document.title

    @property
    def tabs(self) -> dict[str, list[list[str]]]:
        return self._document.tabs

    def grid(self, tab: str) -> list[list[str]]:
        return self._document.grid(tab)

    def set_cell(self, tab: str, row: int, col: int, value: str) -> None:
        self._document.set_cell(tab, row, col, value)

    def cell(self, tab: str, row: int, col: int) -> str:
        return self._document.cell(tab, row, col)

    def all_text(self) -> str:
        return self._document.all_text()

    def records(self) -> list[list[str]]:
        """Data rows of VaultRecords padded to the full column width."""
        grid = self.grid(TAB_RECORDS)
        out: list[list[str]] = []
        for line in grid[1:]:
            if not any(cell != "" for cell in line):
                continue
            padded = (list(line) + [""] * len(RECORDS_HEADER))[: len(RECORDS_HEADER)]
            out.append(padded)
        return out

    def record_by_id(self, record_id: str) -> list[str] | None:
        for row in self.records():
            if row[0] == record_id:
                return row
        return None


class FakeVaultGateway:
    """In-memory vault file backend implementing the ``VaultGateway`` protocol."""

    def __init__(self) -> None:
        self._files: dict[str, VaultFileGateway] = {}
        self._stores: dict[str, MemoryStore] = {}
        self.batches: list[list[tuple[str, list[list[str]]]]] = []
        self.written_values: list[str] = []
        self.fail_batch_on: int | None = None  # 1-based write call number
        self.closed = False

    # ------------------------------------------------------------- helpers
    def add_sheet(
        self, target: str, *, title: str = VAULT_FILE_TITLE, headers: bool = True
    ) -> FakeVaultView:
        document = VaultDocument.fresh(title=title)
        if not headers:
            document.tabs = {name: [] for name in ALL_TABS}
        store = MemoryStore(document.to_bytes())
        self._stores[target] = store
        self._files[target] = VaultFileGateway(store)
        return FakeVaultView(self, target)

    def sheet(self, target: str) -> FakeVaultView:
        return FakeVaultView(self, target)

    def _file(self, target: str) -> VaultFileGateway:
        return self._files[target]

    def raw_bytes(self, target: str) -> bytes:
        data, _token = self._stores[target].read()
        assert data is not None
        return data

    def count_batches(self) -> int:
        return len(self.batches)

    # ------------------------------------------------------------- protocol
    def get_info(self, target: str):
        return self._file(target).get_info(target)

    def read_values(self, target: str, range_name: str) -> list[list[str]]:
        return self._file(target).read_values(target, range_name)

    def batch_write_values(
        self, target: str, updates: list[tuple[str, list[list[str]]]]
    ) -> None:
        number = len(self.batches) + 1
        self.batches.append([(r, [list(v) for v in vals]) for r, vals in updates])
        if self.fail_batch_on is not None and number == self.fail_batch_on:
            raise CloudNetworkError("simulated batch failure")
        for _range_name, values in updates:
            for line in values:
                for cell in line:
                    self.written_values.append(str(cell))
        self._file(target).batch_write_values(target, updates)

    def close(self) -> None:
        self.closed = True


class RecordingGateway(FakeVaultGateway):
    """Fake gateway that remembers every value ever written (see base class)."""


class SharedStoreGateway:
    """Gateway over an explicit :class:`MemoryStore` for concurrency tests."""

    def __init__(self, store: MemoryStore) -> None:
        self.store = store
        self.file = VaultFileGateway(store)
        self.writes = 0

    def get_info(self, target: str):
        return self.file.get_info(target)

    def read_values(self, target: str, range_name: str) -> list[list[str]]:
        return self.file.read_values(target, range_name)

    def batch_write_values(
        self, target: str, updates: list[tuple[str, list[list[str]]]]
    ) -> None:
        self.writes += 1
        self.file.batch_write_values(target, updates)


class FakeResponse:
    """Minimal ``requests.Response`` stand-in."""

    def __init__(
        self,
        status_code: int = 200,
        *,
        headers: dict[str, str] | None = None,
        content: bytes = b"",
        chunks: list[bytes] | None = None,
        stream_error: Exception | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.content = content
        self._chunks = chunks
        self._stream_error = stream_error
        self.closed = False

    def iter_content(self, chunk_size: int = 65536):
        if self._stream_error is not None:
            raise self._stream_error
        if self._chunks is not None:
            for chunk in self._chunks:
                yield chunk
        elif self.content:
            yield self.content

    def close(self) -> None:
        self.closed = True


class FakeWebDavServer:
    """In-memory WebDAV server with Basic auth, ETags and conditional PUT.

    Store and service tests can inject ``server.make_session`` as the HTTP
    session. ``script_faults(method, *actions)`` queues failures (an HTTP status
    int or an exception instance) for the next matching requests.
    """

    def __init__(
        self,
        base_url: str = "https://dav.example.com/files/PersonalVault.vault.json",
        username: str = "vault-user",
        password: str = "app-password-123",
    ) -> None:
        self.base_url = base_url
        self.username = username
        self.password = password
        self.files: dict[str, tuple[bytes, str]] = {}
        self.requests: list[dict[str, Any]] = []
        self.faults: dict[str, list[Any]] = {"GET": [], "PUT": []}
        self.omit_etag = False
        self._version = 0
        self.session_closed = False

    # ------------------------------------------------------------- helpers
    def script_faults(self, method: str, *actions: Any) -> None:
        self.faults.setdefault(method.upper(), []).extend(actions)

    def _next_fault(self, method: str) -> Any:
        queue = self.faults.get(method) or []
        return queue.pop(0) if queue else None

    def _authorized(self, auth: Any) -> bool:
        return auth == (self.username, self.password)

    def _etag(self) -> str:
        self._version += 1
        return f'"pv-{self._version}"'

    def fetch(self, url: str) -> bytes | None:
        item = self.files.get(url)
        return item[0] if item else None

    # ------------------------------------------------------------- requests
    def handle_get(self, url: str, auth: Any, headers: Any, **kwargs) -> FakeResponse:
        self.requests.append({"method": "GET", "url": url, "headers": dict(headers or {}), "auth": auth})
        fault = self._next_fault("GET")
        if fault is not None:
            if isinstance(fault, Exception):
                raise fault
            if isinstance(fault, dict):
                return FakeResponse(**fault)
            return FakeResponse(int(fault))
        if not self._authorized(auth):
            return FakeResponse(401)
        item = self.files.get(url)
        if item is None:
            return FakeResponse(404)
        data, etag = item
        response_headers = {"Content-Length": str(len(data))}
        if not self.omit_etag:
            response_headers["ETag"] = etag
        chunks = [data[i : i + 17] for i in range(0, len(data), 17)] or [b""]
        return FakeResponse(200, headers=response_headers, content=data, chunks=chunks)

    def handle_put(
        self, url: str, data: bytes, auth: Any, headers: Any, **kwargs
    ) -> FakeResponse:
        headers = dict(headers or {})
        self.requests.append({"method": "PUT", "url": url, "headers": headers, "auth": auth})
        fault = self._next_fault("PUT")
        if fault is not None:
            if isinstance(fault, Exception):
                raise fault
            if isinstance(fault, dict):
                return FakeResponse(**fault)
            return FakeResponse(int(fault))
        if not self._authorized(auth):
            return FakeResponse(401)
        current = self.files.get(url)
        if headers.get("If-None-Match") == "*" and current is not None:
            return FakeResponse(412)
        if_match = headers.get("If-Match")
        if if_match is not None and (current is None or current[1] != if_match):
            return FakeResponse(412)
        etag = self._etag()
        self.files[url] = (bytes(data), etag)
        response_headers = {} if self.omit_etag else {"ETag": etag}
        return FakeResponse(201 if current is None else 204, headers=response_headers)

    def make_session(self) -> "FakeHttpSession":
        return FakeHttpSession(self)


class FakeHttpSession:
    """Session object handed to :class:`WebDavStore` in tests."""

    def __init__(self, server: FakeWebDavServer) -> None:
        self.server = server
        self.closed = False

    def get(self, url: str, **kwargs) -> FakeResponse:
        return self.server.handle_get(url, **kwargs)

    def put(self, url: str, **kwargs) -> FakeResponse:
        return self.server.handle_put(url, **kwargs)

    def close(self) -> None:
        self.closed = True
        self.server.session_closed = True


class MovingClock:
    """A controllable wall clock that always moves forward."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        self.now += 1.0
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds
