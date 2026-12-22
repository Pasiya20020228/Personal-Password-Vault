"""Encrypted JSON vault file: document format, range parsing and storage backends.

No network is used: local files live in ``tmp_path`` and WebDAV requests go to
the in-memory fake server in ``cloud_fakes.py``.
"""

from __future__ import annotations

import json

import pytest
import requests

from cloud_fakes import FakeResponse, FakeWebDavServer
from pvault.cloud.errors import (
    CloudApiError,
    CloudAuthError,
    CloudConfigError,
    CloudNetworkError,
    SyncConflictError,
    SyncSchemaError,
)
from pvault.cloud.models import (
    ALL_TABS,
    CONFIG_HEADER,
    RANGE_CONFIG,
    RANGE_RECORDS,
    RECORDS_HEADER,
    SYNC_HEADER,
    TAB_CONFIG,
    TAB_RECORDS,
    TAB_RECOVERY,
    TAB_SYNC,
    VAULT_FILE_FORMAT,
    VAULT_FILE_MAX_BYTES,
    VAULT_FILE_NAME,
    VAULT_FILE_TITLE,
    column_letter,
    header_range,
    range_for_row,
)
from pvault.cloud.ranges import col_index, parse_range
from pvault.cloud.stores import (
    LocalFileStore,
    WebDavStore,
    content_token,
    normalize_webdav_url,
)
from pvault.cloud.vault_file import (
    MemoryStore,
    VaultDocument,
    VaultFileGateway,
    fresh_tabs,
)


def payload(**overrides):
    base = {
        "format": VAULT_FILE_FORMAT,
        "format_version": 1,
        "title": "Personal Vault",
        "tabs": fresh_tabs(),
    }
    base.update(overrides)
    return base


def as_bytes(data) -> bytes:
    return json.dumps(data).encode("utf-8")


# ------------------------------------------------------------------ document
def test_document_roundtrip_and_defaults():
    doc = VaultDocument.fresh()
    assert doc.title == VAULT_FILE_TITLE
    assert tuple(doc.tabs) == ALL_TABS
    assert doc.tabs[TAB_RECORDS] == [list(RECORDS_HEADER)]
    assert doc.tabs[TAB_CONFIG] == [list(CONFIG_HEADER)]
    assert doc.tabs[TAB_SYNC] == [list(SYNC_HEADER)]
    assert doc.tabs[TAB_RECOVERY] == [list(CONFIG_HEADER)]

    doc.set_cell(TAB_RECORDS, 2, 1, "rec-1")
    doc.set_cell(TAB_RECORDS, 2, 3, "hello")
    parsed = VaultDocument.from_bytes(doc.to_bytes())
    assert parsed == doc
    assert parsed.cell(TAB_RECORDS, 2, 1) == "rec-1"
    assert parsed.cell(TAB_RECORDS, 2, 3) == "hello"
    assert parsed.cell(TAB_RECORDS, 99, 99) == ""
    assert "rec-1\t\thello" in parsed.all_text()
    raw = json.loads(doc.to_bytes().decode("utf-8"))
    assert raw["format"] == "personal-vault"
    assert raw["format_version"] == 1
    assert raw["title"] == "Personal Vault"
    assert set(raw["tabs"]) == set(ALL_TABS)


def test_document_copy_is_independent():
    doc = VaultDocument.fresh()
    clone = doc.copy()
    clone.set_cell(TAB_RECORDS, 2, 1, "x")
    assert doc.cell(TAB_RECORDS, 2, 1) == ""


def test_document_blank_title_falls_back():
    assert VaultDocument.fresh(title="").title == VAULT_FILE_TITLE
    parsed = VaultDocument.from_bytes(as_bytes(payload(title="   ")))
    assert parsed.title == VAULT_FILE_TITLE
    parsed = VaultDocument.from_bytes(as_bytes(payload(title=None)))
    assert parsed.title == VAULT_FILE_TITLE


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"\xff\xfe",
        b"[]",
        b"null",
        as_bytes(payload(format="other")),
        as_bytes(payload(format_version=2)),
        as_bytes(payload(format_version=0)),
        as_bytes(payload(format_version="1")),
        as_bytes(payload(format_version=True)),
        as_bytes(payload(title=123)),
        as_bytes(payload(tabs=[])),
        as_bytes(payload(tabs={"VaultRecords": []})),
        as_bytes(payload(tabs={**fresh_tabs(), TAB_RECORDS: "nope"})),
        as_bytes(payload(tabs={**fresh_tabs(), TAB_RECORDS: ["nope"]})),
        as_bytes(payload(tabs={**fresh_tabs(), TAB_RECORDS: [[1]]})),
        as_bytes(payload(tabs={**fresh_tabs(), "": []})),
    ],
)
def test_document_rejects_invalid_files(data):
    with pytest.raises(SyncSchemaError):
        VaultDocument.from_bytes(data)


def test_document_rejects_non_bytes_and_oversize():
    with pytest.raises(SyncSchemaError):
        VaultDocument.from_bytes("text")  # type: ignore[arg-type]
    with pytest.raises(SyncSchemaError):
        VaultDocument.from_bytes(b" " * (VAULT_FILE_MAX_BYTES + 1))


def test_document_newer_format_mentions_version():
    with pytest.raises(SyncSchemaError) as info:
        VaultDocument.from_bytes(as_bytes(payload(format_version=7)))
    assert "7" in str(info.value)


# -------------------------------------------------------------------- ranges
def test_column_letters():
    assert column_letter(1) == "A"
    assert column_letter(11) == "K"
    assert column_letter(26) == "Z"
    assert column_letter(27) == "AA"
    assert column_letter(52) == "AZ"
    assert column_letter(53) == "BA"
    with pytest.raises(ValueError):
        column_letter(0)


def test_col_index_and_range_helpers():
    assert col_index("A") == 1
    assert col_index("K") == 11
    assert col_index("aa") == 27
    assert range_for_row(TAB_RECORDS, 4, 11) == "VaultRecords!A4:K4"
    assert header_range(TAB_CONFIG, 3) == "VaultConfig!A1:C1"


def test_parse_range():
    assert parse_range(RANGE_RECORDS) == ("VaultRecords", 1, 11, 1, None)
    assert parse_range(RANGE_CONFIG) == ("VaultConfig", 1, 3, 1, None)
    assert parse_range("VaultRecords!A5:K5") == ("VaultRecords", 1, 11, 5, 5)
    assert parse_range("VaultConfig!B2:C3") == ("VaultConfig", 2, 3, 2, 3)
    assert parse_range("SyncMetadata!A:E") == ("SyncMetadata", 1, 5, 1, None)
    for bad in ("", "VaultRecords", "!A1", "VaultRecords!", "VaultRecords!1", "VaultRecords!K:A",
                "VaultRecords!A5:K4"):
        with pytest.raises(ValueError):
            parse_range(bad)


# -------------------------------------------------------------------- stores
def test_memory_store_optimistic_concurrency():
    store = MemoryStore()
    assert store.read() == (None, None)
    token = store.write(b"one", None)
    assert token == content_token(b"one")
    assert store.read() == (b"one", token)
    with pytest.raises(SyncConflictError):
        store.write(b"two", None)
    with pytest.raises(SyncConflictError):
        store.write(b"two", "sha256:stale")
    token2 = store.write(b"two", token)
    assert store.read() == (b"two", token2)


def test_local_file_store_create_read_update(tmp_path):
    path = tmp_path / VAULT_FILE_NAME
    store = LocalFileStore(path)
    assert store.path == path
    assert store.read() == (None, None)

    token = store.write(b'{"a":1}', None)
    assert token == content_token(b'{"a":1}')
    assert store.read() == (b'{"a":1}', token)
    assert sorted(p.name for p in tmp_path.iterdir()) == [VAULT_FILE_NAME]

    # Creating again fails without touching the existing file.
    with pytest.raises(SyncConflictError):
        store.write(b"other", None)
    assert path.read_bytes() == b'{"a":1}'

    # A stale token is rejected and nothing is overwritten.
    with pytest.raises(SyncConflictError):
        store.write(b"stale", "sha256:" + "0" * 64)
    assert path.read_bytes() == b'{"a":1}'

    token2 = store.write(b'{"a":2}', token)
    assert store.read() == (b'{"a":2}', token2)
    assert sorted(p.name for p in tmp_path.iterdir()) == [VAULT_FILE_NAME]


def test_local_file_store_rejects_folders_missing_parent_and_oversize(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    with pytest.raises(CloudConfigError):
        LocalFileStore(folder).read()
    with pytest.raises(CloudConfigError):
        LocalFileStore(folder).write(b"x", None)

    missing = tmp_path / "nope" / "vault.json"
    with pytest.raises(CloudConfigError):
        LocalFileStore(missing).write(b"x", None)
    assert not missing.parent.exists()

    small = LocalFileStore(tmp_path / "v.json", max_bytes=10)
    with pytest.raises(SyncSchemaError):
        small.write(b"x" * 11, None)
    assert not (tmp_path / "v.json").exists()
    big_path = tmp_path / "big.json"
    big_path.write_bytes(b"x" * 11)
    small_big = LocalFileStore(big_path, max_bytes=10)
    with pytest.raises(SyncSchemaError):
        small_big.read()


# ------------------------------------------------------------------- WebDAV
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "https://dav.example.com/remote.php/dav/files/me/",
            f"https://dav.example.com/remote.php/dav/files/me/{VAULT_FILE_NAME}",
        ),
        (
            "https://dav.example.com/remote.php/dav/files/me/custom.json",
            "https://dav.example.com/remote.php/dav/files/me/custom.json",
        ),
        ("https://dav.example.com", f"https://dav.example.com/{VAULT_FILE_NAME}"),
        (
            "  HTTPS://DAV.Example.com:8443/x/  ",
            f"https://DAV.Example.com:8443/x/{VAULT_FILE_NAME}",
        ),
    ],
)
def test_normalize_webdav_url(text, expected):
    assert normalize_webdav_url(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "not a url",
        "http://dav.example.com/x/",
        "ftp://dav.example.com/x/",
        "https:///nohost",
        "https://user:pass@dav.example.com/x/",
        "https://user@dav.example.com/x/",
        "https://dav.example.com/x/?a=1",
        "https://dav.example.com/x/#frag",
    ],
)
def test_normalize_webdav_url_rejects_unsafe_or_invalid(text):
    with pytest.raises(CloudConfigError):
        normalize_webdav_url(text)


def make_store(server: FakeWebDavServer, **kwargs) -> WebDavStore:
    kwargs.setdefault("sleep", lambda seconds: None)
    kwargs.setdefault("random_source", lambda: 0.0)
    return WebDavStore(
        server.base_url,
        server.username,
        server.password,
        http_session=server.make_session(),
        **kwargs,
    )


def test_webdav_constructor_validates_input():
    with pytest.raises(CloudConfigError):
        WebDavStore("http://x/y", "u", "p")
    with pytest.raises(CloudConfigError):
        WebDavStore("https://x/y", " ", "p")
    with pytest.raises(CloudConfigError):
        WebDavStore("https://x/y", "u", "")
    with pytest.raises(ValueError):
        WebDavStore("https://x/y", "u", "p", max_attempts=0)
    # An injected session is not owned, so close() leaves it open.
    server = FakeWebDavServer()
    store = WebDavStore(server.base_url, "u", "p", http_session=server.make_session())
    session = store._session
    store.close()
    assert session.closed is False


def test_webdav_read_missing_and_present():
    server = FakeWebDavServer()
    store = make_store(server)
    assert store.read() == (None, None)
    assert server.requests[-1]["method"] == "GET"
    assert server.requests[-1]["auth"] == (server.username, server.password)

    server.files[store.url] = (b'{"hello":1}', '"etag-1"')
    data, token = store.read()
    assert data == b'{"hello":1}'
    assert token == 'etag:"etag-1"'


def test_webdav_read_without_etag_falls_back_to_content_hash():
    server = FakeWebDavServer()
    server.omit_etag = True
    store = make_store(server)
    server.files[store.url] = (b"payload", "")
    data, token = store.read()
    assert data == b"payload"
    assert token == content_token(b"payload")


def test_webdav_read_auth_and_api_errors_do_not_retry():
    server = FakeWebDavServer()
    store = make_store(server, max_attempts=3)
    server.script_faults("GET", 401)
    with pytest.raises(CloudAuthError):
        store.read()
    server.script_faults("GET", 403)
    with pytest.raises(CloudAuthError):
        store.read()
    server.script_faults("GET", 418)
    with pytest.raises(CloudApiError) as info:
        store.read()
    assert "418" in str(info.value)
    assert len(server.requests) == 3


def test_webdav_read_retries_transient_status_and_network_errors():
    server = FakeWebDavServer()
    sleeps: list[float] = []
    store = make_store(server, max_attempts=4, sleep=sleeps.append, backoff_base=1.0)
    server.files[store.url] = (b"data", '"e"')
    server.script_faults(
        "GET", 503, requests.ConnectionError("down"), {"status_code": 429}
    )
    data, token = store.read()
    assert data == b"data" and token == 'etag:"e"'
    assert len(server.requests) == 4  # 3 faults + success
    assert len(sleeps) == 3
    # Backoff grows and stays bounded.
    assert 0.5 <= sleeps[0] <= 1.0
    assert 1.0 <= sleeps[1] <= 2.0
    assert 2.0 <= sleeps[2] <= 4.0


def test_webdav_read_raises_after_retries_exhausted():
    server = FakeWebDavServer()
    store = make_store(server, max_attempts=2)
    server.script_faults("GET", 500, 502)
    with pytest.raises(CloudNetworkError):
        store.read()
    assert len(server.requests) == 2

    server2 = FakeWebDavServer()
    store2 = make_store(server2, max_attempts=2)
    server2.script_faults("GET", requests.Timeout("t"), requests.Timeout("t"))
    with pytest.raises(CloudNetworkError):
        store2.read()
    assert len(server2.requests) == 2


def test_webdav_read_enforces_size_limit_from_header_and_stream():
    server = FakeWebDavServer()
    store = make_store(server, max_bytes=16)
    server.files[store.url] = (b"x" * 32, '"e"')
    with pytest.raises(SyncSchemaError):
        store.read()
    assert len(server.requests) == 1  # no pointless retry for an oversized file

    # Missing/incorrect Content-Length still streams with a cap.
    def streaming(url, auth, headers, **kwargs):
        return FakeResponse(
            200,
            headers={"Content-Length": "not-a-number"},
            chunks=[b"x" * 10, b"y" * 10],
        )

    server.handle_get = streaming  # type: ignore[method-assign]
    with pytest.raises(SyncSchemaError):
        store.read()


def test_webdav_read_retries_interrupted_download_then_succeeds():
    server = FakeWebDavServer()
    store = make_store(server, max_attempts=2)
    calls = {"n": 0}
    original = server.handle_get

    def flaky(url, auth, headers, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(200, stream_error=requests.ConnectionError("cut"))
        return original(url, auth, headers, **kwargs)

    server.files[store.url] = (b"data", '"e"')
    server.handle_get = flaky  # type: ignore[method-assign]
    assert store.read()[0] == b"data"
    assert calls["n"] == 2


def test_webdav_write_create_and_update_with_preconditions():
    server = FakeWebDavServer()
    store = make_store(server)
    token = store.write(b'{"v":1}', None)
    get_req = [r for r in server.requests if r["method"] == "PUT"][-1]
    assert get_req["headers"]["If-None-Match"] == "*"
    assert "If-Match" not in get_req["headers"]
    assert get_req["headers"]["Content-Type"].startswith("application/json")
    assert token.startswith("etag:")
    assert server.files[store.url][0] == b'{"v":1}'

    token2 = store.write(b'{"v":2}', token)
    put_req = [r for r in server.requests if r["method"] == "PUT"][-1]
    assert put_req["headers"]["If-Match"] == token[len("etag:"):]
    assert token2 != token

    # Creating again with If-None-Match is a conflict.
    with pytest.raises(SyncConflictError):
        store.write(b"other", None)
    # A stale ETag is rejected as a conflict.
    with pytest.raises(SyncConflictError):
        store.write(b"other", token)
    assert server.files[store.url][0] == b'{"v":2}'


def test_webdav_write_without_etag_omits_if_match_and_hashes():
    server = FakeWebDavServer()
    server.omit_etag = True
    store = make_store(server)
    server.files[store.url] = (b"old", "")
    token = store.write(b"new", content_token(b"old"))
    put_req = [r for r in server.requests if r["method"] == "PUT"][-1]
    assert "If-Match" not in put_req["headers"]
    assert "If-None-Match" not in put_req["headers"]
    assert token == content_token(b"new")
    assert server.files[store.url][0] == b"new"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (401, CloudAuthError),
        (403, CloudAuthError),
        (404, CloudApiError),
        (409, CloudApiError),
        (413, CloudApiError),
        (507, CloudApiError),
        (429, CloudNetworkError),
        (500, CloudNetworkError),
        (418, CloudApiError),
    ],
)
def test_webdav_write_maps_error_statuses(status, expected):
    server = FakeWebDavServer()
    store = make_store(server)
    server.script_faults("PUT", status)
    with pytest.raises(expected):
        store.write(b"data", None)
    assert server.files == {}


def test_webdav_write_network_failure_and_oversize():
    server = FakeWebDavServer()
    store = make_store(server, max_bytes=10)
    with pytest.raises(SyncSchemaError):
        store.write(b"x" * 11, None)
    assert server.requests == []

    server.script_faults("PUT", requests.ConnectionError("down"))
    with pytest.raises(CloudNetworkError):
        store.write(b"small", None)
    assert server.files == {}


# ------------------------------------------------------------------- gateway
def test_gateway_missing_file_is_fresh_and_write_creates_it(tmp_path):
    path = tmp_path / VAULT_FILE_NAME
    gateway = VaultFileGateway(LocalFileStore(path))
    gateway.load()
    assert gateway.exists is False
    info = gateway.get_info(str(path))
    assert info.target == str(path)
    assert info.title == VAULT_FILE_TITLE
    assert info.sections == ALL_TABS
    assert gateway.read_values(str(path), RANGE_RECORDS) == [list(RECORDS_HEADER)]
    assert gateway.read_values(str(path), RANGE_CONFIG) == [list(CONFIG_HEADER)]

    gateway.write_values(
        str(path),
        "VaultConfig!A2:C2",
        [["vault_id", "abc", "2026-01-01T00:00:00Z"]],
    )
    assert gateway.exists is True
    stored = VaultDocument.from_bytes(path.read_bytes())
    assert stored.cell(TAB_CONFIG, 2, 1) == "vault_id"
    assert stored.cell(TAB_CONFIG, 2, 2) == "abc"

    # A second gateway over the same file reads what was written.
    again = VaultFileGateway(LocalFileStore(path))
    rows = again.read_values(str(path), RANGE_CONFIG)
    assert rows[0] == list(CONFIG_HEADER)
    assert rows[1][:2] == ["vault_id", "abc"]


def test_gateway_batch_write_truncates_to_range_and_skips_empty():
    store = MemoryStore()
    gateway = VaultFileGateway(store)
    gateway.load()
    gateway.batch_write_values(
        "target",
        [
            ("VaultConfig!A2:C2", [["k", "v", "t", "extra"]]),
            ("VaultConfig!A3", [["single", "ignored"]]),
        ],
    )
    rows = gateway.read_values("target", RANGE_CONFIG)
    assert rows[1] == ["k", "v", "t"]
    assert rows[2][0] == "single"
    assert rows[2][1:] == ["", ""]

    before = store.read()[0]
    gateway.batch_write_values("target", [])
    assert store.read()[0] == before


def test_gateway_read_missing_section_or_bad_range():
    gateway = VaultFileGateway(MemoryStore(VaultDocument.fresh().to_bytes()))
    with pytest.raises(SyncSchemaError):
        gateway.read_values("t", "NoSuchSection!A:B")


def test_gateway_write_conflict_leaves_document_unchanged():
    store = MemoryStore(VaultDocument.fresh().to_bytes())
    gateway = VaultFileGateway(store)
    gateway.load()
    # Another writer changes the store behind the gateway's back.
    original = store.read()[0]
    store.write(original + b"\n", store.read()[1])
    with pytest.raises(SyncConflictError):
        gateway.write_values("t", "VaultConfig!A2:C2", [["x", "y", "z"]])
    assert gateway.read_values("t", RANGE_CONFIG)[1:] == []
