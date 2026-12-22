"""Where Personal Vault keeps its local files on each platform."""

from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

APP_DIR_NAME = "PersonalVault"
DATABASE_FILENAME = "vault.db"
ENV_DATA_DIR = "PERSONAL_VAULT_DATA_DIR"
LOCATION_FILE = "data-location.txt"


def default_app_dir() -> Path:
    """Return the stable default application-config directory for this user."""
    if os.environ.get(ENV_DATA_DIR):
        return Path(os.environ[ENV_DATA_DIR]).expanduser()

    flet_storage = os.environ.get("FLET_APP_STORAGE_DATA")
    if flet_storage:
        return Path(flet_storage) / APP_DIR_NAME

    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / APP_DIR_NAME


def data_location_file() -> Path:
    """Stable, non-secret file that remembers a user-selected database folder."""
    return default_app_dir() / LOCATION_FILE


def configured_data_dir() -> Path:
    if os.environ.get(ENV_DATA_DIR):
        return Path(os.environ[ENV_DATA_DIR]).expanduser()

    path = data_location_file()
    if path.is_file():
        try:
            value = path.read_text(encoding="utf-8").strip()
            if value:
                return Path(value).expanduser()
        except (OSError, UnicodeDecodeError):
            pass
    return default_app_dir()


def save_configured_data_dir(directory: str | os.PathLike[str]) -> Path:
    """Persist a user-selected data directory for the next app start."""
    destination = Path(directory).expanduser().resolve(strict=False)
    destination.mkdir(parents=True, exist_ok=True)
    marker = data_location_file()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(str(destination), encoding="utf-8")
    return destination


def default_data_dir() -> Path:
    """Return the configured data directory for the current platform."""
    return configured_data_dir()


def default_database_path() -> Path:
    return default_data_dir() / DATABASE_FILENAME


def migrate_database_to_directory(
    source_db: str | os.PathLike[str], destination_dir: str | os.PathLike[str]
) -> Path:
    """Create a consistent SQLite backup in a destination folder and remember it.

    The source is intentionally never moved or deleted. SQLite's online backup
    API takes a consistent snapshot even when the running app uses WAL mode.
    """
    source = Path(source_db).expanduser().resolve(strict=False)
    destination = Path(destination_dir).expanduser().resolve(strict=False)
    if not source.is_file():
        raise OSError("The current local vault database was not found.")

    destination.mkdir(parents=True, exist_ok=True)
    target = destination / DATABASE_FILENAME
    if source == target:
        save_configured_data_dir(destination)
        return target
    if target.exists():
        raise OSError("The destination folder already contains vault.db. Choose an empty folder.")

    fd, temp_name = tempfile.mkstemp(prefix=".vault-", suffix=".sqlite.tmp", dir=destination)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        source_conn = sqlite3.connect(str(source), timeout=10.0)
        destination_conn = sqlite3.connect(str(temp_path), timeout=10.0)
        try:
            source_conn.backup(destination_conn)
            check = destination_conn.execute("PRAGMA quick_check").fetchone()
            if not check or check[0] != "ok":
                raise OSError("The copied vault database did not pass its integrity check.")
        finally:
            destination_conn.close()
            source_conn.close()
        shutil.copystat(source, temp_path)
        os.replace(temp_path, target)
        save_configured_data_dir(destination)
        return target
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
