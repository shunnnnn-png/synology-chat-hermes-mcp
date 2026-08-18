from __future__ import annotations

import ipaddress
import errno
import hashlib
import json
import os
import re
import stat as stat_module
import threading
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Protocol, TypeVar

from .artifacts import (
    ArtifactError,
    TEXT_MEDIA_TYPES,
    create_docx as build_docx,
    create_pdf as build_pdf,
    create_xlsx as build_xlsx,
    decode_binary_artifact,
    read_document as extract_document,
)


class PathViolation(ValueError):
    """Raised when a caller attempts to escape the fixed SMB share."""


class SafeOperationError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class PathPolicy:
    _DRIVE = re.compile(r"^[A-Za-z]:")

    def normalize(self, raw_path: str | None, *, allow_root: bool = True) -> str:
        if raw_path is None:
            raw_path = ""
        if not isinstance(raw_path, str):
            raise PathViolation("path must be text")
        raw_path = unicodedata.normalize("NFC", raw_path.strip())
        if "\x00" in raw_path:
            raise PathViolation("NUL is forbidden")
        if len(raw_path) > 1024:
            raise PathViolation("path is too long")
        if raw_path.startswith(("/", "\\")) or self._DRIVE.match(raw_path):
            raise PathViolation("absolute paths are forbidden")
        if "\\" in raw_path:
            raise PathViolation("backslashes and UNC paths are forbidden")
        if raw_path in {"", "."}:
            if allow_root:
                return ""
            raise PathViolation("share root is not valid for this operation")

        parts = PurePosixPath(raw_path).parts
        if not parts:
            if allow_root:
                return ""
            raise PathViolation("empty path is forbidden")
        for part in parts:
            if part in {"", ".", ".."}:
                raise PathViolation("relative traversal is forbidden")
            if ":" in part:
                raise PathViolation("colon and alternate data streams are forbidden")
            if len(part) > 255:
                raise PathViolation("path segment is too long")
        normalized = PurePosixPath(*parts).as_posix()
        if normalized == ".." or normalized.startswith("../"):
            raise PathViolation("relative traversal is forbidden")
        return normalized


@dataclass(frozen=True)
class EntryInfo:
    name: str
    path: str
    kind: str
    size: int
    modified_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "type": self.kind,
            "size": self.size,
            "modified_at": self.modified_at,
        }


@dataclass(frozen=True)
class SearchOutcome:
    matches: list[EntryInfo]
    scanned_entries: int
    skipped_directories: int
    truncated: bool


class NasBackend(Protocol):
    def health(self) -> dict[str, Any]: ...
    def list_directory(self, path: str) -> list[EntryInfo]: ...
    def search_files(
        self, path: str, query: str, max_entries: int, max_results: int
    ) -> SearchOutcome: ...
    def read_file(self, path: str, max_bytes: int) -> bytes: ...
    def write_file(self, path: str, content: bytes, overwrite: bool) -> dict[str, Any]: ...
    def create_directory(self, path: str, parents: bool, exist_ok: bool) -> None: ...
    def move_file(self, source: str, destination: str, overwrite: bool) -> None: ...
    def get_file_info(self, path: str) -> EntryInfo: ...


class AuditLogger:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def write(self, *, actor: str, tool: str, path: str, result: str) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "tool": tool,
            "path": path,
            "result": result,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(descriptor, line.encode("utf-8"))
        finally:
            os.close(descriptor)


T = TypeVar("T")


class NasService:
    def __init__(
        self,
        backend: NasBackend,
        audit: AuditLogger,
        *,
        max_file_bytes: int = 1_048_576,
        max_binary_file_bytes: int = 8_388_608,
        max_document_chars: int = 100_000,
        max_spreadsheet_cells: int = 50_000,
        max_document_expanded_bytes: int = 67_108_864,
        max_image_pixels: int = 25_000_000,
        max_search_entries: int = 5_000,
        max_search_results: int = 100,
        actor: str = "nas-mcp",
    ) -> None:
        self.backend = backend
        self.audit = audit
        self.policy = PathPolicy()
        self.max_file_bytes = max_file_bytes
        self.max_binary_file_bytes = max_binary_file_bytes
        self.max_document_chars = max_document_chars
        self.max_spreadsheet_cells = max_spreadsheet_cells
        self.max_document_expanded_bytes = max_document_expanded_bytes
        self.max_image_pixels = max_image_pixels
        self.max_search_entries = max_search_entries
        self.max_search_results = max_search_results
        self.actor = actor

    def _execute(self, tool: str, path: str, function: Callable[[], T]) -> dict[str, Any]:
        try:
            retried = False
            try:
                value = function()
            except Exception as exc:
                prepare_retry = getattr(self.backend, "prepare_retry", None)
                if not callable(prepare_retry) or not prepare_retry(exc):
                    raise
                retried = True
                value = function()
            self.audit.write(
                actor=self.actor,
                tool=tool,
                path=path,
                result="ok_after_reconnect" if retried else "ok",
            )
            if isinstance(value, dict):
                return {"ok": True, **value}
            return {"ok": True, "result": value}
        except PathViolation:
            self.audit.write(actor=self.actor, tool=tool, path=path, result="rejected_path")
            return {"ok": False, "error": "path_rejected"}
        except FileNotFoundError:
            self.audit.write(actor=self.actor, tool=tool, path=path, result="not_found")
            return {"ok": False, "error": "not_found"}
        except FileExistsError:
            self.audit.write(actor=self.actor, tool=tool, path=path, result="already_exists")
            return {"ok": False, "error": "already_exists"}
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                result, error = "not_found", "not_found"
            elif exc.errno == errno.EEXIST:
                result, error = "already_exists", "already_exists"
            elif exc.errno in {errno.EACCES, errno.EPERM}:
                result, error = "permission_denied", "permission_denied"
            else:
                result, error = f"failed:{type(exc).__name__}", "nas_unavailable_or_operation_failed"
            self.audit.write(actor=self.actor, tool=tool, path=path, result=result)
            response = {"ok": False, "error": error}
            if error == "nas_unavailable_or_operation_failed":
                response["error_type"] = type(exc).__name__
            return response
        except UnicodeError:
            self.audit.write(actor=self.actor, tool=tool, path=path, result="invalid_encoding")
            return {"ok": False, "error": "file_is_not_utf8_text"}
        except ArtifactError as exc:
            self.audit.write(actor=self.actor, tool=tool, path=path, result=exc.code)
            return {"ok": False, "error": exc.code}
        except SafeOperationError as exc:
            self.audit.write(actor=self.actor, tool=tool, path=path, result=exc.code)
            return {"ok": False, "error": exc.code}
        except Exception as exc:
            error_type = type(exc).__name__
            self.audit.write(actor=self.actor, tool=tool, path=path, result=f"failed:{error_type}")
            return {"ok": False, "error": "nas_unavailable_or_operation_failed", "error_type": error_type}

    def health(self) -> dict[str, Any]:
        return self._execute("health", "", self.backend.health)

    def list_directory(self, path: str = "") -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=True)
            entries = self.backend.list_directory(normalized)
            return {"path": normalized, "entries": [entry.as_dict() for entry in entries]}

        return self._execute("list_directory", path, operation)

    def search_files(
        self,
        query: str,
        path: str = "",
        max_results: int = 50,
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=True)
            clean_query = unicodedata.normalize("NFC", query.strip())
            if not clean_query or len(clean_query) > 256 or any(char in clean_query for char in "\x00\\"):
                raise SafeOperationError("invalid_query")
            capped = max(1, min(int(max_results), self.max_search_results))
            outcome = self.backend.search_files(
                normalized, clean_query, self.max_search_entries, capped
            )
            return {
                "path": normalized,
                "query": clean_query,
                "matches": [entry.as_dict() for entry in outcome.matches],
                "scanned_entries": outcome.scanned_entries,
                "skipped_directories": outcome.skipped_directories,
                "truncated": outcome.truncated,
            }

        return self._execute("search_files", path, operation)

    def read_file(self, path: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            content = self.backend.read_file(normalized, self.max_file_bytes)
            return {
                "path": normalized,
                "encoding": "utf-8",
                "size": len(content),
                "content": content.decode("utf-8", errors="strict"),
            }

        return self._execute("read_file", path, operation)

    def write_file(self, path: str, content: str, overwrite: bool = False) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            if not isinstance(content, str):
                raise SafeOperationError("content_must_be_text")
            encoded = content.encode("utf-8")
            if len(encoded) > self.max_file_bytes:
                raise SafeOperationError("file_too_large")
            details = self.backend.write_file(normalized, encoded, bool(overwrite))
            return {"path": normalized, "size": len(encoded), "overwritten": bool(overwrite), **details}

        return self._execute("write_file", path, operation)

    def write_binary_file(
        self,
        path: str,
        content_base64: str,
        media_type: str,
        expected_sha256: str = "",
        overwrite: bool = False,
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            content, metadata = decode_binary_artifact(
                path=normalized,
                content_base64=content_base64,
                media_type=media_type,
                expected_sha256=expected_sha256,
                max_bytes=self.max_binary_file_bytes,
                max_expanded_bytes=self.max_document_expanded_bytes,
                max_image_pixels=self.max_image_pixels,
            )
            details = self.backend.write_file(normalized, content, bool(overwrite))
            return {
                "path": normalized,
                "size": len(content),
                "overwritten": bool(overwrite),
                **metadata,
                **details,
            }

        return self._execute("write_binary_file", path, operation)

    def create_document(
        self,
        path: str,
        title: str,
        content: str,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            artifact = build_docx(
                path=normalized,
                title=title,
                content=content,
                max_chars=self.max_document_chars,
                max_bytes=self.max_binary_file_bytes,
            )
            details = self.backend.write_file(normalized, artifact, bool(overwrite))
            return {
                "path": normalized,
                "size": len(artifact),
                "media_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "overwritten": bool(overwrite),
                "sha256": hashlib.sha256(artifact).hexdigest(),
                **details,
            }

        return self._execute("create_document", path, operation)

    def create_spreadsheet(
        self,
        path: str,
        sheet_name: str,
        headers: list[str],
        rows: list[list[Any]],
        overwrite: bool = False,
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            artifact = build_xlsx(
                path=normalized,
                sheet_name=sheet_name,
                headers=headers,
                rows=rows,
                max_cells=self.max_spreadsheet_cells,
                max_bytes=self.max_binary_file_bytes,
            )
            details = self.backend.write_file(normalized, artifact, bool(overwrite))
            return {
                "path": normalized,
                "size": len(artifact),
                "media_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "overwritten": bool(overwrite),
                "sha256": hashlib.sha256(artifact).hexdigest(),
                **details,
            }

        return self._execute("create_spreadsheet", path, operation)

    def create_pdf(
        self,
        path: str,
        title: str,
        content: str,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            artifact = build_pdf(
                path=normalized,
                title=title,
                content=content,
                max_chars=self.max_document_chars,
                max_bytes=self.max_binary_file_bytes,
            )
            details = self.backend.write_file(normalized, artifact, bool(overwrite))
            return {
                "path": normalized,
                "size": len(artifact),
                "media_type": "application/pdf",
                "overwritten": bool(overwrite),
                "sha256": hashlib.sha256(artifact).hexdigest(),
                **details,
            }

        return self._execute("create_pdf", path, operation)

    def read_document(self, path: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            suffix = PurePosixPath(normalized).suffix.casefold()
            max_bytes = (
                self.max_file_bytes if suffix in TEXT_MEDIA_TYPES else self.max_binary_file_bytes
            )
            content = self.backend.read_file(normalized, max_bytes)
            extracted = extract_document(
                path=normalized,
                content=content,
                max_chars=self.max_document_chars,
                max_cells=self.max_spreadsheet_cells,
                max_expanded_bytes=self.max_document_expanded_bytes,
                max_image_pixels=self.max_image_pixels,
            )
            return {"path": normalized, "size": len(content), **extracted}

        return self._execute("read_document", path, operation)

    def create_directory(
        self,
        path: str,
        parents: bool = False,
        exist_ok: bool = False,
    ) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=False)
            self.backend.create_directory(normalized, bool(parents), bool(exist_ok))
            return {"path": normalized}

        return self._execute("create_directory", path, operation)

    def move_file(self, source: str, destination: str, overwrite: bool = False) -> dict[str, Any]:
        audit_path = f"{source} -> {destination}"

        def operation() -> dict[str, Any]:
            normalized_source = self.policy.normalize(source, allow_root=False)
            normalized_destination = self.policy.normalize(destination, allow_root=False)
            if normalized_source == normalized_destination:
                raise SafeOperationError("source_equals_destination")
            self.backend.move_file(normalized_source, normalized_destination, bool(overwrite))
            return {"source": normalized_source, "destination": normalized_destination}

        return self._execute("move_file", audit_path, operation)

    def get_file_info(self, path: str) -> dict[str, Any]:
        def operation() -> dict[str, Any]:
            normalized = self.policy.normalize(path, allow_root=True)
            return {"entry": self.backend.get_file_info(normalized).as_dict()}

        return self._execute("get_file_info", path, operation)


def _iso_timestamp(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


class SMBBackend:
    def __init__(
        self,
        *,
        server: str,
        share: str,
        username: str,
        password: str,
        timeout_seconds: int,
        require_encryption: bool,
        require_signing: bool,
    ) -> None:
        try:
            address = ipaddress.ip_address(server)
        except ValueError as exc:
            raise RuntimeError("NAS_SERVER must be a literal private/Tailscale IP address") from exc
        tailscale_network = ipaddress.ip_network("100.64.0.0/10")
        if not (address.is_private or address.is_link_local or address in tailscale_network):
            raise RuntimeError("NAS_SERVER must be a private/link-local/Tailscale address")
        if not share or "/" in share or share in (".", ".."):
            raise RuntimeError("NAS_SHARE must be a non-empty share name without path separators")
        if not username or not password:
            raise RuntimeError("NAS credentials are missing")
        self.server = server
        self.share = share
        self.username = username
        self.password = password
        self.timeout_seconds = timeout_seconds
        self.require_encryption = require_encryption
        self.require_signing = require_signing
        self._connected = False
        self._connection_lock = threading.RLock()

    @property
    def root(self) -> str:
        return f"\\\\{self.server}\\{self.share}"

    def _unc(self, relative: str) -> str:
        if not relative:
            return self.root
        return self.root + "\\" + relative.replace("/", "\\")

    @property
    def _options(self) -> dict[str, Any]:
        return {
            "connection_timeout": self.timeout_seconds,
            "encrypt": self.require_encryption,
            "require_signing": self.require_signing,
            "auth_protocol": "ntlm",
        }

    def _connect(self) -> None:
        with self._connection_lock:
            if self._connected:
                return
            import smbclient
            from smbprotocol.connection import Dialects

            session = smbclient.register_session(
                self.server,
                username=self.username,
                password=self.password,
                port=445,
                **self._options,
            )
            dialect = getattr(getattr(session, "connection", None), "dialect", None)
            if dialect is not None and dialect < Dialects.SMB_3_0_0:
                smbclient.delete_session(self.server)
                raise SafeOperationError("smb3_required")
            self._connected = True

    def prepare_retry(self, exc: Exception) -> bool:
        """Clear one stale authenticated SMB session; callers retry at most once."""
        from smbprotocol.exceptions import SMBAuthenticationError

        if not isinstance(exc, SMBAuthenticationError):
            return False
        with self._connection_lock:
            if not self._connected:
                return False
            import smbclient

            try:
                smbclient.delete_session(
                    self.server,
                    port=445,
                    timeout=self.timeout_seconds,
                )
            except Exception:
                smbclient.reset_connection_cache(fail_on_error=False)
            self._connected = False
            return True

    def _assert_no_symlink(self, relative: str, *, allow_missing_leaf: bool = False) -> None:
        import smbclient

        if not relative:
            return
        parts = PurePosixPath(relative).parts
        for index in range(1, len(parts) + 1):
            candidate = "/".join(parts[:index])
            try:
                info = smbclient.lstat(self._unc(candidate), **self._options)
            except OSError as exc:
                if allow_missing_leaf and index == len(parts) and exc.errno == errno.ENOENT:
                    return
                raise
            if stat_module.S_ISLNK(info.st_mode):
                raise SafeOperationError("symlink_or_reparse_point_rejected")

    def _entry(self, relative: str, info: Any) -> EntryInfo:
        mode = info.st_mode
        if stat_module.S_ISLNK(mode):
            kind = "symlink"
        elif stat_module.S_ISDIR(mode):
            kind = "directory"
        elif stat_module.S_ISREG(mode):
            kind = "file"
        else:
            kind = "other"
        name = PurePosixPath(relative).name if relative else self.share
        return EntryInfo(
            name=name,
            path=relative,
            kind=kind,
            size=int(getattr(info, "st_size", 0) or 0),
            modified_at=_iso_timestamp(getattr(info, "st_mtime", None)),
        )

    def health(self) -> dict[str, Any]:
        import smbclient

        self._connect()
        info = smbclient.stat(self.root, **self._options)
        return {
            "status": "ok",
            "protocol": "SMB3",
            "share": self.share,
            "root_type": "directory" if stat_module.S_ISDIR(info.st_mode) else "unexpected",
        }

    def list_directory(self, path: str) -> list[EntryInfo]:
        import smbclient

        self._connect()
        self._assert_no_symlink(path)
        entries: list[EntryInfo] = []
        with smbclient.scandir(self._unc(path), **self._options) as iterator:
            for item in iterator:
                if item.is_symlink():
                    continue
                relative = "/".join(part for part in (path, item.name) if part)
                entries.append(self._entry(relative, item.stat(follow_symlinks=False)))
        entries.sort(key=lambda item: (item.kind != "directory", item.name.casefold()))
        return entries

    def search_files(
        self, path: str, query: str, max_entries: int, max_results: int
    ) -> SearchOutcome:
        self._connect()
        self._assert_no_symlink(path)
        needle = query.casefold()
        found: list[EntryInfo] = []
        pending = [path]
        visited = 0
        skipped_directories = 0
        truncated = False
        while pending and visited < max_entries and len(found) < max_results:
            current = pending.pop()
            try:
                entries = self.list_directory(current)
            except OSError as exc:
                skippable_statuses = {
                    0xC0000022,  # STATUS_ACCESS_DENIED
                    0xC0000034,  # STATUS_OBJECT_NAME_NOT_FOUND
                    0xC000003A,  # STATUS_OBJECT_PATH_NOT_FOUND
                    0xC0000103,  # STATUS_NOT_A_DIRECTORY
                }
                if current != path and (
                    exc.errno in {errno.EACCES, errno.EPERM, errno.ENOENT, errno.ENOTDIR}
                    or getattr(exc, "ntstatus", None) in skippable_statuses
                ):
                    skipped_directories += 1
                    continue
                raise
            for entry in entries:
                visited += 1
                if needle in entry.path.casefold():
                    found.append(entry)
                    if len(found) >= max_results:
                        truncated = True
                        break
                if entry.kind == "directory":
                    pending.append(entry.path)
                if visited >= max_entries:
                    truncated = True
                    break
        if pending:
            truncated = True
        return SearchOutcome(
            matches=found,
            scanned_entries=visited,
            skipped_directories=skipped_directories,
            truncated=truncated,
        )

    def read_file(self, path: str, max_bytes: int) -> bytes:
        import smbclient

        self._connect()
        self._assert_no_symlink(path)
        info = smbclient.stat(self._unc(path), **self._options)
        if not stat_module.S_ISREG(info.st_mode):
            raise SafeOperationError("not_a_regular_file")
        if info.st_size > max_bytes:
            raise SafeOperationError("file_too_large")
        with smbclient.open_file(self._unc(path), mode="rb", **self._options) as handle:
            content = handle.read(max_bytes + 1)
        if len(content) > max_bytes:
            raise SafeOperationError("file_too_large")
        return content

    def write_file(self, path: str, content: bytes, overwrite: bool) -> dict[str, Any]:
        import smbclient

        self._connect()
        parent = PurePosixPath(path).parent.as_posix()
        if parent == ".":
            parent = ""
        self._assert_no_symlink(parent)
        self._assert_no_symlink(path, allow_missing_leaf=True)
        temporary_name = f".nas-mcp-{uuid.uuid4().hex}.tmp"
        temporary = "/".join(part for part in (parent, temporary_name) if part)
        temporary_unc = self._unc(temporary)
        destination_unc = self._unc(path)
        try:
            with smbclient.open_file(temporary_unc, mode="xb", **self._options) as handle:
                handle.write(content)
                handle.flush()
            if overwrite:
                smbclient.replace(temporary_unc, destination_unc, **self._options)
            else:
                smbclient.rename(temporary_unc, destination_unc, **self._options)
        except Exception:
            try:
                smbclient.remove(temporary_unc, **self._options)
            except Exception:
                pass
            raise
        return {"atomic_write": True}

    def create_directory(self, path: str, parents: bool, exist_ok: bool) -> None:
        import smbclient

        self._connect()
        parent = PurePosixPath(path).parent.as_posix()
        if parent == ".":
            parent = ""
        self._assert_no_symlink(parent)
        self._assert_no_symlink(path, allow_missing_leaf=True)
        if parents:
            smbclient.makedirs(self._unc(path), exist_ok=exist_ok, **self._options)
        else:
            if exist_ok:
                try:
                    existing = smbclient.lstat(self._unc(path), **self._options)
                except OSError as exc:
                    if exc.errno != errno.ENOENT:
                        raise
                else:
                    if stat_module.S_ISDIR(existing.st_mode) and not stat_module.S_ISLNK(existing.st_mode):
                        return
                    raise FileExistsError(path)
            smbclient.mkdir(self._unc(path), **self._options)

    def move_file(self, source: str, destination: str, overwrite: bool) -> None:
        import smbclient

        self._connect()
        self._assert_no_symlink(source)
        destination_parent = PurePosixPath(destination).parent.as_posix()
        if destination_parent == ".":
            destination_parent = ""
        self._assert_no_symlink(destination_parent)
        self._assert_no_symlink(destination, allow_missing_leaf=True)
        if overwrite:
            smbclient.replace(self._unc(source), self._unc(destination), **self._options)
        else:
            smbclient.rename(self._unc(source), self._unc(destination), **self._options)

    def get_file_info(self, path: str) -> EntryInfo:
        import smbclient

        self._connect()
        self._assert_no_symlink(path)
        info = smbclient.lstat(self._unc(path), **self._options)
        entry = self._entry(path, info)
        if entry.kind == "symlink":
            raise SafeOperationError("symlink_or_reparse_point_rejected")
        return entry
