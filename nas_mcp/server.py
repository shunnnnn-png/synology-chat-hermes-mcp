from __future__ import annotations

import os
from pathlib import Path

from fastmcp import FastMCP

from .core import AuditLogger, NasService, SMBBackend


def _bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}")
    return value


def _read_password() -> str:
    password_file = os.getenv("NAS_PASSWORD_FILE", "/run/secrets/synology_password")
    try:
        password = Path(password_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError("NAS password secret file is unavailable") from exc
    if not password:
        raise RuntimeError("NAS password secret file is empty")
    return password


def build_service() -> NasService:
    backend = SMBBackend(
        server=os.getenv("NAS_SERVER", "").strip(),
        share=os.getenv("NAS_SHARE", ""),
        username=os.getenv("NAS_USERNAME", "").strip(),
        password=_read_password(),
        timeout_seconds=_int_env("NAS_CONNECT_TIMEOUT_SECONDS", 8, 1, 120),
        require_encryption=_bool_env("NAS_REQUIRE_ENCRYPTION", True),
        require_signing=_bool_env("NAS_REQUIRE_SIGNING", True),
    )
    return NasService(
        backend,
        AuditLogger(os.getenv("NAS_AUDIT_LOG", "/var/log/nas-mcp/audit.jsonl")),
        max_file_bytes=_int_env("NAS_MAX_FILE_BYTES", 1_048_576, 1, 16_777_216),
        max_binary_file_bytes=_int_env(
            "NAS_MAX_BINARY_FILE_BYTES", 8_388_608, 1, 33_554_432
        ),
        max_document_chars=_int_env("NAS_MAX_DOCUMENT_CHARS", 100_000, 1, 1_000_000),
        max_spreadsheet_cells=_int_env("NAS_MAX_SPREADSHEET_CELLS", 50_000, 1, 500_000),
        max_document_expanded_bytes=_int_env(
            "NAS_MAX_DOCUMENT_EXPANDED_BYTES", 67_108_864, 1, 268_435_456
        ),
        max_image_pixels=_int_env("NAS_MAX_IMAGE_PIXELS", 25_000_000, 1, 100_000_000),
        max_search_entries=_int_env("NAS_MAX_SEARCH_ENTRIES", 5_000, 1, 100_000),
        max_search_results=_int_env("NAS_MAX_SEARCH_RESULTS", 100, 1, 1_000),
    )


service = build_service()
mcp = FastMCP("nas-mcp", instructions="Constrained access to a fixed Synology SMB share.")


@mcp.tool
def health() -> dict:
    """Check SMB3 connectivity to the fixed NAS share without reading document content."""
    result = service.health()
    if result.get("ok"):
        result.update(
            {
                "version": "0.3.0",
                "artifact_formats": [
                    "txt", "md", "csv", "json", "yaml", "log",
                    "docx", "xlsx", "pdf", "png", "jpeg",
                ],
            }
        )
    return result


@mcp.tool
def list_directory(path: str = "") -> dict:
    """List one directory below the fixed share. Paths are relative POSIX paths."""
    return service.list_directory(path)


@mcp.tool
def search_files(query: str, path: str = "", max_results: int = 50) -> dict:
    """Search names below a relative path. Inaccessible child directories are skipped and counted; document bodies are not searched."""
    return service.search_files(query=query, path=path, max_results=max_results)


@mcp.tool
def read_file(path: str) -> dict:
    """Read a size-limited UTF-8 text file from the fixed share."""
    return service.read_file(path)


@mcp.tool
def write_file(path: str, content: str, overwrite: bool = False) -> dict:
    """Atomically write a UTF-8 text file. Existing files are protected unless overwrite is true."""
    return service.write_file(path=path, content=content, overwrite=overwrite)


@mcp.tool
def write_binary_file(
    path: str,
    content_base64: str,
    media_type: str,
    expected_sha256: str = "",
    overwrite: bool = False,
) -> dict:
    """Write validated base64 UTF-8 text/DOCX/XLSX/PDF/PNG/JPEG. Executables, macros, active content, and mismatched extensions are rejected."""
    return service.write_binary_file(
        path=path,
        content_base64=content_base64,
        media_type=media_type,
        expected_sha256=expected_sha256,
        overwrite=overwrite,
    )


@mcp.tool
def create_document(path: str, title: str, content: str, overwrite: bool = False) -> dict:
    """Create a safe DOCX from a title and plain/Markdown-like text. The path must end in .docx."""
    return service.create_document(path=path, title=title, content=content, overwrite=overwrite)


@mcp.tool
def create_spreadsheet(
    path: str,
    sheet_name: str,
    headers: list[str],
    rows: list[list[str | int | float | bool | None]],
    overwrite: bool = False,
) -> dict:
    """Create a safe XLSX with one sheet. Formulas and inconsistent row widths are rejected."""
    return service.create_spreadsheet(
        path=path,
        sheet_name=sheet_name,
        headers=headers,
        rows=rows,
        overwrite=overwrite,
    )


@mcp.tool
def create_pdf(path: str, title: str, content: str, overwrite: bool = False) -> dict:
    """Create a static PDF from a title and plain/Markdown-like text. No scripts, links, or embedded files are generated."""
    return service.create_pdf(path=path, title=title, content=content, overwrite=overwrite)


@mcp.tool
def read_document(path: str) -> dict:
    """Read bounded UTF-8 TXT/MD/CSV/JSON/YAML/LOG, extract DOCX/XLSX/PDF text, or return safe PNG/JPEG metadata. No active content is executed."""
    return service.read_document(path=path)


@mcp.tool
def create_directory(path: str, parents: bool = False, exist_ok: bool = False) -> dict:
    """Create a relative directory inside the fixed share."""
    return service.create_directory(path=path, parents=parents, exist_ok=exist_ok)


@mcp.tool
def move_file(source: str, destination: str, overwrite: bool = False) -> dict:
    """Move a file or directory within the fixed share. Cross-share paths are rejected."""
    return service.move_file(source=source, destination=destination, overwrite=overwrite)


@mcp.tool
def get_file_info(path: str) -> dict:
    """Return metadata for a file or directory without returning file content."""
    return service.get_file_info(path)


if __name__ == "__main__":
    mcp.run(
        transport="http",
        host=os.getenv("NAS_MCP_HOST", "0.0.0.0"),
        port=_int_env("NAS_MCP_PORT", 8000, 1, 65535),
        path="/mcp",
        show_banner=False,
    )
