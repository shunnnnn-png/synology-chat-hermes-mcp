from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import io
import math
import re
import zipfile
from pathlib import PurePosixPath
from typing import Any, Iterable


DOCX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
PDF_MEDIA_TYPE = "application/pdf"
PNG_MEDIA_TYPE = "image/png"
JPEG_MEDIA_TYPE = "image/jpeg"

TEXT_MEDIA_TYPES = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".csv": "text/csv",
    ".json": "application/json",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
    ".log": "text/plain",
}

ALLOWED_MEDIA_EXTENSIONS = {
    "text/plain": frozenset({".txt", ".log"}),
    "text/markdown": frozenset({".md"}),
    "text/csv": frozenset({".csv"}),
    "application/json": frozenset({".json"}),
    "application/yaml": frozenset({".yaml", ".yml"}),
    DOCX_MEDIA_TYPE: frozenset({".docx"}),
    XLSX_MEDIA_TYPE: frozenset({".xlsx"}),
    PDF_MEDIA_TYPE: frozenset({".pdf"}),
    PNG_MEDIA_TYPE: frozenset({".png"}),
    JPEG_MEDIA_TYPE: frozenset({".jpg", ".jpeg"}),
}

OFFICE_DANGEROUS_PARTS = (
    "vbaproject.bin",
    "/activex/",
    "/embeddings/",
    "/externallinks/",
)
PDF_EXECUTABLE_PATTERN = re.compile(
    rb"/(?:JavaScript|JS|Launch|EmbeddedFile)(?![A-Za-z])",
    re.IGNORECASE,
)
PDF_AUTOMATIC_ACTION_PATTERN = re.compile(
    rb"/(?:OpenAction|AA)(?![A-Za-z])",
    re.IGNORECASE,
)
EXTERNAL_RELATIONSHIP_PATTERN = re.compile(
    rb"targetmode\s*=\s*['\"]external['\"]",
    re.IGNORECASE,
)
SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
INVALID_SHEET_CHARS = re.compile(r"[\\/*?:\[\]]")


class ArtifactError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.casefold()


def _check_output_size(content: bytes, max_bytes: int) -> bytes:
    if not content:
        raise ArtifactError("empty_artifact")
    if len(content) > max_bytes:
        raise ArtifactError("file_too_large")
    return content


def _check_text(title: str, content: str, max_chars: int) -> tuple[str, str]:
    if not isinstance(title, str) or not isinstance(content, str):
        raise ArtifactError("content_must_be_text")
    clean_title = title.strip()
    clean_content = content.strip()
    if len(clean_title) > 300 or len(clean_content) > max_chars:
        raise ArtifactError("document_content_too_large")
    if not clean_title and not clean_content:
        raise ArtifactError("empty_artifact")
    return clean_title, clean_content


def _safe_zip(
    content: bytes,
    *,
    required_parts: frozenset[str],
    max_expanded_bytes: int,
) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArtifactError("invalid_office_document") from exc
    with archive:
        entries = archive.infolist()
        if len(entries) > 2_000:
            raise ArtifactError("office_document_too_complex")
        names = {item.filename for item in entries}
        if not required_parts.issubset(names):
            raise ArtifactError("office_format_mismatch")
        expanded = 0
        for item in entries:
            name = item.filename
            normalized = PurePosixPath(name)
            if (
                not name
                or "\\" in name
                or name.startswith("/")
                or ".." in normalized.parts
                or item.flag_bits & 0x1
            ):
                raise ArtifactError("unsafe_office_package")
            lowered = "/" + name.casefold().lstrip("/")
            if any(marker in lowered for marker in OFFICE_DANGEROUS_PARTS):
                raise ArtifactError("active_office_content_forbidden")
            expanded += item.file_size
            if expanded > max_expanded_bytes:
                raise ArtifactError("office_document_expands_too_large")
            if name.casefold().endswith(".rels"):
                relationship_data = archive.read(item)
                if EXTERNAL_RELATIONSHIP_PATTERN.search(relationship_data):
                    raise ArtifactError("external_office_relationship_forbidden")


def _sanitize_image(content: bytes, media_type: str, max_pixels: int) -> bytes:
    from PIL import Image, UnidentifiedImageError

    expected_format = "PNG" if media_type == PNG_MEDIA_TYPE else "JPEG"
    try:
        with Image.open(io.BytesIO(content)) as candidate:
            candidate.verify()
        with Image.open(io.BytesIO(content)) as image:
            if image.format != expected_format:
                raise ArtifactError("media_type_mismatch")
            width, height = image.size
            if width <= 0 or height <= 0 or width * height > max_pixels:
                raise ArtifactError("image_dimensions_rejected")
            output = io.BytesIO()
            if expected_format == "JPEG":
                image.convert("RGB").save(output, format="JPEG", quality=92, optimize=True)
            else:
                safe_mode = image.mode if image.mode in {"1", "L", "LA", "P", "RGB", "RGBA"} else "RGBA"
                image.convert(safe_mode).save(output, format="PNG", optimize=True)
            return output.getvalue()
    except ArtifactError:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ArtifactError("invalid_image") from exc


def _validate_pdf(content: bytes, *, allow_nonexecuting_actions: bool = False) -> None:
    if not content.startswith(b"%PDF-") or b"%%EOF" not in content[-4096:]:
        raise ArtifactError("invalid_pdf")
    if PDF_EXECUTABLE_PATTERN.search(content) or (
        not allow_nonexecuting_actions and PDF_AUTOMATIC_ACTION_PATTERN.search(content)
    ):
        raise ArtifactError("active_pdf_content_forbidden")


def decode_binary_artifact(
    *,
    path: str,
    content_base64: str,
    media_type: str,
    expected_sha256: str,
    max_bytes: int,
    max_expanded_bytes: int,
    max_image_pixels: int,
) -> tuple[bytes, dict[str, Any]]:
    normalized_media_type = media_type.strip().casefold()
    allowed_extensions = ALLOWED_MEDIA_EXTENSIONS.get(normalized_media_type)
    if allowed_extensions is None:
        raise ArtifactError("media_type_forbidden")
    if _suffix(path) not in allowed_extensions:
        raise ArtifactError("file_extension_mismatch")
    if not isinstance(content_base64, str) or len(content_base64) > ((max_bytes + 2) // 3) * 4 + 8:
        raise ArtifactError("file_too_large")
    try:
        decoded = base64.b64decode(content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ArtifactError("invalid_base64") from exc
    _check_output_size(decoded, max_bytes)

    expected_sha256 = expected_sha256.strip()
    source_digest = hashlib.sha256(decoded).hexdigest()
    if expected_sha256:
        if not SHA256_PATTERN.fullmatch(expected_sha256):
            raise ArtifactError("invalid_sha256")
        if not hmac.compare_digest(source_digest, expected_sha256.casefold()):
            raise ArtifactError("sha256_mismatch")

    if normalized_media_type == DOCX_MEDIA_TYPE:
        _safe_zip(
            decoded,
            required_parts=frozenset({"[Content_Types].xml", "word/document.xml"}),
            max_expanded_bytes=max_expanded_bytes,
        )
        stored = decoded
    elif normalized_media_type == XLSX_MEDIA_TYPE:
        _safe_zip(
            decoded,
            required_parts=frozenset({"[Content_Types].xml", "xl/workbook.xml"}),
            max_expanded_bytes=max_expanded_bytes,
        )
        stored = decoded
    elif normalized_media_type == PDF_MEDIA_TYPE:
        _validate_pdf(decoded)
        stored = decoded
    elif normalized_media_type in frozenset(TEXT_MEDIA_TYPES.values()):
        try:
            decoded.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ArtifactError("file_is_not_utf8_text") from exc
        stored = decoded
    else:
        stored = _sanitize_image(decoded, normalized_media_type, max_image_pixels)

    _check_output_size(stored, max_bytes)
    return stored, {
        "media_type": normalized_media_type,
        "source_sha256": source_digest,
        "stored_sha256": hashlib.sha256(stored).hexdigest(),
        "sanitized": stored != decoded,
    }


def create_docx(*, path: str, title: str, content: str, max_chars: int, max_bytes: int) -> bytes:
    if _suffix(path) != ".docx":
        raise ArtifactError("file_extension_mismatch")
    clean_title, clean_content = _check_text(title, content, max_chars)
    from docx import Document

    document = Document()
    document.core_properties.title = clean_title
    document.core_properties.author = "nas-mcp"
    if clean_title:
        document.add_heading(clean_title, level=0)
    lines = clean_content.splitlines()
    if len(lines) > 2_000:
        raise ArtifactError("document_too_complex")
    for raw_line in lines:
        line = raw_line.rstrip()
        if not line:
            document.add_paragraph()
        elif line.startswith("### "):
            document.add_heading(line[4:].strip(), level=3)
        elif line.startswith("## "):
            document.add_heading(line[3:].strip(), level=2)
        elif line.startswith("# "):
            document.add_heading(line[2:].strip(), level=1)
        elif line.startswith(("- ", "* ")):
            document.add_paragraph(line[2:].strip(), style="List Bullet")
        else:
            document.add_paragraph(line)
    output = io.BytesIO()
    document.save(output)
    return _check_output_size(output.getvalue(), max_bytes)


def _validate_sheet_name(value: str) -> str:
    name = value.strip()
    if not name or len(name) > 31 or INVALID_SHEET_CHARS.search(name) or name.startswith("'") or name.endswith("'"):
        raise ArtifactError("invalid_sheet_name")
    return name


def _spreadsheet_value(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ArtifactError("invalid_cell_number")
        return value
    if not isinstance(value, str):
        raise ArtifactError("invalid_cell_type")
    if len(value) > 32_767:
        raise ArtifactError("spreadsheet_cell_too_large")
    if value.lstrip().startswith("="):
        raise ArtifactError("spreadsheet_formulas_forbidden")
    return value


def create_xlsx(
    *,
    path: str,
    sheet_name: str,
    headers: list[str],
    rows: list[list[Any]],
    max_cells: int,
    max_bytes: int,
) -> bytes:
    if _suffix(path) != ".xlsx":
        raise ArtifactError("file_extension_mismatch")
    safe_sheet_name = _validate_sheet_name(sheet_name)
    if not isinstance(headers, list) or not isinstance(rows, list):
        raise ArtifactError("invalid_spreadsheet_shape")
    width = len(headers) if headers else max((len(row) for row in rows), default=0)
    if width <= 0 or width > 256 or len(rows) > 20_000 or width * (len(rows) + bool(headers)) > max_cells:
        raise ArtifactError("spreadsheet_too_large")
    if any(not isinstance(row, list) or len(row) != width for row in rows):
        raise ArtifactError("spreadsheet_rows_must_match_width")

    from openpyxl import Workbook
    from openpyxl.styles import Font

    workbook = Workbook(write_only=False)
    sheet = workbook.active
    sheet.title = safe_sheet_name
    if headers:
        if len(headers) != width:
            raise ArtifactError("spreadsheet_rows_must_match_width")
        sheet.append([_spreadsheet_value(value) for value in headers])
        for cell in sheet[1]:
            cell.font = Font(bold=True)
        sheet.freeze_panes = "A2"
    for row in rows:
        sheet.append([_spreadsheet_value(value) for value in row])
    workbook.calculation.fullCalcOnLoad = False
    workbook.calculation.forceFullCalc = False
    workbook.calculation.calcMode = "manual"
    output = io.BytesIO()
    workbook.save(output)
    return _check_output_size(output.getvalue(), max_bytes)


def _paragraphs(content: str) -> Iterable[tuple[str, int]]:
    lines = content.splitlines() or [""]
    if len(lines) > 2_000:
        raise ArtifactError("document_too_complex")
    for raw_line in lines:
        line = raw_line.rstrip()
        if line.startswith("### "):
            yield line[4:].strip(), 3
        elif line.startswith("## "):
            yield line[3:].strip(), 2
        elif line.startswith("# "):
            yield line[2:].strip(), 1
        elif line.startswith(("- ", "* ")):
            yield "• " + line[2:].strip(), 0
        else:
            yield line, 0


def create_pdf(*, path: str, title: str, content: str, max_chars: int, max_bytes: int) -> bytes:
    if _suffix(path) != ".pdf":
        raise ArtifactError("file_extension_mismatch")
    clean_title, clean_content = _check_text(title, content, max_chars)
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    font_name = "MSung-Light"
    try:
        pdfmetrics.getFont(font_name)
    except KeyError:
        pdfmetrics.registerFont(UnicodeCIDFont(font_name))
    styles = getSampleStyleSheet()
    body = ParagraphStyle(
        "FamilyBody",
        parent=styles["BodyText"],
        fontName=font_name,
        fontSize=11,
        leading=17,
        wordWrap="CJK",
        spaceAfter=4,
    )
    heading = {
        1: ParagraphStyle("FamilyH1", parent=body, fontSize=18, leading=24, spaceBefore=10, spaceAfter=6),
        2: ParagraphStyle("FamilyH2", parent=body, fontSize=15, leading=21, spaceBefore=8, spaceAfter=5),
        3: ParagraphStyle("FamilyH3", parent=body, fontSize=13, leading=19, spaceBefore=6, spaceAfter=4),
    }
    title_style = ParagraphStyle(
        "FamilyTitle",
        parent=body,
        fontSize=22,
        leading=28,
        alignment=TA_CENTER,
        spaceAfter=12,
    )
    output = io.BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=clean_title,
        author="nas-mcp",
    )
    story = []
    if clean_title:
        story.extend([Paragraph(html.escape(clean_title), title_style), Spacer(1, 4 * mm)])
    for text, level in _paragraphs(clean_content):
        if not text:
            story.append(Spacer(1, 3 * mm))
        else:
            story.append(Paragraph(html.escape(text), heading.get(level, body)))
    document.build(story)
    return _check_output_size(output.getvalue(), max_bytes)


def read_document(
    *,
    path: str,
    content: bytes,
    max_chars: int,
    max_cells: int,
    max_expanded_bytes: int,
    max_image_pixels: int,
) -> dict[str, Any]:
    def append_bounded(chunks: list[str], value: str, current_chars: int) -> tuple[int, bool]:
        remaining = max_chars - current_chars
        if remaining <= 0:
            return current_chars, True
        separator_size = 1 if chunks else 0
        chunks.append(value[: max(0, remaining - separator_size)])
        new_size = current_chars + separator_size + len(chunks[-1])
        return new_size, len(value) + separator_size > remaining

    suffix = _suffix(path)
    if suffix in TEXT_MEDIA_TYPES:
        try:
            decoded = content.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ArtifactError("file_is_not_utf8_text") from exc
        extracted = decoded[:max_chars]
        media_type = TEXT_MEDIA_TYPES[suffix]
        truncated = len(decoded) > max_chars
    elif suffix == ".docx":
        _safe_zip(
            content,
            required_parts=frozenset({"[Content_Types].xml", "word/document.xml"}),
            max_expanded_bytes=max_expanded_bytes,
        )
        from docx import Document

        document = Document(io.BytesIO(content))
        chunks: list[str] = []
        extracted_chars = 0
        truncated = False
        for paragraph in document.paragraphs:
            extracted_chars, truncated = append_bounded(chunks, paragraph.text, extracted_chars)
            if truncated:
                break
        if not truncated:
            for table in document.tables:
                for row in table.rows:
                    extracted_chars, truncated = append_bounded(
                        chunks,
                        "\t".join(cell.text for cell in row.cells),
                        extracted_chars,
                    )
                    if truncated:
                        break
                if truncated:
                    break
        extracted = "\n".join(chunks)
        media_type = DOCX_MEDIA_TYPE
    elif suffix == ".xlsx":
        _safe_zip(
            content,
            required_parts=frozenset({"[Content_Types].xml", "xl/workbook.xml"}),
            max_expanded_bytes=max_expanded_bytes,
        )
        from openpyxl import load_workbook

        workbook = load_workbook(io.BytesIO(content), read_only=True, data_only=True, keep_links=False)
        chunks: list[str] = []
        cells_seen = 0
        extracted_chars = 0
        truncated = False
        for sheet in workbook.worksheets:
            extracted_chars, truncated = append_bounded(
                chunks, f"[工作表: {sheet.title}]", extracted_chars
            )
            if truncated:
                break
            for row in sheet.iter_rows(values_only=True):
                cells_seen += len(row)
                if cells_seen > max_cells:
                    raise ArtifactError("spreadsheet_too_large")
                extracted_chars, truncated = append_bounded(
                    chunks,
                    "\t".join("" if value is None else str(value) for value in row),
                    extracted_chars,
                )
                if truncated:
                    break
            if truncated:
                break
        extracted = "\n".join(chunks)
        media_type = XLSX_MEDIA_TYPE
    elif suffix == ".pdf":
        # Text extraction never executes PDF actions. Existing NAS PDFs may use
        # benign OpenAction destinations; executable JS/Launch content remains blocked.
        _validate_pdf(content, allow_nonexecuting_actions=True)
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(content), strict=True)
        if reader.is_encrypted or len(reader.pages) > 100:
            raise ArtifactError("pdf_not_readable")
        chunks = []
        extracted_chars = 0
        truncated = False
        for page in reader.pages:
            extracted_chars, truncated = append_bounded(
                chunks, page.extract_text() or "", extracted_chars
            )
            if truncated:
                break
        extracted = "\n".join(chunks)
        media_type = PDF_MEDIA_TYPE
    elif suffix in {".png", ".jpg", ".jpeg"}:
        media_type = PNG_MEDIA_TYPE if suffix == ".png" else JPEG_MEDIA_TYPE
        sanitized = _sanitize_image(content, media_type, max_image_pixels)
        from PIL import Image

        with Image.open(io.BytesIO(sanitized)) as image:
            return {
                "media_type": media_type,
                "kind": "image_metadata",
                "width": image.width,
                "height": image.height,
                "content": "此隔離模型未啟用視覺能力；僅提供圖片中繼資料。",
                "truncated": False,
            }
    else:
        raise ArtifactError("unsupported_document_type")

    return {
        "media_type": media_type,
        "kind": "extracted_text",
        "content": extracted,
        "truncated": truncated,
    }
