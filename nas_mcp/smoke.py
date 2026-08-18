from __future__ import annotations

import json
from datetime import datetime, timezone

from .server import service


def require_ok(name: str, result: dict) -> None:
    if not result.get("ok"):
        raise SystemExit(f"{name} failed safely: {json.dumps(result, ensure_ascii=False)}")
    print(json.dumps({"check": name, "ok": True}, ensure_ascii=False))


def main() -> None:
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = "test-sandbox"
    run_dir = f"{root}/codex-smoke-{run_id}"
    original = f"{run_dir}/created.txt"
    moved = f"{run_dir}/moved.txt"
    document = f"{run_dir}/family-report.docx"
    spreadsheet = f"{run_dir}/family-budget.xlsx"
    pdf = f"{run_dir}/family-summary.pdf"

    require_ok("health", service.health())
    require_ok("test-sandbox directory", service.create_directory(root, exist_ok=True))
    require_ok("unique run directory", service.create_directory(run_dir))
    require_ok("write test file", service.write_file(original, "nas-mcp smoke test\n"))
    require_ok("read test file", service.read_file(original))
    require_ok("move test file", service.move_file(original, moved))
    require_ok("moved file info", service.get_file_info(moved))
    require_ok(
        "create DOCX",
        service.create_document(document, "測試報告", "# 摘要\nNAS MCP v0.2 live test。"),
    )
    require_ok("read DOCX", service.read_document(document))
    require_ok(
        "create XLSX",
        service.create_spreadsheet(
            spreadsheet,
            "預算報表",
            ["項目", "金額"],
            [["測試", 1]],
        ),
    )
    require_ok("read XLSX", service.read_document(spreadsheet))
    require_ok(
        "create PDF",
        service.create_pdf(pdf, "Family Summary", "Static NAS MCP v0.2 live test."),
    )
    require_ok("read PDF", service.read_document(pdf))

    traversal = service.read_file("../outside.txt")
    if traversal != {"ok": False, "error": "path_rejected"}:
        raise SystemExit(f"traversal guard failed: {traversal}")
    print(json.dumps({"check": "traversal blocked", "ok": True}, ensure_ascii=False))

    forbidden = service.create_pdf(f"{run_dir}/forbidden.exe", "Blocked", "Must not exist.")
    if forbidden != {"ok": False, "error": "file_extension_mismatch"}:
        raise SystemExit(f"extension allowlist failed: {forbidden}")
    print(json.dumps({"check": "executable extension blocked", "ok": True}, ensure_ascii=False))
    print(
        json.dumps(
            {
                "status": "ok",
                "created_directory": run_dir,
                "formats": ["txt", "docx", "xlsx", "pdf"],
                "cleanup": "not_deleted_by_design",
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
