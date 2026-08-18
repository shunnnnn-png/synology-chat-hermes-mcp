# synology-chat-hermes-mcp

一個受限的 [FastMCP](https://github.com/jlowin/fastmcp) HTTP server：把 Synology NAS 上**固定的 SMB share** 以檔案讀寫工具的形式暴露給 AI agent——內建嚴格的路徑監獄（path jail）、大小上限與主動內容攔截。

最初是作為個人 Hermes 部署（控制端 agent → MCP → SMB3 → NAS）的檔案通道而建。任何 MCP client（Hermes、Claude 等）都能接。

## 為什麼需要它

AI agent 要有檔案能力，前提是存取被嚴格限界。本 server：

- **路徑監獄**：所有路徑被鎖在單一 share（`NAS_SHARE`）內。路徑穿越（`..`、絕對路徑、symlink/reparse-point 逃逸）在任何 SMB 呼叫前就被拒絕。
- **拒絕公網伺服器**：`NAS_SERVER` 必須是 private、link-local 或 Tailscale（100.64.0.0/10）的字面 IP。DNS 名稱與公網 IP 直接拒絕。
- **不存任何憑證**：SMB 密碼在啟動時從 docker secret file 讀取（`NAS_PASSWORD_FILE`），永遠不進 env var 或程式碼。
- **擋主動內容**：DOCX/XLSX/PDF 產生器只產出淨化文件；二進位上傳會掃描巨集、外部關聯與 script；副檔名/媒體型別不符會被拒絕。
- **全部有上限**：檔案大小、二進位大小、文件字元數、試算表格數、圖片像素、搜尋結果數量全都有硬上限。
- **操作稽核**：每次變更都會 append 到 JSONL audit log。

## 架構

```
Hermes（或任何 MCP client）
  → HTTP :8000/mcp（FastMCP, streamable HTTP）
    → NasService（驗證、上限、稽核）
      → SMBBackend（smbprotocol, SMB3, 強制加密+簽章）
        → Synology NAS share
```

## 工具列表

| 工具 | 說明 |
|---|---|
| `health` | SMB3 連線檢查 |
| `list_directory` | 列出 share 下的目錄 |
| `search_files` | 依檔名搜尋 |
| `read_file` | 讀取受限大小的 UTF-8 文字檔 |
| `write_file` | 原子 UTF-8 寫入（既有檔案需 `overwrite` 才覆蓋） |
| `write_binary_file` | 驗證過的 base64 寫入（TXT/DOCX/XLSX/PDF/PNG/JPEG） |
| `create_document` | 從 title + 純文字/Markdown 產生安全 DOCX |
| `create_spreadsheet` | 安全 XLSX（拒絕公式） |
| `create_pdf` | 靜態 PDF（無 script/link/嵌入檔） |
| `read_document` | 從 TXT/MD/CSV/JSON/YAML/DOCX/XLSX/PDF 抽取文字 |
| `create_directory` | 建目錄（注意：請逐層建立，`parents=True` 不可靠，見下） |
| `move_file` | share 內移動 |
| `get_file_info` | 只回 metadata，不含內容 |

**已知限制**：`create_directory` 在 `makedirs` 之前先驗證父目錄，所以多層路徑的第一層不存在時，即使 `parents=True` 也會回 `not_found`。請逐層建立。

## 快速開始

```bash
cp .env.example .env   # 設定 NAS_SERVER（Tailscale/private IP）、NAS_USERNAME
# 用 docker secret 提供 SMB 密碼：
printf '%s' '你的_SMB_密碼' > ./synology_password
chmod 600 ./synology_password

docker build -t nas-mcp .
docker run -d --name nas-mcp \
  --env-file .env \
  -v "$PWD/synology_password:/run/secrets/synology_password:ro" \
  -v nas-mcp-audit:/var/log/nas-mcp \
  -p 8000:8000 \
  nas-mcp
```

健康檢查：

```bash
curl -X POST http://127.0.0.1:8000/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"health","arguments":{}}}'
```

### Hermes MCP 設定

```yaml
mcp_servers:
  nas-mcp:
    type: http
    url: http://nas-mcp:8000/mcp
```

### 跑測試

```bash
python -m nas_mcp.smoke   # 對真實 share 跑完整工具鏈
```

## 環境變數參考

| 變數 | 必填 | 預設 | 說明 |
|---|---|---|---|
| `NAS_SERVER` | ✅ | — | 只收 private/Tailscale 字面 IP |
| `NAS_SHARE` | ✅ | — | 固定 share 名稱，runtime 強制 |
| `NAS_USERNAME` | ✅ | — | share 級 SMB 帳號 |
| `NAS_PASSWORD_FILE` | | `/run/secrets/synology_password` | docker secret 路徑 |
| `NAS_CONNECT_TIMEOUT_SECONDS` | | `8` | |
| `NAS_REQUIRE_ENCRYPTION` | | `true` | 強制 SMB3 加密 |
| `NAS_REQUIRE_SIGNING` | | `true` | 強制 SMB3 簽章 |
| `NAS_AUDIT_LOG` | | `/var/log/nas-mcp/audit.jsonl` | |
| `NAS_MAX_FILE_BYTES` | | `1048576` | |
| `NAS_MAX_BINARY_FILE_BYTES` | | `8388608` | |
| `NAS_MAX_DOCUMENT_CHARS` | | `100000` | |
| `NAS_MAX_SPREADSHEET_CELLS` | | `50000` | |
| `NAS_MAX_DOCUMENT_EXPANDED_BYTES` | | `67108864` | |
| `NAS_MAX_IMAGE_PIXELS` | | `25000000` | |
| `NAS_MAX_SEARCH_ENTRIES` | | `5000` | |
| `NAS_MAX_SEARCH_RESULTS` | | `100` | |
| `NAS_MCP_HOST` / `NAS_MCP_PORT` | | `0.0.0.0` / `8000` | |

## 安全說明

- 系統中唯一的 secret 是 SMB 密碼，只存在 docker secret file 裡。程式碼零硬編、`.env` 只有非敏感調校值（且已被 git-ignore）。
- 正式環境請綁 private interface，不要公開 `:8000`。
- share 名稱與 SMB 帳號是設定（`NAS_SHARE`、`NAS_USERNAME`）——請依部署環境設定，程式碼不假設任何特定值。

## License

MIT
