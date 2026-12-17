# CredInject

CredInject 是一個在本機執行的 MCP 伺服器，會把 Credential 注入到 HTTP 請求與程式中。Agent 永遠不會收到 Secret 值。它只用 ID 與欄位名稱指稱 Credential，實際的值在 CredInject 送出請求或啟動程式的當下才填入。

## 功能

- 以加密方式保存 Credential，可使用本機 SOPS Store、OpenBao，或讓同一個 Identity 同時使用兩者：
  - **SOPS + age（預設）。** 加密檔案存放在 Store 資料夾中，由一把 age 金鑰保護。`credinject setup` 會為本機所有 Identity 建立一把共用金鑰與一個共用 Store。
  - **OpenBao（`credinject-openbao`）。** 透過獨立的 Adapter 執行檔，讀寫 OpenBao 伺服器上的 KV v2 Secret。見[OpenBao Backend](#openbao-backend)與[本機 Store 與 OpenBao 並用](#本機-store-與-openbao-並用)。
- 以 stdio 提供 MCP 工具，讓 Agent 可以列出 Credential、使用 Credential 呼叫 HTTP API、使用 Credential 執行程式，若已啟用，也可管理借用與轉移。
- 寫入不含 Secret 值的稽核日誌。

每個 MCP 連線都會指定一個 **Identity**，例如 `claude`、`codex`、`opencode` 或 `agy`。Identity 只能看到自己擁有的 Credential，以及別人借給它的 Credential。

## 需求

- 目前的 Rust stable 工具鏈（edition 2024），用於建置。
- `sops` 與 `age`。`age-keygen` 隨 age 一起提供。CredInject 會先在 `credinject` 執行檔旁尋找每個工具，再到 `PATH` 中尋找。
- 僅 OpenBao 需要：一台具有 KV v2 mount、並採用 AppRole 或 Token 認證的 OpenBao 伺服器。
- 核准提示：Windows 預設的 `dialog` 提示等級會顯示對話框，`uac` 提示等級則使用 UAC（`runas`）提示。Linux 使用 polkit（`pkexec`），並且必須把 `packaging/linux/dev.credinject.approve.policy` 安裝為 `/usr/share/polkit-1/actions/dev.credinject.approve.policy`。

## 安裝

```sh
cargo install --path .
```

這會安裝 `credinject` 執行檔與 `credinject-openbao` Adapter。`credinject-approve` 是 Linux 的核准輔助程式，只在 Linux 使用。

## 快速開始

```sh
credinject setup
```

`setup` 會在 `~/.config/credinject/` 下建立以下內容。它不會覆寫既有的金鑰、Store 或設定檔，因此重複執行是安全的。

| 路徑 | 用途 |
| --- | --- |
| `key.txt` | 私密 age 金鑰。請勿放入 Git，並妥善備份。 |
| `store/` | Credential 的共用 SOPS Store。 |
| `state/` | 狀態 Store（轉移、借用與稽核日誌）。 |
| `daemon.json` | 受信任的設定檔。列出 `claude`、`codex`、`opencode` 與 `agy` 四個 Identity，全部使用共用的 Store 與金鑰。 |

`setup` 會為每個 Identity 印出一筆 MCP 設定。使用隱藏提示新增 Credential：

```sh
credinject add --interactive
```

在各個 Agent 中註冊 CredInject。設定項目不需要任何環境變數。以 Claude 為例：

```json
{
  "command": "/path/to/credinject",
  "args": ["serve", "claude"]
}
```

其他 Agent 請使用 `"args": ["serve", "codex"]`、`["serve", "opencode"]` 或 `["serve", "agy"]`。在 Windows 上，`command` 請指向 `credinject.exe`。

管理工具預設為啟用。若要在 `serve` 中排除 `manage_credential`，請加上 `--no-management`。

所有指令都可使用的全域選項：`--store`、`--key-file`（或 `SOPS_AGE_KEY_FILE` 變數）、`--config`（不可與 `--store` 或 `--key-file` 併用），以及 `--ca-file`（額外的 PEM CA 憑證，用於上游 HTTPS；憑證驗證維持開啟）。省略 `--config` 時，若 `~/.config/credinject/daemon.json` 存在，就會使用它。未指定 `--store` 或 `--key-file` 時，CLI 指令會從該檔頂層的 `store` 與 `key_file` 取得 Store 與金鑰；沒有 `daemon.json` 時，則使用 `~/.config/credinject/store` 與 `~/.config/credinject/key.txt`（金鑰檔僅在存在時使用）。明確指定的旗標優先。需要 Credential 的指令（`edit`、`remove`、`status`、`grant issue`、`transfer start`、`handoff prepare`）接受精確名稱；省略參數時會顯示編號清單，格式為 `N) 名稱 — 服務 — 擁有者`，不需要輸入 UUID。

## MCP 工具

Credential 相關工具：

- `list_credentials`：列出此 Identity 可見的 Credential，包含 ID、用途、欄位名稱與借用狀態。若同時設定本機 Store 與 OpenBao，會合併兩者。不回傳值。
- `describe_credential`：列出一個 Credential 的欄位名稱與用途。不回傳值。
- `http_request`：依 `credential_id`、`url` 與 `curl_config` 送出 HTTP(S) 請求。在 curl 設定中放入 `{{credential.FIELD}}` 佔位符，送出請求時才會填入。
- `run_with_credentials`：以範本執行程式（不經過 shell），Credential 以別名綁定。範本可使用 `{{credential_file}}`，代表已渲染檔案的路徑。部署作業建議優先使用此工具。
- `write_credential_file`：給必須使用明文檔案的應用程式使用的備用方式。它會把渲染後的檔案寫到 CredInject 主機上的 `output_path`。
- `save_credential`：依 Agent 自行產生的值建立或更新 Credential。建立時可用 `location`（`local` 或 `backend`）選擇來源，僅在 Identity 同時有兩種來源時需要。Secret 會經過此請求，因此不是 Agent 產生的 Secret 就避免使用。
- `update_credential_metadata`：變更自己擁有的 Credential 名稱或描述，不會碰 Secret。
- `manage_credential`（預設啟用）：擁有者與借用者的操作，見下一節。

## Identity、擁有權、借用與轉移

- **擁有者。** 擁有 Credential 的 Identity 可以修改其中繼資料、發出或撤銷借用、刪除，以及轉移它。
- **借用（Grant）。** `manage_credential` 搭配 `action: "grant"`，可把 Credential 借給另一個已設定的 Identity（`target`），期限為 `duration_seconds`（1 到 86400，預設 1800）。借用僅供 HTTP 使用，借用者不可再轉借。
  - `mode: "exclusive"`（預設）：借用期間，擁有者暫停使用。
  - `mode: "shared"`：擁有者仍可使用，多個借用者可同時持有共享借用。
  - 借用者可用 `release` 加上 `grant_id` 提前歸還。擁有者則以 `revoke` 結束借用。
- **轉移。** `transfer` 會把擁有權移交給另一個已設定的 Identity。只有接收的 Identity 需要在 `daemon.json` 中設定 `"allow_transfers": true`。使用外部 Backend 的 Identity 不能允許轉移。轉移方式取決於 Store：共用同一個 Store 與金鑰的 Identity（`setup` 的預設）只會做一次狀態更新，即切換擁有者、遞增 epoch 並清除授權，不搬移任何密文。使用獨立 Store 的 Identity 則會先驗證、搬移材料，最後才提交擁有權。若這類轉移中斷，可用 `resume_transfer` 繼續；`cancel_transfer` 則可取消，但僅限提交前。
- **核准。** 擁有者可以用 `credinject add --interactive` 或 `credinject edit` 為 Credential 設定核准政策。模式為 `none`、`every_use` 或 `window:<minutes>`（1 到 1440）。提示等級為 `dialog` 或 `uac`。需要核准的請求會讓擁有者看到作業系統提示，請求會等待 `approval.timeout_seconds`（預設 90，允許 10 到 120，於 `daemon.json` 中設定）。若擁有者拒絕或逾時，呼叫會失敗。Agent 應據實回報，不要反覆重試。
- **稽核。** 診斷資訊附加寫入 State Store 中的 `audit.log`，含時間戳記，且不含 Secret 值。若要改用其他檔案，請使用 `serve --log-file <path>`。

## CLI 參考

| 指令 | 用途 |
| --- | --- |
| `credinject setup` | 建立金鑰、共用 Store、State Store 與 `daemon.json`，並印出 MCP 設定。 |
| `credinject init [--recipient <age-public-key>]...` | 建立加密 Store 並登錄公開收件者。未指定 `--recipient` 時，從 `--key-file` 推導一個收件者。 |
| `credinject identity generate --key-file <path>` | 建立新的私密 age 金鑰。若檔案已存在則拒絕覆寫。 |
| `credinject identity public --key-file <path>` | 顯示公開收件者。絕不顯示私密金鑰。 |
| `credinject add [--interactive] [--name] [--description] [--username]` | 新增 Credential。Secret 值一律以隱藏提示輸入。 |
| `credinject list` | 列出金鑰可解密的 Credential，僅中繼資料：每筆一行、以 tab 分隔，依序為 id、名稱、服務、擁有者與描述（未知時為 `-`）。無法以該金鑰開啟的紀錄會回報在 stderr，不會靜默略過。 |
| `credinject edit [CREDENTIAL] [--editor <command>]` | 以完全相符的名稱編輯 Credential。省略參數時顯示編號清單。編輯器依序為 `--editor`、若 `code` 在 `PATH` 上則為 `code --wait`，否則為作業系統預設。明文絕不會印到 MCP。 |
| `credinject remove [CREDENTIAL] [--yes] [--identity <id>]` | 永久刪除 Credential。`--yes` 會略過名稱確認。 |
| `credinject status [CREDENTIAL] [--identity <id>]` | 顯示 Credential 的擁有者、借用與轉移進度。 |
| `credinject grant issue [CREDENTIAL] --borrower <id> [--duration-seconds N] [--mode exclusive\|shared]` | 擁有者發出借用。 |
| `credinject grant revoke [CREDENTIAL] [GRANT_ID]` | 擁有者撤銷借用。不加參數時，先用編號清單選憑證，再選借用。 |
| `credinject grant release [CREDENTIAL] [GRANT_ID]` | 借用者歸還自己的借用。不加參數時，先用編號清單選憑證，再選借用。 |
| `credinject transfer start [CREDENTIAL] --target <id>` | 開始轉移給另一個已設定的 Identity。 |
| `credinject transfer resume [CREDENTIAL] [TRANSFER_ID]` | 繼續中斷的轉移。不加參數時，先用編號清單選憑證，再選轉移。 |
| `credinject transfer cancel [CREDENTIAL] [TRANSFER_ID]` | 提交前取消轉移。不加參數時，先用編號清單選憑證，再選轉移。 |
| `credinject handoff prepare [CREDENTIAL] --recipient <age-public-key> --output <file>` | 寫出加密密文，用於離線交接。來源不變。 |
| `credinject handoff verify [CREDENTIAL] --input <file>` | 確認收件者可以解密此檔案。不會改變任何內容。不加憑證時，以編號清單列出檔案中的憑證供確認。 |
| `credinject handoff receive [CREDENTIAL] --input <file>` | 把密文匯入另一個已初始化的 Store。不加憑證時，以編號清單列出檔案中的憑證供確認。 |
| `credinject migrate-store --dry-run` | 顯示將發生的變更（數量、擁有者、衝突與目標路徑）。不寫入任何內容。 |
| `credinject migrate-store --apply [--target-store <dir>] [--target-key-file <file>]` | 把各 Identity 的 Store 重新加密到共用 Store 與金鑰，並取代 `daemon.json`（會保留備份）。預設為 setup 的位置。 |
| `credinject expand [--identity <id>]` | 展開從 stdin 讀入的 JSON 中的佔位符。見下文。 |
| `credinject serve [IDENTITY] [--identity <id>] [--no-management] [--log-file <path>]` | 以 stdio 提供 MCP 工具。 |

沒有預設 Identity：對 Credential 動作的指令使用 `--identity <id>`，setup 建立的為 `claude`、`codex`、`opencode` 或 `agy`，或 `daemon.json` 中設定的其他名稱。有 `daemon.json` 時，明確指定的名稱必須是已設定的 Identity 之一。省略時，若只有一個已設定的 Identity 就直接使用；有多個時，終端機會顯示編號清單供選擇，沒有終端機則指令會失敗並列出已設定的 Identity。`serve` 占用 stdio 進行 MCP，不會顯示清單，因此設定多個 Identity 時也必須指定 `--identity`。沒有 `daemon.json`（`--store`/`--key-file`）時，明確指定的名稱照字樣使用，省略時則沿用舊有的 `default`。

### `expand`

`expand` 會把 JSON 文件中字串值內的 `{{credential.<ref>.<field>[:<encoding>]}}` 替換掉，並把結果印在 stdout。它不需要執行中的伺服器。

- `<ref>` 是 Credential 的 UUID 或完全相符的名稱。名稱中含有 `.` 時，必須改用 UUID。
- 可選的編碼為 `raw`、`json`、`base64` 或 `urlencode`。
- 輸入上限為 1 MiB。
- 採失敗即關閉策略：任何錯誤都不會在 stdout 印出任何內容，錯誤訊息也絕不包含值。

```sh
echo '{"url":"https://api.example.com/v1/items","headers":{"Authorization":"Bearer {{credential.github-api.secret}}"}}' \
  | credinject expand --identity codex
```

## 整合其他程式或 MCP Server

讓程式在使用 JSON 參數前，先經過 `credinject expand --identity <id>`。Agent 只寫佔位符，值不會進入模型。Identity 由該 Agent 的 MCP 註冊在程式啟動時傳入。例如 `--credinject-identity codex` 是呼叫端程式的旗標，不是 CredInject 的旗標。請勿把它寫死在程式中。

## OpenBao Backend

`credinject-openbao` 是獨立的執行檔，使用 CredInject Backend 協定溝通。它在 `daemon.json` 中依 Identity 設定。每個 Adapter 實例只使用一個 KV v2 mount 與一個 prefix。

1. **啟用 KV v2 並寫入政策。** 以下範例使用 mount `kv` 與 prefix `credinject/app`。政策 `credinject-app` 需要以下權限：
   - `kv/data/credinject/app` 與 `kv/data/credinject/app/*`：`create`、`read`、`update`
   - `kv/delete/credinject/app/*`：`update`
   - `kv/metadata/credinject/app` 與 `kv/metadata/credinject/app/*`：`create`、`read`、`update`、`patch`、`list`

```sh
bao secrets enable -path=kv kv-v2
bao policy write credinject-app credinject-app.hcl
```

2. **建立 AppRole 憑證。** 啟用 AppRole、建立角色，並把 RoleID 與 SecretID 存入私有資料夾：

```sh
bao auth enable approle
bao write auth/approle/role/credinject-app token_policies=credinject-app token_ttl=15m token_max_ttl=1h secret_id_ttl=24h secret_id_num_uses=0
bao read -format=json auth/approle/role/credinject-app/role-id | jq -r '.data.role_id' > private/role-id
bao write -format=json -f auth/approle/role/credinject-app/secret-id | jq -r '.data.secret_id' > private/secret-id
```

   也可以改用定期 Token 檔（`bao token create -field=token -policy=credinject-app -period=24h`），取代 AppRole。

3. **撰寫 Adapter 設定**（`private/openbao-adapter.json`）：

```json
{
  "address": "https://openbao.example:8200",
  "mount": "kv",
  "prefix": "credinject/app",
  "role_id": "<role-id 檔案的內容>",
  "secret_id_file": "secret-id"
}
```

   若使用 Token 認證，請以 `"token_file": "openbao.token"` 取代 `role_id` 與 `secret_id_file`。私有 CA 請加上 `"ca_file"`。相對路徑以設定檔所在資料夾為基準。在 Unix 上，請讓這些檔案不可被群組與其他人讀取。位址必須是不含路徑的 API 根網址。除 loopback 位址外必須使用 HTTPS。HTTP 重新導向已停用。

4. **把 Identity 指向 Adapter。** 以下範例只讓 `claude` 使用 OpenBao Backend，不設定本機 Store。之後 `claude` 的 Credential 來自 OpenBao，且不允許轉移。若也要保留本機 Store，見[本機 Store 與 OpenBao 並用](#本機-store-與-openbao-並用)：

```json
{
  "identities": {
    "claude": {
      "backend": {
        "command": "credinject-openbao",
        "args": ["--config", "<絕對路徑>/private/openbao-adapter.json"]
      },
      "allow_transfers": false
    }
  }
}
```

   Adapter 必須位於 `PATH` 上，或與 `credinject` 放在同一資料夾；裸名稱的 `command` 會先在 `credinject` 旁尋找，再到 `PATH` 上尋找。接著執行 `credinject serve claude` 並呼叫 `list_credentials`。在尚未建立項目前，應會得到空清單。

**在 OpenBao 中存放 Credential。** prefix 之下的每個葉節點路徑是一個 Credential。資料鍵 `secret` 保存 Secret 值，其他資料鍵會成為同名的欄位。非 Secret 的中繼資料來自 KV v2 的 `custom_metadata`：`name`、`description`，以及可選的 `credinject_approval`。請在 OpenBao UI 中設定 `credinject_approval`，不要透過 Agent 設定。可用值為 `every_use`、`window:<minutes>`，或兩者加上 `:dialog` 或 `:uac` 後綴。無效的值會以失敗即關閉的方式視為 `every_use` 搭配 UAC 提示。

**限制。** 僅支援 KV v2。列出上限為 1,000 個 Credential，且不分頁。移除 Credential 會寫入一個空版本並軟刪除它；較舊的版本仍保留在 OpenBao 的保留政策之下，因此移除不會銷毀所有先前的 Secret 版本。

## 本機 Store 與 OpenBao 並用

同一個 Identity 可以同時使用本機 SOPS Store 與 OpenBao Backend。典型的分工是：只屬於某台機器的 Credential 留在本機 Store，共用基礎設施的 Credential 則存放在 OpenBao，透過 VPN 或 LAN 連線存取。

在 Identity 上同時設定兩種來源。當 Identity 的 `store` 有設定，或 `backend` 不存在且頂層已設定 `store` 時，會使用本機 Store。設定 `backend` 時會使用該 Backend。至少需要一個來源。

```json
{
  "identities": {
    "claude": {
      "store": "private/store",
      "key_file": "private/key.txt",
      "backend": {
        "command": "credinject-openbao",
        "args": ["--config", "private/openbao-adapter.json"]
      }
    }
  }
}
```

- **列出。** `list_credentials` 會合併兩個來源。本機項目與原本相同。每個 OpenBao 項目都帶有 `"source": "backend"`：

```json
{
  "credentials": [
    {
      "id": "e65784d0-4bda-4650-b0a1-f1240f50891c",
      "name": "Local test account",
      "description": "Exists only on this machine"
    },
    {
      "id": "1f0c3a52-7b1e-4c8e-9d2a-6b5f0e4c9a13",
      "name": "Shared API token",
      "description": "Kept in OpenBao",
      "source": "backend"
    }
  ]
}
```

  若同一個 UUID 同時出現在兩個來源，清單會採取失敗即關閉的方式，不會挑選其中一份。若某個來源無法讀取，仍會回傳另一個來源的項目，並加上 `"unavailable_sources": ["backend"]`。即使 OpenBao 無法連線（例如 VPN 中斷），本機 Credential 仍可使用，包括啟動時。

- **建立。** `save_credential` 在建立 Credential 時可選擇傳入 `location`，值為 `"local"` 或 `"backend"`。Identity 有 SOPS Store 時預設為 `local`，否則為 `backend`。更新、中繼資料變更與刪除都依該項目自身的來源處理：

```json
{
  "name": "Shared API token",
  "description": "Generated for the shared service",
  "location": "backend",
  "secret": "example-disposable-token"
}
```

- **存取 OpenBao 項目。** 決定權在 OpenBao 的政策，而不是 CredInject 的擁有權。Identity 只能使用其 Adapter 設定所對應的 OpenBao 政策所列出或解析的項目。CredInject 不會把 Backend 項目記錄為已擁有，因此探索、啟動註冊與 `owners` 對應表都會忽略它們。要區隔不同 Identity，請為每個 Identity 設定各自的 AppRole 或 Token 與政策。多個 Identity 列出同一個 OpenBao 項目是正常情況。Backend 項目不能被借出或轉移，此類請求會被拒絕，並顯示 `access to backend items is controlled by the backend's policy`。Approval（`credinject_approval`）與稽核照常適用；刪除 OpenBao 項目仍須通過 Approval 關卡。

## 安全說明

- Secret 值不會回傳給 Agent。工具只回傳 ID、欄位名稱與狀態。值只會在 CredInject 內部使用，用於 HTTP 請求、程式環境或已渲染檔案。請勿把 Secret 貼到對話中，應使用 `credinject add --interactive` 或 OpenBao UI。
- 信任模型假設 Agent 與使用者以同一個作業系統使用者身分執行。任何能以該使用者身分執行任意指令的程序，都能讀取 `key.txt` 與 Store。Identity 名稱不能作為防範同一帳號中不受信任 Agent 的安全邊界。
- 請保護好 `key.txt`。遺失它就等於失去 Store 的存取權。
- `write_credential_file` 會在主機上建立明文檔案。請優先使用 `run_with_credentials`。
- 核准政策請用 `credinject add --interactive` 或 `credinject edit` 設定（`approval` 欄位），若是 OpenBao 則用 `credinject_approval` 自訂中繼資料設定。`requires_approval` 只是 Agent 看到的狀態。對於每次使用或每段時間都需要擁有者確認的 Credential，請使用此設定。

## 開發

```sh
cargo build
cargo test
```

格式與 lint 檢查使用 `cargo fmt` 與 `cargo clippy`。

## 授權

Apache-2.0。見 [LICENSE](LICENSE)。
