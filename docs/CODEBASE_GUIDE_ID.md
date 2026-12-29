# Panduan Menyeluruh Codebase ARTEX

Dokumen ini menjelaskan arsitektur, alur eksekusi *end-to-end*, daftar fitur, paket Go, binary, sistem sandbox (`ARTEX_SANDBOX=required` dengan Daytona / Docker / Kubernetes), orkestrasi **Planner → Worker → Supervisor**, efisiensi tool calling, 42 *bundled skills*, serta 28 halaman antarmuka web ARTEX.

---

## 1. Ringkasan Sistem & Arsitektur

ARTEX adalah platform *autonomous & operator-assisted security testing* berbasis Go (backend), PostgreSQL (penyimpanan dua graf + state), Next.js/React (web UI), dan sandbox terisolasi (`artex-runner`) yang mendukung **Daytona**, **Docker**, dan **Kubernetes**.

```mermaid
flowchart TD
    UI["Web UI (Next.js / web/)"] -->|REST + SSE| Panel["Panel Server (cmd/artex + server/)"]
    Panel --> PG[("PostgreSQL (db/)")]
    Panel --> LLM["LLM Pool & Recorder (llmpool/, llmrec/)"]
    Panel --> Proxy["Recording MITM Proxy (traffic/)"]
    Panel --> Browser["Shared Camoufox Browser"]
    Panel --> Sidecars["Sidecars Opsional: Ghidra, JEPA, VPN Relay"]
    Panel -->|HTTP Runner API| Runner["artex-runner (cmd/artex-runner)"]
    Runner -->|ARTEX_RUNNER_BACKEND=daytona| Daytona["Daytona Cloud Sandbox"]
    Runner -->|ARTEX_RUNNER_BACKEND=docker| Docker["Docker Task Container + Egress Proxy"]
    Runner -->|ARTEX_RUNNER_BACKEND=kubernetes| K8s["Kubernetes Task Pod"]
```

### Prinsip Desain Utama
1. **Dua Graf Terhubung di PostgreSQL** (`db/schema.sql`):
   - **Asset Graph** (*apa yang ada?*): `companies`, `company_scope`, `assets`, `task_scope`.
   - **Exploration Graph** (*apa yang sudah dicoba, hasilnya, dan alasannya?*): `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*`.
2. **Isolasi Eksekusi (`ARTEX_SANDBOX=required`)**:
   - Secara default, panel **tidak** menjalankan proses agent atau perintah ke target secara langsung.
   - Semua eksekusi perintah dan trafik target didelegasikan ke `artex-runner` (Daytona / Docker / Kubernetes) melalui `ExecInSandbox` atau `sandboxHTTPRequest`.
   - Jika tidak ada konteks task sandbox (`SandboxContextMissing(ctx)`), tool jaringan/eksekusi akan *fail-closed*.
3. **Evidence-Driven Findings**:
   - Temuan kerentanan (`report_finding`) tidak boleh hanya klaim teks; pada mode eksploitasi, temuan harus terikat pada bukti nyata (`traffic_ref`, PoC output, atau screenshot) dan melewati *adversarial gate*.

---

## 2. Daftar Binary (`cmd/`) & Peta Paket Go

### 2.1 Binary di `cmd/` (13 Binary)
| Binary | Fungsi |
| --- | --- |
| `cmd/artex` | Server panel utama (REST API, SSE, agent engine, supervisor, web UI static assets) |
| `cmd/artex-runner` | Daemon eksekusi sandbox untuk backend `daytona`, `docker`, atau `kubernetes` |
| `cmd/artex-egress-proxy` | Proxy keluar per-task (penegakan scope, audit koneksi, routing upstream/VPN) |
| `cmd/artex-exec-wrap` | Wrapper eksekusi di dalam container worker (Landlock, pembatasan fd/env, kill tree) |
| `cmd/artex-nmap` | Shim `/usr/local/bin/nmap` untuk TCP connect scan melalui task SOCKS5 proxy |
| `cmd/artex-adb` | Shim `/usr/local/bin/adb` yang mengarah ke broker terisolasi per-task |
| `cmd/artex-adb-broker` | Broker protokol ADB yang membatasi serial device dan memblokir perintah berbahaya |
| `cmd/artex-adb-relay` | Relay TCP worker ke endpoint ADB melalui task egress proxy |
| `cmd/artex-android-surface` | Ekstraktor statis offline untuk permukaan serangan APK Android |
| `cmd/artex-mcp-bridge` | Bridge MCP stdio ↔ HTTP di lingkungan terisolasi |
| `cmd/artex-mcp-server` | Server MCP yang mengekspos kapabilitas ARTEX ke klien eksternal |
| `cmd/artex-archive-check` | Utilitas verifikasi integritas arsip task |
| `cmd/artex-evidence-verify` | Utilitas verifikasi bukti ekspor temuan |

### 2.2 Peta Paket Go Utama
| Paket | Tanggung Jawab |
| --- | --- |
| `server` | ~270 endpoint HTTP (`server/server.go`), `Manager`, `Engine`, `Supervisor`, `Autonomy`, auth JWT, SSE broadcaster |
| `agent` | Peran LLM (`planner`, `worker`, `mainagent`, `retester`, `chat`), seluruh tool domain, `modes`, `toolrag`, `deferred_builtin`, `multi_tool_call` |
| `agent/intel` | Katalog inteligensi offline (`tech_correlations.json`, `port_correlations.json`, `tools_catalog.json`, `attack_chains.json`) |
| `sandbox` | Klien & server runner, backend `daytona.go`, `docker.go`, `kube.go`, kebijakan egress & validasi |
| `db` | Seluruh persistensi PostgreSQL, migrasi otomatis (`db/migrations/`), enkripsi kolom rahasia AES-256-GCM |
| `intercept` & `guard` | Hook `PreToolUse` / `PostToolUse`: Target Gate, Approval Judge, Safety Policy, Risk Scoring, Deferrable Builtins |
| `traffic` & `wire` | MITM recording proxy, HAR export, rewrite/tamper hooks (`hookvm`), `RawHTTP` (desync) & `RaceHTTP` (barrier) |
| `evidence` & `report` | Penyimpanan snapshot traffic/bukti dan ekspor laporan (Markdown, CSV, JSON, Word) |
| `egress` | Rate limiter per-host, jitter, backoff 429/503 sesuai *noise profile* |
| `llmpool` & `llmrec` | Rotasi/failover profil LLM dan perekaman riwayat request/response |
| `mcphttp` | Klien MCP HTTP/SSE (termasuk pagination tool list) |
| `chatbridge` & `notify` | Integrasi chat eksternal dan notifikasi (Email, Webhook, Telegram, Slack, Teams, Feishu, DingTalk, WeCom) |
| `repeater`, `webshell`, `oob` | Inti replay paket raw HTTP, klien webshell, dan pelacakan callback out-of-band |
| `survey`, `c2client` | Integrasi OSINT publik (FOFA/Quake/Hunter) dan klien API `goc2-server` |
| `android`, `ghidra`, `jepa`, `rsi` | Analisis APK, integrasi sidecar Ghidra, model JEPA, serta ekstraksi pelajaran (RSI lessons) |
| `landlock`, `archivestore`, `telemetry` | Isolasi filesystem Linux, penyimpanan arsip task, dan ekspor OpenTelemetry |

---

## 3. Alur Kerja End-to-End

### 3.1 Alur Task & Agent Loop

```mermaid
sequenceDiagram
    participant Op as Operator / UI
    participant API as Panel (server/)
    participant Plan as Planner
    participant Work as Worker (Sandbox)
    participant Sup as Supervisor Panel
    participant DB as PostgreSQL

    Op->>API: POST /api/tasks (target, mode, scope)
    API->>DB: Buat task, scope, dan seed goals
    API->>Plan: Jalankan iterasi perencanaan
    Plan->>DB: Baca graph_overview, facts, findings, assets
    Plan->>DB: Buat hipotesis & add_intent
    API->>Work: Tugaskan intent ke Worker
    Work->>Work: Jalankan tool (multi_tool_call) di Daytona/Docker/K8s
    Work->>DB: record_fact, insert_assets, record_coverage, report_finding
    API-->>Sup: Stream activity tool_result
    Sup->>Plan: NotifyHint (consensus avoid / next / excluded)
    Work->>API: Settlement / Wrap-up saat selesai atau mendekati batas
    API->>Plan: Bangunkan Planner untuk evaluasi goal & iterasi berikutnya
```

- **Intake & Engagement Mode** (`server/autonomy_intake.go`, `agent/modes.go`):
  Task diklasifikasikan ke salah satu dari 8 mode: `auto`, `bug-bounty`, `red-team`, `ctf`, `blue-team`, `forensic`, `reverse-engineering`, `mobile-pentest`. Mode ini menentukan *noise profile*, strategi supervisor, *safety profile* (`exploitation_allowed`), dan *recommended skills*.
- **Planner** (`agent/planner.go`):
  Tidak mengeksekusi eksploitasi langsung secara massal; ia membaca graf eksplorasi, membuat hipotesis, mengelola scope/asset, menentukan *intent* baru, dan menutup goal (`prove_goal` / `goal_met`).
- **Worker** (`agent/worker.go`):
  Mengeksekusi **satu intent** secara fokus di workspace terisolasi (`tasks/<id>/i<intentID>`). Didukung `multi_tool_call` (batch paralel hingga 12 tool call per turn), batas turn (`MaxTurns`), dan *wrap-up/settlement* otomatis saat waktu atau turn hampir habis.
- **MainAgent** (`agent/mainagent.go`):
  Menangani instruksi langsung operator di task berjalan (`steer_work`, `kill_work`, `add_intent`, `set_goals`, `set_constraints`).
- **Retester** (`server/finding_retest_*.go`):
  Melakukan pengujian ulang (*clean-room retest*) untuk memverifikasi apakah temuan masih dapat direproduksi.

### 3.2 Alur Sandbox Execution (`ARTEX_SANDBOX=required`)

Arsitektur sandbox dibagi menjadi dua variabel lingkungan:
- **Panel (`artex`)**: `ARTEX_SANDBOX=required` — mewajibkan semua eksekusi agent didelegasikan ke runner (tanpa fallback ke host panel).
- **Runner (`artex-runner`)**: `ARTEX_RUNNER_BACKEND=daytona` | `docker` | `kubernetes`.
  - Jika `ARTEX_RUNNER_BACKEND` tidak diset tetapi `ARTEX_DAYTONA_API_KEY` ada, runner otomatis memilih backend **Daytona**.
  - Panel secara otomatis menyegarkan `isolation.backend` melalui `/api/health` dan `/api/system/runtime` bahkan jika `artex-runner` baru menyala setelah panel.

| Status | Tool / Fitur | Perilaku di Mode `ARTEX_SANDBOX=required` |
| --- | --- | --- |
| **Aktif di Sandbox** | `Bash`, `py_exec`, `port_scan`, `dir_scan`, `dns_lookup`, `tls_inspect`, `waf_detect`, `fingerprint`, `run_poc_verify`, `repeater_send`, `repeater_capture`, `webshell_*`, `auto_escalate`, `web_screenshot`, `droid_annotate`, `cve_lookup`, file tools, custom command/script tools, shared browser MCP | Dieksekusi melalui `ExecInSandbox` atau `sandboxHTTPRequest` di dalam sandbox (Daytona/Docker/K8s); *fail-closed* bila tidak ada konteks task sandbox |
| **Aktif di Panel (Non-Target)** | `match_poc`, `save_poc`, `fofa_search`, `quake_search`, `hunter_search`, `kb_search`, `dict_*`, `api_model_*` | Hanya mengakses DB lokal atau API OSINT publik (menggunakan API key panel) |
| **Dibatasi / Opt-in** | `c2_*`, `frida*`, host `droid_*` (`adb`) | Disembunyikan dari schema worker di sandbox agar tidak boros token; di dalam sandbox gunakan `/usr/local/bin/adb` broker & `frida` via `Bash` |
| **Opt-in** | `shell_open`, `shell_send`, `shell_read`, `shell_close`, `shell_list` | Interactive PTY shell, aktif jika `ARTEX_SANDBOX_INTERACTIVE_SHELL=1` |
| **Diblokir di REST UI Panel** | `POST /api/tools/portscan`, `/dirscan`, `/webshell/*`, `/c2/*`, `/repeater/send\|capture` | Ditolak oleh `server/routes.go` pada mode required karena request UI panel tidak membawa konteks task sandbox |

### 3.3 Alur Supervisor Panel (`server/supervisor.go`)
- Memantau aliran `activity` task dan menjaga *rolling state* (`phase`, `tested[]`, `excluded[]`).
- **5 Strategy Lenses**: `steady`, `validation`, `offensive`, `stealth`, `guarded` (ditambah mode khusus `cleanup` untuk task pembersihan data uji).
- **Mode Single-Call** (`ARTEX_SUPERVISOR_SINGLE_CALL=1` / toggle di UI Settings): mengevaluasi seluruh lens aktif dalam **1 request LLM** (~5× lebih hemat token dan latency) lalu tetap melakukan *consensus merge* per-lens.
- **Deduplikasi Hint**: menyimpan `lastHintHash` sehingga saran identik lintas round tidak di-spam ulang ke planner.
- Output yang dihasilkan diringkas dengan *redaction* rahasia (Bearer token, API key, password, URL credentials) dan dikirim ke planner via `NotifyHint("supervisor", hints)`.

### 3.4 Keamanan, Guard & Evidence Gate
- **Target Gate** (`intercept/`): memvalidasi target yang dideklarasikan setiap tool call terhadap scope task dan aturan blokir/pinning.
- **Safety Policy** (`guard/safety.go`): memfilter tool kelas eksploitasi pada mode read-only (`blue-team`, `forensic`).
- **Failure-Loop Guard**: menghentikan intent jika terjadi 3 kegagalan deterministik identik berturut-turut.
- **Mutation Lease**: mencegah dua worker memodifikasi state host yang sama secara bersamaan tanpa koordinasi (`lease_status` / `wait_for_lease`).
- **Finding Proof Gate**: mewajibkan bukti traffic/PoC terverifikasi sebelum temuan dapat menutup goal.

---

## 4. Katalog Fitur Utama

- **Recon & Asset Management**: Asset Graph multi-company, auto-enrichment DNS/HTTP, `port_scan` (proxy-aware SOCKS5/HTTP/direct), `dir_scan`, `dns_lookup`, `tls_inspect`, `waf_detect`, `fingerprint`, ingest hasil `bbot`, `nmap -oX`, APK (`ingest_android_surface`), dan source tree (`ingest_source_surface`).
- **Web, API & Network Testing**: `RawHTTP` (pengujian smuggling/desync & raw framing), `RaceHTTP` (barrier concurrency untuk TOCTOU/race condition), `AuthMatrix` + RAM-only `SessionVault`, `Repeater`, pustaka PoC `nuclei` (`match_poc`, `run_poc_verify`, `save_poc`), `webshell_*`, `auto_escalate`, dan OOB callback tracking.
- **Traffic Recording & Browser**: MITM proxy, pencarian/filter traffic, ekspor HAR, rewrite/tamper rules, serta shared Camoufox browser yang dapat diambil alih operator secara live.
- **Static Analysis, Mobile & Reverse Engineering**: Mode audit source code (`codeaudit`), integrasi sidecar `ghidra`, ekstraksi statis APK (`android-surface`), pengujian device via `artex-adb-broker` (`android-device`), dan analisis biner/Electron (`electron-fuses`).
- **Inteligensi, Memori & Automasi**: `agent/intel` offline correlations, Dreamer reflection, RSI lessons, JEPA, LLM pool failover, Chat Bridge, notifikasi multi-kanal, arsip/restore task, dan ekspor laporan (Markdown/CSV/JSON/Word).

---

## 5. Efisiensi Tool Call & Konfigurasi Optimal

Variabel default yang disarankan (sudah diaktifkan di `docker-compose.yml` dan `docker-compose.ghcr.yml`):

```env
ARTEX_DEFERRED_BUILTIN_TOOLS=on
ARTEX_SUPERVISOR_SINGLE_CALL=1
ARTEX_MAX_TOOL_CONCURRENCY=10
# Opsional: aktifkan lexical projection tool per-intent
# ARTEX_TOOL_RAG=1
# ARTEX_TOOL_RAG_TOPK=12
```

- **`multi_tool_call`**: mengeksekusi 1–12 tool call independen secara paralel dalam satu turn.
- **`ARTEX_DEFERRED_BUILTIN_TOOLS=on`**: menunda pemuatan schema tool khusus (`ingest_*`, `traffic_*`, `cve_lookup`, `knowledge_lookup`, `kb_search`, `dict_*`, `carrier_parse`, `api_model_*`, `match_poc`, `save_poc`, `ghidra_*`) sampai dibutuhkan.
- **`ARTEX_TOOL_RAG=1`**: memproyeksikan daftar tool dengan BM25 sesuai deskripsi intent (tool inti termasuk `multi_tool_call` selalu dipertahankan).
- **Pemangkasan Dead Tools di Sandbox**: tool host-only (`c2_*`, `frida*`, host `droid_*`) tidak lagi dikirim ke schema worker saat `ARTEX_SANDBOX=required`.

---

## 6. Ekosistem Skills (42 Bundled Skills)

Seluruh skill berada di `skills/<nama>/SKILL.md` dan direkomendasikan otomatis oleh `agent/modes.go` maupun `agent/intel/data/*.json`:

| Kategori | Daftar Skill |
| --- | --- |
| **Web & API (Core + OWASP)** | `web-injection`, `web-ssrf-request-abuse`, `web-auth-session`, `web-xss-client-side`, `web-file-upload-traversal`, `api-recon`, `api-security`, `ai-app-security` |
| **Recon & Scanning** | `recon-web-osint`, `bbot-recon`, `nuclei-scan`, `scopesentry` |
| **Framework Specific** | `framework-django`, `framework-dotnet`, `framework-express`, `framework-laravel`, `framework-nextjs`, `framework-spring`, `framework-wordpress` |
| **Protokol, Cloud & AD** | `proto-graphql`, `proto-ldap`, `proto-smb`, `proto-ssh`, `ad-network-audit`, `cloud-k8s-audit` |
| **Mobile, Binary & RE** | `android-surface`, `android-device`, `binary-security-review`, `electron-fuses`, `ghidra`, `rea`, `edr-bypass-re` |
| **Code Audit & Supply Chain** | `codeaudit`, `greybox-source`, `gsc-sast`, `third-party-code-review`, `patch-diff` |
| **Browser, Evidence & Utilitas** | `pentest-browser`, `playwright-cli`, `gomoufox-browser`, `finding-evidence`, `homoglyph` |

---

## 7. Peta Antarmuka Web (`web/src/app/(main)/`)

| Grup | Route | Fungsi |
| --- | --- | --- |
| **Utama** | `/dashboard`, `/chat` | Ringkasan status sistem (termasuk Sandbox Daytona, VPN Exit, Supervisor, Shared Browser) dan antarmuka chat |
| **Operasional (`function/`)** | `/function/tasks`, `/function/batch`, `/function/assets`, `/function/findings`, `/function/traffic`, `/function/browser`, `/function/toolbox`, `/function/workspace`, `/function/commands`, `/function/knowledge`, `/function/codeaudit`, `/function/c2`, `/function/webshell`, `/function/llm-records`, `/function/sync` | Manajemen task, batch, aset, temuan, perekaman traffic, live browser, toolbox, file workspace, riwayat perintah, knowledge base, audit kode, C2, webshell, rekaman LLM, dan sinkronisasi |
| **Sistem (`system/`)** | `/system/settings`, `/system/agents`, `/system/llm`, `/system/mcp`, `/system/skills`, `/system/tools`, `/system/pocs`, `/system/intercept`, `/system/notify`, `/system/chat-bridge`, `/system/logs` | Pengaturan runtime & Supervisor (termasuk toggle **Single-Call Multi-Lens Mode**), konfigurasi agent, profil LLM, MCP server, katalog skill, tool, pustaka PoC, aturan intercept, notifikasi, chat bridge, dan log live |

---

## 8. Dokumen Terkait di `docs/`
- [ARCHITECTURE.md](ARCHITECTURE.md) — Peta paket dan aturan migrasi database
- [SANDBOX.md](SANDBOX.md) — Detail teknis sandbox, egress proxy, `artex-nmap`, dan `artex-adb`
- [OPS.md](OPS.md) — Panduan operasional produksi
- [MCP-CONTAINERS.md](MCP-CONTAINERS.md) & [MCP_SERVER.md](MCP_SERVER.md) — Integrasi MCP
- [LANDLOCK.md](LANDLOCK.md) — Isolasi filesystem Linux
