# Audit workflow ARTEX (live) — 10 Desember 2026

Audit lanjutan dari [audit statis 9 Desember](workflow-audit-2026-12-09.md). Audit
sebelumnya memeriksa source dan fixture terisolasi. Audit ini menjalankan **instance
produksi yang benar-benar berjalan** di host ini, dengan target milik operator
(`www.kabarjagad.id`), untuk membuktikan apakah Nuclei dan tool lain dijalankan oleh
workflow — bukan hanya tersedia di image.

**Verdict: toolchain dan jalur ingest terbukti bekerja end-to-end setelah empat bug
workflow diperbaiki.** Sebelum perbaikan, tidak ada satu pun intent yang berhasil
menjalankan Nuclei sampai selesai dan menyerap hasilnya, walaupun binary, template,
proxy, dan skill semuanya ada. Rantai kegagalannya bukan satu bug, melainkan empat
yang saling menutupi: proxy mati, sandbox mati, ingest membuang semua baris, dan
`record_fact` menolak input.

## Lingkungan yang diaudit

| Item | Nilai |
| --- | --- |
| Layanan | `artex.service` (`/opt/artex/artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788`), user `artex` |
| Runner | `artex-runner.service` di `127.0.0.1:8789`, backend `daytona`, snapshot `artex-worker-v10` |
| Database | PostgreSQL `127.0.0.1:5432`, db `artex` |
| Versi awal | `0.28.12` (tag `ded238ca`) |
| Versi akhir | `0.28.17` (commit `bea82c7b`) |
| Sandbox | Daytona, sandbox per task, `autoDeleteInterval=0`, memori efektif **1 GiB**, 6 vCPU |
| Isolasi | `ARTEX_SANDBOX=required`, tanpa fallback host |

Pemeriksaan memakai JWT operator yang ditandatangani dari `/opt/artex/keys/jwt.key`
(hanya baca) untuk memanggil API, plus akses langsung ke tabel `activity`,
`exploration_nodes`, `task_scope`, dan `agent_skill_visibility`.

## Temuan dan perbaikan

### B1 — P0: proxy egress menunjuk container yang sudah berganti IP

`/opt/artex/.env` berisi `ARTEX_DAYTONA_EGRESS_PROXY=http://192.168.96.4:8888`.
`192.168.96.4` sekarang adalah `daytona-redis-1`; proxy VPN hidup di
`artex-vpn-proxy` = `192.168.96.7`. Setiap sandbox mewarisi `HTTP_PROXY` mati, sehingga
Nuclei keluar dengan `all proxies are dead`, dan worker mencatat "proxy recording mati"
sebagai blokir lingkungan. Ini yang membunuh intent 27621, 27627, 27631, 27640, 27643.

**Bukti:** dari dalam sandbox, `curl -x http://192.168.96.4:8888` → `proxy_http=000`;
`curl -x http://192.168.96.7:8888` → `proxy_http=200`.

**Perbaikan:** `.env` diarahkan ke `http://192.168.96.7:8888` (backup
`.env.bak-20261209T164827Z`). Catatan operasional: alamat ini adalah IP container
Docker, jadi **akan berubah lagi setiap `docker compose up` ulang**; lihat S1.

### B2 — P0: sandbox yang mati di-cache selamanya

Sandbox task dihentikan ketika satu perintah menyentuh `timeout_ms`, dan dengan
`autoDeleteInterval=0` sandbox yang berhenti langsung dihapus. Runner tetap menyimpan
entri itu di `b.tasks[taskID]`, jadi setiap exec berikutnya menjawab
`502 sandbox task not found` — dan agen membacanya sebagai "backend sandbox rusak",
bukan "coba lagi". Sembilan intent berturut-turut (27608…27653) menulis fact bahwa
sandbox tidak tersedia, padahal sandbox baru bisa dibuat.

**Perbaikan** (`sandbox/daytona.go`, commit `ae52917c`): `Exec` memperlakukan 404/502
saat push sebagai entri basi — buang, buat sandbox baru, ulangi sekali. Workspace ada
di sisi panel, jadi tidak ada data hilang. Ditambah `TestDaytonaExecReplacesStaleSandbox`.

### B3 — P0: `ARTEX_DAYTONA_MEMORY_GIB` ditolak Daytona, dan gagalnya terlihat seperti backend rusak

Ukuran sandbox 1 GiB terlalu kecil: satu pass Nuclei `-tags tech,exposure` memuncak
**853 MB RSS** (terukur dari `memory.current` di dalam sandbox). Menambah memori lewat
`ARTEX_DAYTONA_MEMORY_GIB` justru membuat Daytona menolak **setiap** create dengan
`400 Cannot specify Sandbox resources when using a snapshot`, yang sampai ke agen
sebagai kegagalan backend pada setiap exec.

**Perbaikan** (`sandbox/daytona.go`): `NewDaytonaBackend` menolak
`CPU/MEMORY_GIB/DISK_GIB` saat startup dengan pesan yang menyebut penyebabnya, dan
`createSandbox` tidak lagi mengirim field itu. Ditambah
`TestDaytonaCreateOmitsResourceSizing`. Ukuran sebenarnya harus masuk ke snapshot;
lihat S2.

### B4 — P0: `ingest_scan_output` membuang setiap match Nuclei

Baris JSONL Nuclei membawa pasangan request/response penuh dan panjangnya ratusan KiB.
`readJSONLines` memperlakukan apa pun yang melewati buffer baca 64 KiB sebagai tidak
bisa diparse, jadi pass nyata menghasilkan
`{"events":0,"oversized_lines":5,"facts_written":0}` **dengan status sukses**. Worker
membacanya sebagai "scan tidak menemukan apa-apa"; pada task 48 worker hanya berhasil
setelah memangkas file dengan Python sendiri, dan itupun bukan jalur yang
didokumentasikan.

**Perbaikan** (`agent/scan_ingest.go`, commit `bea82c7b`): baris panjang di-buffer
sampai batas 8 MiB lalu diparse; hanya baris di atas batas yang dihitung oversized.
bbot tetap memakai batas 64 KiB dengan meneruskannya eksplisit. Ditambah diagnosis:
file yang tidak menghasilkan record sambil membuang baris sekarang mengembalikan
`diagnosis` yang menyebut penyebabnya, karena `events: 0` saja terbaca sebagai scan
bersih.

### B5 — P1: `record_fact` menolak `facts` yang dikirim sebagai string JSON

Sebagian provider mengirim `{"facts":"[{...}]"}` (array sebagai string). Decoder
menuntut `[]json.RawMessage` dan menolak dengan
`facts must be an array: cannot unmarshal string`, lalu fail-loop guard mem-pause
intent. Ini yang membekukan task 42 intent 27590 dan muncul 433 kali di `activity`.

**Perbaikan** (`agent/fact_input.go`, commit `8a3b65e8`): string JSON yang berisi array
dibuka sebelum validasi kontrak; penolakan lain (salinan field di top level, list
kosong, JSON rusak) tetap berlaku. Ditambah `TestRecordFactAcceptsStringEncodedFacts`.

### B6 — P1: skill scanner tidak pernah terlihat oleh agen

`nuclei-scan` dan `bbot-recon` ada di image dan di `skills/`, tetapi
`builtinSkillVisibility` tidak menyebutnya, sehingga `agent_skill_visibility` hanya
berisi empat skill. Worker karena itu hanya pernah menjalankan `command -v nuclei` —
membuktikan binary ada, bukan menjalankan scan. Task 37–41 semuanya berhenti di titik
itu.

**Perbaikan** (`db/db.go`, commit `8a3b65e8`): `nuclei-scan` di-seed untuk
worker/pentest/planner dan `bbot-recon` untuk worker/pentest. Ditambah blok prompt
code-owned `workerScannerBlock` yang menyatakan bahwa cek binary bukan scan, beserta
pass `-duc`/`-ni`/proxy/`ingest_scan_output`, dan
`TestBuiltinScanSkillsAreVisibleByDefault` + `TestWorkerScannerGuidanceIsCodeOwned`.

### B7 — P2: skill di `/opt/artex/skills` tertinggal dari repo

Direktori skill di instalasi tidak berisi `nuclei-scan` (juga tidak berisi
`framework-*`, `ghidra`, `proto-*`, `finding-evidence`, `pentest-browser`), walaupun
DB sudah menandainya visible. Worker pertama task 44 menjawab
"The nuclei-scan skill isn't available in this environment". Sudah disalin ulang;
lihat S3.

## Bukti end-to-end setelah perbaikan

Task 49 (`ARTEX audit — raw JSONL ingest proof`), target `https://www.kabarjagad.id`,
scope disetujui operator. Worker menjalankan, dalam satu intent:

1. `Skill {"name":"nuclei-scan"}` — skill termuat.
2. `nuclei -u https://www.kabarjagad.id -id wordpress-detect,tech-detect,waf-detect
   -duc -ni -nc -rl 2 -c 1 -timeout 10 -jsonl -o nuclei-out/raw.jsonl` — **file tidak
   dipangkas**.
3. `ingest_scan_output {"format":"nuclei-jsonl","path":"nuclei-out/raw.jsonl"}` →
   `{"events":5,"facts_written":5,"assets_written":5,"hosts":1,"urls":1,"oversized_lines":0,"skipped":0,"truncated":false}`.
4. `record_fact` → fact `27733` (summary menyebut 5 events / 5 facts / 5 assets), di atas
   lima fact per-match `27729`–`27731` yang ditulis ingest.

Match yang masuk: `wordpress-detect` (WordPress 7.2), `tech-detect` ×3,
`waf-detect` — semuanya `info`, sesuai sifat teknologi-deteksi. `findings` untuk task
ini berjumlah **0**, yang benar: match bukan bukti, dan ingest menulis fact
`unverified scanner result` plus asset, bukan finding.

Verifikasi pendukung di sandbox yang sama: `nuclei -version` → v3.11.1;
`nuclei -tl -duc | wc -l` → 13899 template; `find http/technologies → 1163`,
`http/exposures → 712`.

## Yang masih terbuka

### S1 — P1: alamat proxy egress rapuh
`ARTEX_DAYTONA_EGRESS_PROXY` memakai IP container yang berubah saat stack Daytona
dibuat ulang. Sebaiknya diarahkan ke nama layanan stabil (mis. `http://artex-vpn-proxy:8888`
pada network yang sama) atau disimpan sebagai setting yang divalidasi saat startup
dengan health check, supaya kesalahan ini muncul sekali di startup, bukan sebagai
"proxy mati" di dalam setiap intent.

### S2 — P1: memori sandbox 1 GiB membatasi scanner
Sizing harus masuk ke snapshot (`artex-worker-v10`), karena Daytona menolak resource
saat memakai snapshot. Dengan 1 GiB, satu pass `-tags tech,exposure` (≈6 menit, puncak
853 MB) hanya lewat kalau tidak ada proses lain; pass yang lebih lebar akan OOM.
Rekomendasi: snapshot 4 GiB, atau jaga setiap pass tetap sempit (sudah ditulis di
`skills/nuclei-scan/reference.md`).

### S3 — P2: skill tidak ikut ter-deploy
`/opt/artex/skills` tidak disinkronkan oleh `deploy.sh` untuk mode systemd. Skill baru
di repo tidak akan muncul sampai disalin manual. Ini menjelaskan kenapa perbaikan
visibilitas saja tidak cukup.

### S4 — P2: `tasks.status` tetap `created` selama task berjalan
Task 42–49 semuanya berstatus `created` walau activity, intent, dan fact berjalan;
hanya berubah saat selesai. UI/otomasi yang membaca kolom ini tidak bisa membedakan
"belum mulai" dari "sedang berjalan". Perlu ditelusuri terpisah; tidak diperbaiki di
audit ini.

### S5 — P2: task-archive worker mati saat startup
`[task-archive] recover file staging: unlinkat ... permission denied` lalu
`worker disabled because startup recovery is incomplete`. Penyebabnya direktori hasil
pull Daytona dimiliki runner dengan mode 0o755, sehingga panel tidak bisa
menghapus/mengganti nama. Ada pekerjaan lokal yang menambahkan
`shareDirWithParentGroup` (`sandbox/dirgroup_unix.go`) tetapi belum masuk commit ini;
arsip task tetap nonaktif sampai itu selesai.

### S6 — P2: planner menyalahkan prasyarat yang tidak ada
`report_planning_wait` beberapa kali ditolak dengan
`node X is not a scheduled, paused, or evidenced blocked prerequisite` (activity
763352, 763516, 763537). Planner lalu mengulang dengan daftar berbeda. Ini bukan
kebuntuan, tetapi memboroskan ronde dan menutupi penyebab sebenarnya.

### S7 — P3: supervisor menyarankan arah yang tidak bisa dijalankan
Supervisor menilai worker "drifting back into recon" saat worker justru sedang
menjalankan pass Nuclei yang diminta. Saran ini tidak berbahaya (ditandai bukan
instruksi operator) tetapi menambah noise di context.

## Batas bukti

- Target yang dipakai hanya `www.kabarjagad.id`, milik operator, dengan scope disetujui
  lewat API. Tidak ada host pihak ketiga yang dipindai.
- Pass Nuclei yang dijalankan bersifat teknologi-deteksi (`-id` eksplisit, rate 2 rps,
  `-ni`, `-duc`, template baked) dan **tidak** memakai template CVE/eksploitasi.
- Finding, traffic binding, dan `prove_goal` tidak diuji ulang di audit ini; match
  sengaja dibiarkan sebagai fact, bukan finding.
- Browser/Camoufox, Kubernetes, dan Docker backend tidak dijalankan.
- Empat perbaikan kode sudah di-commit dan di-deploy; `scripts/verify.sh --go-only`
  lulus penuh sebelum deploy.

## Urutan tindak lanjut

1. **S1** — ganti alamat proxy ke nama layanan stabil + health check saat startup.
2. **S2** — snapshot 4 GiB, lalu ukur ulang pass `tech,exposure`.
3. **S3** — masukkan `skills/` ke langkah deploy systemd.
4. **S5** — selesaikan `shareDirWithParentGroup` agar arsip task hidup lagi.
5. **S4/S6/S7** — diagnosis terpisah; ketiganya menurunkan kualitas sinyal, bukan
   menghalangi eksekusi.
6. Setelah itu, satu engagement penuh: goal → planner → beberapa intent → finding →
   `bind_finding_traffic` → `prove_goal`, dengan receipt scan sebagai kriteria
   penerimaan seperti pada audit sebelumnya.

Sampai langkah 1–3 selesai, status yang tepat: **jalur Nuclei terbukti bekerja pada
konfigurasi ini, tetapi belum tahan terhadap restart infrastruktur.**

## Tindak lanjut — 2026-12-11

Temuan di atas dibiarkan apa adanya sebagai catatan pada tanggalnya. Bagian ini
mencatat apa yang sudah dikerjakan setelahnya.

| Temuan | Keadaan sekarang | Bukti |
| --- | --- | --- |
| S1 — alamat proxy rapuh | Selesai. `ARTEX_DAYTONA_EGRESS_PROXY` memakai nama (`http://artex-vpn-proxy:8888`), di-resolve pada setiap exec; `Ping` juga menguji TCP ke proxy. | `sandbox/daytona.go:egressProxyAddr`, `TestEgressProxyAddrResolvesName`, `TestDaytonaExecResolvesProxyPerExec`, `TestDaytonaPingChecksEgressProxy`; [sandbox-restart-resilience.md](sandbox-restart-resilience.md) |
| S2 — memori sandbox 1 GiB | Selesai di infrastruktur. Snapshot aktif `artex-worker-v11`: 2 vCPU, 4 GiB memori, 10 GiB disk, diverifikasi dari `/sys/fs/cgroup/memory.max` = 4294967296. Ukuran lebih besar butuh snapshot baru karena Daytona menolak resource saat memakai snapshot. | [sandbox-restart-resilience.md](sandbox-restart-resilience.md) §Ukuran sandbox |
| S3 — skill tidak ikut ter-deploy | Selesai. `scripts/sync-skills.sh` mempublikasikan `skills/` dari arsip rilis ke direktori skill panel; `deploy.sh` mode systemd memanggilnya pada setiap deploy, `build.sh` menyertakannya dalam arsip. Arsip tanpa `skills/`, `skills/` kosong, atau direktori tanpa `SKILL.md` ditolak, dan skill yang tidak lagi dibawa rilis dihapus. | `scripts/test-sync-skills.sh`, [production-systemd-migration.md](production-systemd-migration.md) langkah 4 |
| S5 — task-archive worker mati saat startup | Selesai. `shareDirWithParentGroup` masuk commit (`sandbox/dirgroup_unix.go`), dan `discardInertStageDir` tidak lagi menggagalkan recovery karena satu direktori sisa. | `TestPullDirSharesNewDirectoryWithParentGroup`, `TestRecoverTaskArchiveStagesKeepsInertDirItCannotRemove` |

Yang masih terbuka (per 10 Desember): S4 (`tasks.status` selama task berjalan),
S6 (planner menyalahkan prasyarat yang tidak ada), dan S7 (supervisor
menyarankan arah yang tidak bisa dijalankan). Ketiganya menurunkan kualitas
sinyal, bukan menghalangi eksekusi.

## Audit ulang dan tindak lanjut — 22 Desember 2026

Audit ulang pada checkout `c5c7e81d` memeriksa kembali alur pentes end-to-end
(wiring subsystem, supervisor → planner, quiet mode, waiting prerequisites) dan
menutup tiga temuan yang masih terbuka.

| Temuan | Keadaan sekarang | Bukti |
| --- | --- | --- |
| S4 — `tasks.status` tetap `created` | Selesai di kode. Admission menulis `status=running` lewat `ApplyTaskAdmission` (CAS dari `created`), dan `resolvedTaskStatus` melaporkan `running` selama engine `Started` + `ReadyFor`; `created` hanya berlaku sebelum admission. Observasi task 42–49 terjadi sebelum jalur admission ini. | `server/goals.go:admitTask`/`startAdmittedTask`, `server/manager.go:ApplyTaskAdmission` (`SET status=$2 ... WHERE status=$6`), `server/server.go:resolvedTaskStatus`. |
| S6 — planner menyalahkan prasyarat | Ditolak dengan alasan yang menyebut `kind`/`state` node yang dikutip serta bentuk prasyarat yang diterima (intent paused/blocked, intent `open` dengan `not_before` di masa depan, atau fact `confirmed` dengan `outcome=blocked` + `evidence` + `revisit_condition`), sehingga planner dapat menyesuaikan alih-alih mencoba ID lain secara buta. | `db/planner_progress.go:ValidatePlanningWait`. |
| S7 — supervisor noise | Panel lima supervisor berjalan bersama; episode digabung kode (dedupe lintas supervisor, item konsensus didahulukan, atribusi per-lens, setiap daftar dibatasi 12 item, fase = suara mayoritas, pergeseran strategi hanya bila ≥2 supervisor sepakat). Hint supervisor kini dilabeli "advisory only (not a graph node)" untuk planner, dan tidak lagi hilang saat quiet mode: `quietSkipEdge` selalu merencanakan bila ada hint trigger yang menunggu. Query `tasks.cleanup_mode` per aktivitas dihapus (dibaca sekali per task). | `server/supervisor.go`, `server/supervisor_panel_test.go`, `server/engine.go:quietSkipEdge`, `server/manager.go:hasPendingHintTrigger`, `agent/planner.go:renderTriggers`, `agent/agentic_guards_test.go`. |

### Temuan baru dari audit ulang

- **N1 (P1, diperbaiki) — hint supervisor dibuang oleh quiet mode.** Hint panel
  supervisor adalah trigger efemeral (bukan node graph), sedangkan `quietSkipEdge`
  (default aktif) membuang trigger pada edge round ketika fingerprint goal tetap
  dan ada pekerjaan berjalan — persis saat supervisor biasanya menyala. Setelah
  perbaikan, adanya hint trigger memaksa putaran perencanaan nyata, sehingga
  saran supervisor benar-benar sampai ke planner.
- **N2 (P2, diperbaiki) — planner diberi tahu hint supervisor "sudah menempel di
  graph".** `renderTriggers` kini membedakan origin `supervisor` dan menyebutnya
  advisory (bukan node graph, bukan instruksi operator).
- **N3 (P3, diperbaiki) — query DB per event aktivitas.** `Observe` menjalankan
  `SELECT cleanup_mode` untuk setiap `tool_use`/`tool_result`/`text`; kini
  di-cache per task saat pertama kali dilacak.

### Verifikasi audit ulang

- `go build ./...` dan `go vet ./...` bersih.
- `go test -short -count=1 ./server ./agent ./db` hijau (termasuk
  `server/supervisor_panel_test.go` baru: lima lane berjalan konkuren lewat
  provider barrier, merge konsensus/atribusi/cap, normalisasi config,
  `Observe` meluncurkan semua lane, payload config).
- `go test -race -count=1 ./server -run 'TestSupervisor|TestPendingHint'` hijau.
- Web: `npx tsc --noEmit -p tsconfig.json` bersih, `npm test` 449 lulus,
  `biome check` bersih pada file yang diubah.
- Belum dijalankan di sini: engagement live via LLM dan scan target eksternal;
  bukti runtime tetap mengacu pada bagian 10 Desember di atas.
