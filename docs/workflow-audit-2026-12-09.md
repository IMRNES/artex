# Audit workflow ARTEX — 9 Desember 2026

**Verdict saat audit: toolchain dapat bekerja, tetapi penggunaan scanner pada setiap task belum dijamin oleh workflow.** (Kedelapan temuan sudah ditindaklanjuti pada 10 Desember; lihat [Tindak lanjut](#tindak-lanjut--2026-12-10) di akhir dokumen. Temuan di bawah dibiarkan sebagai catatan pada tanggalnya.) Nuclei benar-benar mengirim request dan menghasilkan match pada fixture lokal melalui proxy. HTTPX, ffuf, Katana, Gitleaks, dan Syft juga dijalankan. Ini membuktikan kemampuan image worker yang diuji; bukan bukti bahwa planner LLM akan memilih dan menyelesaikan scan pada semua engagement.

Baseline source: `8a3b65e8b28bfc37592be1d53b8a4ffd3dfdbd19`, dengan perubahan lokal yang sudah ada pada `sandbox/daytona.go`, `server/intercept.go`, `server/task_archive_package.go`, serta file dirgroup. Selama audit muncul file tes lokal tambahan dari pekerjaan lain. Audit ini tidak mengubah implementasi tersebut. Image runtime yang diperiksa: `ghcr.io/imrnes/artex-worker:sha-a8e4be84805192370ac140b2b267f419425af13c`; image ini berbeda dari revision source, sehingga hasil runtime tidak boleh dianggap sebagai hasil build checkout saat ini.

> 🧠 **From Hindsight memory (Audit alur terminal ARTEX: Daytona terhubung di semua jalur eksekusi)** — Audit sebelumnya mencakup integrasi Daytona, injeksi proxy/CA, dan izin file hasil eksekusi. Klaim tersebut digunakan sebagai daftar pemeriksaan, lalu dibandingkan dengan source dan tes saat ini.

> 🧠 **From Hindsight memory (ARTEX Full-Auto Agent Mode (Autonomous with AI Guardrails))** — Catatan lama menyebut proxy egress berbasis scope operator. Source saat ini berbeda: `sandbox/policy.go` dan `docs/SANDBOX.md` mendokumentasikan proxy full-auto. Koreksi sudah disimpan ke Hindsight. Pembatasan jaringan Daytona merupakan jalur tersendiri.

## Alur yang diperiksa

```mermaid
flowchart TD
    A[UI atau API create task] --> B[Validasi input, profil dan kesiapan runner]
    B --> C[Persist task dan credentials]
    C --> D[Seed, fingerprint dan admission antrean]
    D --> E[Dekomposisi goal dan planner]
    E --> F[Intent dan worker]
    F --> G[Skill, Bash atau native tool]
    G --> H[Daytona, Docker atau Kubernetes]
    H --> I[Output di workspace]
    I --> J[ingest_scan_output atau ingest_bbot]
    J --> K[Assets dan facts di PostgreSQL]
    K --> L[Reproduksi dan verifikasi evidence]
    L --> M[Finding, traffic binding dan review]
    M --> N[prove_goal dan status task]
    N --> O[Retest, follow-up dan archive]
```

| Tahap | Implementasi dan hasil audit |
| --- | --- |
| Intake manual | `server/server.go:createTask`: validasi goal, LLM profile, source task, company, intercept rules; readiness runner diperiksa sebelum task dibuat. |
| Intake otomatis | `server/autonomy_intake.go:PlanAutoTask`: konfigurasi dari LLM dengan fallback heuristik, preset, engagement mode, noise profile, skill rekomendasi. |
| Admission dan bootstrap | `server/goals.go:launchTask`, `admitTask`, `startTaskEngine`: seed dan fingerprint, slot antrean, dekomposisi goal, baru engine dimulai. |
| Planning | `agent/planner.go`: graph, capability, hypothesis, coverage dan tool dispatch. Completion digerakkan oleh pembuktian goal, bukan bukti setiap scanner selesai. |
| Worker | `agent/worker.go`: task/intent context, asset store, work base, skill dan tool registry. Scanner guidance ditambahkan dari kode walaupun body prompt diubah lewat DB. |
| Eksekusi | `agent/sandbox.go`, `server/sandbox.go`, `sandbox/daytona.go`: routing runner dan workspace; kegagalan runner pada mode required mem-pause task tanpa fallback host. |
| Ingest | `agent/scan_ingest_tool.go`: 15 format, batas ukuran/record, confinement path, penulisan assets dan facts serta deduplikasi. |
| Nuclei match | `agent/scan_ingest.go:addNuclei`: satu fact per match, asset target, status unverified; tidak membuat finding. |
| Verifikasi POC library | `server/pocs.go:pocVerify` memakai `verifyPocInSandbox` pada mode required, membuat workspace/sandbox sementara dan menyimpan hasil verifikasi POC. Mode sandbox off dapat memakai binary host. Jalur ini terpisah dari scan intent dan ingest graph task. |
| Finding dan goal | `server/finding_workflow.go`, `agent/tools.go:proveGoal`: tool binding, provenance activity, observed evidence dan pemeriksaan traffic untuk jalur finding. |
| Recovery dan follow-up | `server/autonomy_recovery.go`, `server/autonomy_orchestrator.go`: recovery task dan evaluasi child task, dengan batas lineage/jumlah child. |
| Tampilan dan pelaporan | Kontrak UI diperiksa melalui tes web dan TypeScript. Tidak ada pengujian browser interaktif atau engagement LLM live dalam audit ini. |

## Temuan prioritas

### F1 — P1: tidak ada kewajiban eksekusi scanner sebelum task selesai

`agent/worker.go:workerScannerBlock` menyuruh agen menggunakan `nuclei-scan` untuk intent CVE/template/misconfiguration/exposure. `db/db.go:builtinSkillVisibility` menyediakan skill untuk worker, pentest dan planner. Namun keduanya merupakan discovery/instruksi. `agent/tools.go:proveGoal` memeriksa evidence goal, bukan receipt penggunaan scanner. Tidak ditemukan gate yang mengharuskan setiap scan relevan berstatus selesai atau memiliki alasan skip yang tervalidasi.

**Dampak:** task assessment dapat menyelesaikan goal yang direncanakan tanpa pernah menjalankan Nuclei. `command -v nuclei`, keberadaan template, atau test prompt yang lulus tidak membuktikan scan task dijalankan.

**Perbaikan yang diperlukan:** simpan rencana scan per task/asset dan receipt eksekusi berisi tool, target, versi/template, waktu, exit code, output path/hash, jumlah request/match, status ingest, serta alasan skip/unavailable. Goal assessment menyeluruh harus memeriksa receipt relevan. Pemilihan tool harus mengikuti jenis assessment dan RoE; jangan mewajibkan semua tool untuk semua target.

### F2 — P1: availability katalog membaca host, bukan worker

`agent/intel/catalog.go:ListToolCatalog` menggunakan `exec.LookPath` pada proses panel. Hasilnya digunakan `agent/tools_intel.go:toolCatalogLookupTool` dan `server/autonomy_critic.go:nativeToolCatalogHandler`. Dalam environment audit, Nuclei tidak ada di PATH host tetapi tersedia dan berhasil digunakan dalam worker.

**Dampak:** planner/UI dapat menganggap tool tidak tersedia walaupun sandbox memilikinya; kebalikannya juga mungkin. Native tool diberi `available=true` tanpa memeriksa binding agent atau kesiapan backend.

[Probe katalog](audits/2026-12-09/catalog-probe.json) menghasilkan Nuclei `available=false` pada host ini, sementara runtime fixture worker berhasil. Probe rekomendasi dengan input tool `nuclei` saja juga tidak menghasilkan skill.

**Perbaikan yang diperlukan:** nyatakan konteks availability secara eksplisit dan gunakan manifest/probe image runner untuk tool sandbox. Kegagalan pemeriksaan harus menghasilkan unknown, bukan unavailable palsu.

### F3 — P2: rekomendasi Nuclei tidak terhubung ke skill

Entry `nuclei` di `agent/intel/data/tools_catalog.json` memiliki `skill: ""`. `agent/skill_bridge.go:RecommendSkills` hanya menambahkan rekomendasi berbasis tool ketika `item.Skill` tidak kosong.

**Dampak:** rekomendasi berbasis nama tool Nuclei tidak menghasilkan `nuclei-scan`; panduan worker menjadi jalur penyelamat, bukan integrasi katalog yang konsisten.

**Perbaikan:** kaitkan entry tersebut ke `nuclei-scan`, lalu periksa rekomendasi dan visibility dengan fixture agen yang lengkap.

### F4 — P1: suite regresi tidak hijau dan gate CI tidak menjalankannya

Audit menjalankan suite Go dengan PostgreSQL khusus audit. Ada kegagalan di agent, db, intercept dan server; hasil akhir ada pada artefak ringkasan. Run awal memberi batas 180 detik per paket dan mencapai timeout pada db/server; kedua paket diulang dengan batas 600 detik. Build dan vet lulus. `.github/workflows/ci.yml` menjalankan build/vet, govulncheck, pemeriksaan script, typecheck dan build web, tetapi tidak menjalankan suite Go atau tes web.

Pada pengulangan server, PostgreSQL test port 55433 berhenti di tengah run. Error `connection refused` sesudahnya diklasifikasikan sebagai kegagalan lingkungan, bukan bug aplikasi. Environment kemudian restart dan membersihkan log sementara; artefak di workspace tetap tersedia. Verifikasi akhir diulang menggunakan container PostgreSQL khusus audit pada loopback port 55439 dan log persisten. Jangan menjumlahkan event kegagalan antar-run sebagai jumlah bug unik.

Tidak menjalankan suite pada gate ini disengaja: komentar workflow menjelaskan biaya waktu setiap deploy. Temuannya adalah konsekuensi cakupan gate tersebut, bukan kesalahan wiring GitHub Actions. Job regresi terpisah atau terjadwal dapat menjaga keputusan gate cepat sambil memperlihatkan status suite.

Sebagian kegagalan pinning/redirect sesuai perubahan full-auto yang eksplisit pada `agent/webfetch.go` dan `sandbox/policy.go`; ini menunjukkan kontrak kode dan tes belum diselaraskan, bukan otomatis membuktikan regresi terhadap kontrak full-auto. Jangan mengembalikan pembatasan lama hanya untuk menghijaukan tes.

Kegagalan lain yang teramati:

- `TestResetWorkerSessionClearsTranscriptAndStartsFresh`: provider menerima dua message, sementara tes mengharapkan satu. Penyebab dan dampak terhadap konten sesi belum diselesaikan.
- `TestBuiltinScanSkillsAreVisibleByDefault`: fixture tidak memiliki agen `reporter`. Iterasi sebelumnya untuk visibility Nuclei/BBOT telah lewat; kegagalan ini sendiri bukan bukti Nuclei tersembunyi dari worker.

**Perbaikan:** selaraskan tes dengan kontrak full-auto yang dipilih, perbaiki fixture/reset-session setelah diagnosis, dan buat job suite terpisah agar kegagalan tidak hanya diketahui saat audit manual.

### F5 — P2: wrapper pacing WebFetch tidak dipasang di factory

`agent/webfetch.go` mendefinisikan `governedFetch.Call` yang menggunakan `egress.Do`, tetapi `withWebFetch` menambahkan `actool.NewWebFetch` secara langsung. Penggunaan `governedFetch` lain yang ditemukan hanya tes, yang membuat wrapper sendiri.

**Dampak:** pacing/jitter/concurrency governor yang wrapper ini sediakan tidak berlaku melalui factory WebFetch tersebut. Ini tidak menyatakan bahwa seluruh request ARTEX bebas rate control: CLI scanner masih memiliki flag rate sendiri dan jalur lain dapat punya governor terpisah.

**Perbaikan:** putuskan apakah WebFetch harus mengikuti noise profile, lalu pasang wrapper dan uji melalui factory produksi, bukan hanya wrapper unit.

### F6 — P2: hasil kosong belum menjadi bukti scan selesai yang persisten

Parser Nuclei menulis fact per match. Output kosong berarti tidak ada fact match; ingest summary adalah hasil tool, tetapi belum menjadi receipt scan terstruktur. Ketiadaan finding tidak membedakan zero-match, scanner tidak dijalankan, kegagalan sebelum output, dan tool yang dilewati.

**Perbaikan:** receipt terpisah harus tetap disimpan untuk zero-match dan failed/unavailable; jangan menggunakan jumlah finding sebagai indikator scanner bekerja.

Hasil `pocVerify` yang tersimpan pada library POC tidak boleh dihitung sebagai receipt scan task tanpa task/intent dan target yang cocok. Sebaliknya, kemampuan API POC melakukan satu verifikasi template tidak membuktikan planner telah menjalankan baseline Nuclei pada engagement.

### F7 — P2: create task dengan credential invalid tidak atomik

`server/server.go:createTask` meng-commit task sebelum loop `UpsertTaskCredential`. Credential invalid mengembalikan HTTP 400 setelah task/exploration sudah dibuat; tidak terlihat rollback task. `server/task_credentials_test.go` secara eksplisit membersihkan task/exploration yang tertinggal dari POST invalid.

**Dampak:** UI menganggap pembuatan gagal tetapi data task parsial tetap ada. Ini masalah konsistensi intake yang dapat mengaburkan audit task.

**Perbaikan:** validasi semua credentials sebelum create atau gunakan transaksi yang mencakup task dan credential.

### F8 — P2: jaminan egress berbeda antar-backend dan beberapa komentar masih lama

`sandbox/policy.go:domainAllowed` dan `ipInScopeCIDR` selalu true; `inNever` dan `isDefaultDeniedAddr` selalu false. Dokumen sandbox saat ini menyatakan ini sebagai full-auto. Daytona tetap membangun allowlist dan menggunakan `networkBlockAll` pada scope kosong kecuali override disetel.

Komentar `NewWebFetchTool` masih menyebut scope enforcement, sedangkan `withWebFetch` secara eksplisit tidak memasangnya. Skill scanner masih memakai bahasa scope/proxy gate. Panduan operasional harus membedakan kontrak scanner, target gate, proxy egress, dan jaringan backend agar operator memahami apa yang benar-benar membatasi eksekusi.

## Bukti runtime toolchain

Worker diuji dengan uid/gid `10001:10001`, rootfs read-only, `cap-drop ALL`, `no-new-privileges`, tmpfs writable, dan **`--network none`**. Fixture HTTP serta proxy pencatat berjalan pada loopback di container yang sama. Tidak ada target internet yang dipindai. Proxy fixture ini bukan recording proxy produksi ARTEX dan tidak membuktikan traffic binding produksi.

| Tool | Bukti |
| --- | --- |
| Nuclei v3.11.1 | 13.899 template terlihat offline. Template fixture benar-benar match; request tercatat di proxy. |
| HTTPX | Request HTTP fixture dan JSONL status 200; tercatat di proxy. |
| ffuf | Wordlist dua path, path marker ditemukan, output JSON; tercatat di proxy. |
| Katana | Crawl fixture, output JSONL, request tercatat di proxy. |
| Gitleaks | Token sintetis fixture ditemukan dengan rule lokal, output JSON redacted, exit 1 sesuai konvensi hasil positif Gitleaks. |
| Syft | Package fixture `requests@2.32.5` ditemukan tanpa install/download, output CycloneDX JSON, exit 0. |
| Tool lain | Binary tersedia: subfinder, naabu, dnsx, tlsx, gau, dalfox, sqlmap, arjun, bbot, nmap, kr, graphql-cop, osv-scanner dan semgrep. Keberadaan binary tidak diklaim sebagai keberhasilan scan masing-masing. |

Nmap pada image memakai shim ARTEX; entry katalog yang menyebut service/version/script scanner tidak otomatis membuktikan seluruh flag Nmap upstream dapat digunakan lewat shim. BBOT Nuclei module tidak perlu dipakai: skill `bbot-recon` sendiri mengarahkan penggunaan binary Nuclei yang dipin untuk menghindari update template runtime.

## Verifikasi dan artefak

- `go build ./...`: lulus.
- `go vet ./...`: lulus.
- `npx tsc --noEmit`: lulus.
- `npm run build:static`: lulus.
- `npm test`: 348 lulus, 0 gagal, 0 skip.
- Shellcheck pada daftar script gate CI dan `python3 -m compileall -q scripts`: lulus.
- Run Go final selesai: **5.458 pass, 80 fail, 29 skip** pada tingkat event test/subtest; 37 paket pass, 4 fail, 5 tidak memiliki suite. Tidak ada timeout atau putus koneksi DB pada run ini. Paket gagal: `agent`, `db`, `intercept`, `server`.
- Suite Go dengan PostgreSQL: lihat [ringkasan final](audits/2026-12-09/verification-summary.json). Hitungan mencakup subtest, sehingga tidak sama dengan jumlah fungsi `Test*`.
- Tes kegagalan agent diulang dengan PostgreSQL dan kembali gagal. Run tanpa DSN melewati fixture PG, sehingga hasil hijau tanpa DSN tidak digunakan sebagai bukti perbaikan.
- Ingest output scanner nyata: lihat [log](audits/2026-12-09/ingest-probe.log).

Output Nuclei, HTTPX, ffuf, Gitleaks dan Syft dari fixture nyata masing-masing menghasilkan satu fact pada ingest pertama. Ingest kedua menghasilkan nol fact baru untuk setiap format. Task probe tidak memiliki finding setelah semua ingest. Fact Gitleaks dan inventory Syft juga diuji dengan hasil positif sintetis, bukan hanya file kosong.

Artefak:

- [Hasil scanner terstruktur](audits/2026-12-09/scanner-results.json)
- [Manifest runtime dan hash output fixture](audits/2026-12-09/runtime-manifest.json)
- [Harness fixture scanner](audits/2026-12-09/scanner_probe.py)
- [Harness ingest Go](audits/2026-12-09/ingest_probe.go.txt)
- [Kegagalan agent yang diulang dengan PG](audits/2026-12-09/focused-pg-failures.log)
- [Reproduksi tes visibility pada DB bersih](audits/2026-12-09/visibility-clean.log)
- [Daftar kegagalan suite Go](audits/2026-12-09/go-failures.json)
- [Assertion kegagalan run DB stabil](audits/2026-12-09/go-failures-final.json)

Untuk mengulang probe scanner, mount harness read-only pada `/probe.py` dalam image di atas dan jalankan `python3 /probe.py` dengan flag isolasi yang dijelaskan. Untuk menyimpan output, mount direktori writable sebagai `/evidence` dan set `ARTEX_AUDIT_OUTPUT=/evidence`. Harness ingest perlu DSN **database test terisolasi**, salinan file `.go`, dan direktori output scanner sebagai argumen; jangan arahkan ke DB produksi.

Dari root repository, probe scanner dapat diulang dengan image yang sama:

```sh
docker run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=512m \
  --tmpfs /home/exec:rw,uid=10001,gid=10001,size=256m \
  -v "$PWD/docs/audits/2026-12-09/scanner_probe.py:/probe.py:ro" \
  --entrypoint python3 \
  ghcr.io/imrnes/artex-worker:sha-a8e4be84805192370ac140b2b267f419425af13c \
  /probe.py
```

## Batas bukti dan urutan tindak lanjut

Run final juga memunculkan assertion yang belum cukup dijelaskan hanya dengan perubahan full-auto: `TestProxyPoolActivateAPI` (status apply), keluarga `TestSandboxFailure*` (persistensi pause/dequeue), dan reset sesi worker. Ini merupakan tindak lanjut diagnosis, bukan dinyatakan sudah diperbaiki atau disapu sebagai tes usang. Detail assertion ada di artefak run final.

Database audit awalnya menggunakan `trust` pada endpoint loopback. Tiga assertion isolasi yang mensyaratkan penolakan autentikasi tanpa password menjadi tidak valid dalam konfigurasi tersebut: `TestIsolationSelfTestPassesAsRoot`, `TestIsolationSelfTestDetectsWritableSkillsAsRoot`, dan `TestConnectWithoutPasswordRealPG`. Ketiganya diperiksa ulang setelah DB audit diberi password acak dan autentikasi host SCRAM. Hitungan 80 di atas tetap merupakan hitungan mentah run awal; hasil pengulangan autentikasi dicatat terpisah pada ringkasan, bukan diam-diam mengubah angka run.

Audit ini mencakup penelusuran source workflow, suite otomatis yang tersedia, scan fixture nyata dan ingest. Tidak dijalankan: engagement live melalui LLM, browser E2E, scan target eksternal, Kubernetes E2E, live Daytona Exec, live per-task Docker runner E2E, vulnerability database check baru, dan pembuktian traffic finding produksi. Suite sandbox yang berjalan tidak menggantikan E2E backend yang di-skip.

Prioritas implementasi: (1) receipt dan acceptance scan untuk assessment menyeluruh; (2) availability berdasarkan worker dan mapping skill Nuclei; (3) kesesuaian tes/kontrak full-auto dan fixture; (4) pacing WebFetch dan intake credentials atomik. Setelah itu lakukan satu engagement fixture melalui API → planner → sandbox runner → ingest → UI, dengan assertion receipt selesai dan alasan skip untuk tool yang tidak relevan. Sampai itu terbukti, status yang tepat adalah **toolchain berfungsi; workflow penggunaan scanner belum terjamin penuh**.

Kriteria penerimaan perbaikan jaminan scanner:

1. Task HTTP yang meminta assessment menyeluruh menghasilkan langkah baseline Nuclei, atau alasan skip yang sesuai RoE/jenis target.
2. Status `completed` hanya diberikan setelah proses scanner benar-benar selesai dan ingest berhasil; `command -v`, dry-run, timeout dan missing template bukan scan selesai.
3. Zero-match tetap memiliki receipt persisten; output hilang, invalid atau tidak terbaca menjadi `failed`/`unavailable` dengan alasan yang terlihat.
4. Receipt terkait task, intent, asset dan scope snapshot yang benar; replay atau hasil dari task lain tidak dapat menutup langkah ini.
5. UI/report menampilkan tool yang dijalankan, hasil dan batas cakupannya, serta tool relevan yang di-skip atau gagal.
6. Match Nuclei tetap menjadi kandidat sampai direproduksi dan memiliki evidence yang diperlukan; jaminan penggunaan scanner tidak boleh melemahkan verifikasi finding.

## Tindak lanjut — 2026-12-10

Kedelapan temuan di atas sudah dikerjakan. Bagian ini mencatat apa yang berubah dan bagaimana hal itu diverifikasi; temuan di atas dibiarkan apa adanya sebagai catatan audit pada tanggalnya.

| Temuan | Perbaikan | Verifikasi |
| --- | --- | --- |
| F1, F6 | Tabel `scan_receipts` (`db/migrations/0031_scan_receipts.sql`) menyimpan satu baris per eksekusi scanner: tool, format, target, snapshot scope, status, alasan, path dan SHA-256 output, jumlah asset/fact/event, versi tool, template set, exit code. `ingest_scan_output` membuka receipt sebelum membaca file dan menutupnya `completed`/`failed`; zero-match menjadi `completed` dengan hitungan nol; `record_scan_skip` menulis receipt `skipped` beralasan. `prove_goal` menolak klaim assessment tanpa receipt `completed`/`skipped`. | `TestScanReceiptRecordsEveryOutcome`, `TestScanReceiptsAreScopedToTheirTask`, `TestScanReceiptRejectsEmptyTool`, `TestScanReceiptKeepsTheExitStatus`, `TestProveGoalRefusesAssessmentClaimWithoutScanReceipt`, `TestScanGateRejectsFailedReceiptOnly`, `TestScanGateIgnoresNonAssessmentClaims`, `TestRecordScanSkipRequiresAReason`, `TestTaskScanReceiptsEndpointListsWhatRan`, `TestTaskScanReceiptsEndpointEmptyIsAList`, `TestTaskScanReceiptsEndpointUnknownTask`, `TestIngestScanOutputPG`. |
| F2 | Availability dibaca dari image runner lewat probe (`sandbox.ToolProbe`, `POST /v1/tools/probe`, `server/tool_probe.go`). Probe yang gagal menghasilkan `unknown`, bukan `unavailable`; sandbox mati memakai `LookPathProbe` pada host. | `agent/intel/catalog_test.go`, `sandbox/toolprobe_test.go`. |
| F3 | Entri `nuclei` di `agent/intel/data/tools_catalog.json` memakai `skill: "nuclei-scan"`, sehingga `RecommendSkills` mengembalikannya. | `agent/skill_bridge_nuclei_test.go` lewat `RecommendSkills`, bukan pemeriksaan field JSON. |
| F4 | `.github/workflows/suites.yml` menjalankan suite Go (dengan service PostgreSQL, `-p 1`), race detector pada paket pemilik konkurensi, script index online, suite web, harness script dan suite Python; berjalan pada pull request dan nightly, di luar jalur deploy. | Suite Go delapan paket hijau pada run penuh. |
| F5 | `withWebFetch` memasang `governedFetch`, sehingga noise profile memacetkan setiap panggilan lewat factory. Komentar `NewWebFetchTool` tidak lagi mengklaim penegakan scope. | `agent/webfetch_egress_test.go`. |
| F7 | `createTask` memvalidasi setiap credential sebelum baris task dibuat (`db.ValidateTaskCredentialInput`); request gagal tanpa menulis apa pun. | `TestTaskCredentialsFlow` sekarang memastikan tidak ada baris `tasks`/`explorations` tertinggal, bukan menghapusnya. |
| F8 | `docs/SANDBOX.md` menyatakan kontrak full-auto: `WebFetch` tidak menegakkan scope sendiri, target gate yang memutuskan, dan perbedaan egress Daytona dijelaskan. `docs/OPS.md` mencatat suite ada di CI. | Ditinjau terhadap `sandbox/policy.go` dan `docs/SANDBOX.md:30-45,130-145`. |

Verifikasi akhir: `go build ./...` dan `go vet ./...` bersih; suite Go delapan paket hijau; `TestDomainToolsDeclareNoTarget` menangkap `record_scan_skip` yang tidak terdaftar di `intercept.noTargetTools`, dan perbaikannya disertakan.

Batas yang masih berlaku: engagement live melalui LLM, browser E2E, Kubernetes E2E dan Daytona Exec langsung tetap tidak dijalankan di sini. Kriteria penerimaan 1–6 di atas sekarang memiliki mekanisme yang dapat diperiksa, bukan bukti bahwa setiap engagement nyata akan lolos.
