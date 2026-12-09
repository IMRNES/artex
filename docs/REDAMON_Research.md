# Riset RedAmon dan kandidat tool pentest untuk ARTEX

Tanggal riset: 5 Desember 2026

Dokumen ini merangkum fitur yang ditawarkan [samugit83/redamon](https://github.com/samugit83/redamon) dan membandingkannya dengan toolchain ARTEX saat ini. RedAmon menyebut dirinya platform pentest self-hosted berbasis Python, dengan pipeline recon, agent, Neo4j, dan beberapa scanner khusus. README repositorinya saat riset menunjuk rilis v8.0.0 (28 November 2026) dan commit terbaru 3 Desember 2026 (bfa40dbe). Deskripsi fitur di bawah merujuk pada dokumentasi publik RedAmon; ini bukan audit independen terhadap keamanan atau kualitas hasil scannya.

> 🧠 **From Hindsight memory (Component map)** — ARTEX tercatat memakai graf aset dan graf eksplorasi, MCP/skills, serta beberapa backend sandbox. README dan kode aktif dikonfirmasi sebelum menentukan tool mana yang belum tersedia pada worker.

## Kesimpulan utama

ARTEX sudah memiliki Nmap, Nuclei, httpx, subfinder, Katana, ffuf, Dalfox,
sqlmap, dan BBOT di image utama. Mode sandbox required aktif secara default dan
worker image terisolasi kini memuat toolchain yang sama dengan versi dan
checksum terpin, ditambah Naabu, dnsx, tlsx, gau, Arjun, Kiterunner,
graphql-cop, gitleaks, syft, dan osv-scanner. Langkah berikutnya bukan menambah
scanner baru, melainkan menjaga pin versi, batas laju, dan jalur ingestion tetap
lengkap saat tool ditambah.

## RedAmon yang relevan untuk ARTEX

README RedAmon menggambarkan beberapa kapabilitas utama:

- Pipeline recon fan-out/fan-in yang menggabungkan discovery subdomain, pemindaian port, identifikasi layanan, crawling, pencarian endpoint/API, dan scanner kerentanan.
- Integrasi Nmap, Nuclei, httpx, Subfinder, Katana, ffuf, Arjun, Kiterunner, pemindaian GraphQL, dan GVM/OpenVAS.
- Pencarian secret di repositori dan layanan, serta pemeriksaan paket berbahaya atau rentan dari SBOM/lockfile.
- Discovery permukaan AI/MCP, diikuti pengujian LLM khusus dengan garak, PyRIT, Giskard, dan promptfoo.
- CypherFix untuk triage temuan, pengelompokan perbaikan, pembuatan patch, pengujian di sandbox tanpa secret, dan pembukaan GitHub PR.
- Knowledge library dan plugin terisolasi untuk memperluas tool serta panduan agen.

ARTEX sudah memiliki fondasi yang banyak bertumpang tindih: graf aset dan eksplorasi, scope/approval gate, traffic capture, browser dengan operator handoff, finding berbukti, retest, MCP, skills, serta sandbox Docker/Kubernetes/Daytona. Fitur-fitur ini tidak perlu dibangun ulang mengikuti arsitektur RedAmon.

## Toolchain ARTEX yang sudah ada

| Tool | Kondisi sekarang | Catatan |
|---|---|---|
| Nmap | Ada di image utama dan image worker | Bisa dipakai pada eksekusi sandbox default. Hasil XML dapat dimasukkan ke graph. |
| Nuclei | Ada di image utama dan image worker | Template dipin pada build (v10.5.1, 13899 template) dan diarahkan lewat `NUCLEI_TEMPLATES_DIR`; update template otomatis dimatikan. |
| httpx | Ada di image utama dan image worker | Hasil JSONL dapat dimasukkan ke graph. |
| Subfinder | Ada di image utama dan image worker | Discovery pasif. Cocok untuk mengisi graph aset dari scope yang telah disetujui. |
| Katana | Ada di image utama dan image worker | Crawling dan endpoint discovery. |
| ffuf | Ada di image utama dan image worker | Content/route discovery aktif; perlu batas laju dan scope. |
| Dalfox | Ada di image utama dan image worker | Scanner XSS aktif; hasil perlu diverifikasi sebelum menjadi finding terkonfirmasi. |
| sqlmap | Ada di image utama dan image worker | Pengujian SQL injection aktif dan berisiko mengubah data; jangan aktifkan otomatis. |
| BBOT | Ada di image utama dan image worker | Orkestrator recon dengan skill recon; hanya modul yang disebut skill yang dependensinya dipasang. Lisensi AGPL-3.0. |

Default worker image kini memuat seluruh toolchain di atas dengan versi dan
checksum terpin; lihat [Dockerfile](../Dockerfile), [Dockerfile.worker](../Dockerfile.worker),
dan [kontrak sandbox](SANDBOX.md). Tool tetap harus dipanggil dengan batas
scope, laju, dan timeout seperti dijelaskan di [kontrak sandbox](SANDBOX.md).

[Ingestion hasil scanner](../agent/scan_ingest_tool.go) menerima lima belas
format: Nmap XML, Nuclei/httpx/naabu/dnsx/tlsx/kiterunner JSONL, ffuf JSON,
daftar URL gau, arjun JSON, graphql-cop, gitleaks/syft/osv-scanner JSON, dan
semgrep JSON.
`ingest_bbot` menangani output bbot. Setiap format memetakan hasil ke
asset/fact dengan provenance, bukan dump teks ke model.

## Kandidat tool tambahan

### P0 — Lengkapi scanner yang sudah dibundel

**Status: selesai.** Seluruh binary dan data yang diperlukan sudah ada di worker
image dengan versi dan checksum terpin (lihat ARG dan `sha256sum -c` di
[Dockerfile.worker](../Dockerfile.worker)):

- Nuclei v3.11.1 beserta template set v10.5.1 yang dipin; `NUCLEI_TEMPLATES_DIR`
  menunjuk ke set itu dan `DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true`, jadi
  tidak ada update template tanpa kontrol saat runtime.
- httpx, Subfinder, Katana, ffuf, Dalfox, dan sqlmap.
- BBOT 3.0.2 sebagai opsi workflow recon, bukan proses otomatis untuk setiap
  task: hanya modul yang disebut [skill bbot-recon](../skills/bbot-recon/SKILL.md)
  yang dependensinya dipasang, tool tree-nya di-bake ke `/opt/bbot-tools`, dan
  wrapper `bbot` menjalankan `deps.behavior: disable` sehingga tidak ada unduhan
  saat task berjalan.

Setiap tool diperiksa versinya saat build, dan hasilnya dipetakan ke
asset/fact/finding berprovenance lewat `ingest_scan_output`/`ingest_bbot`.

### P1 — Lengkapi network dan API discovery

**Status: selesai** untuk seluruh baris tabel di bawah kecuali OWASP ZAP dan
WPScan, yang tetap tidak dipasang (ZAP dinilai tidak menambah kemampuan di luar
browser dan capture yang sudah ada; WPScan butuh token API komersial).

| Tool | Kegunaan | Saran integrasi |
|---|---|---|
| [Naabu](https://github.com/projectdiscovery/naabu) | Discovery port TCP cepat sebelum identifikasi layanan dengan Nmap | Opsi scan terkontrol; batasi port, concurrency, dan packet rate. |
| [dnsx](https://github.com/projectdiscovery/dnsx) | Resolusi dan pemeriksaan record DNS untuk daftar host | Simpan jawaban dan sumbernya pada graph; gunakan resolver yang dikonfigurasi operator. |
| [tlsx](https://github.com/projectdiscovery/tlsx) | Pengambilan sertifikat dan metadata TLS dari port layanan | Kaitkan SAN, issuer, masa berlaku, versi TLS, dan hostname yang ditemukan ke aset terkait. |
| [gau](https://github.com/lc/gau) | URL historis dari sumber arsip publik | Tandai hasil sebagai kandidat historis, lalu cek ulang sebelum dianggap aktif. |
| [Arjun](https://github.com/s0md3v/Arjun) | Penemuan parameter HTTP | Aktif; jalankan hanya pada URL dalam scope dan dengan profil laju rendah. |
| [Kiterunner](https://github.com/assetnote/kiterunner) | Penemuan route/API | Terpasang sebagai `kr`; wordlist tidak diunduh saat run, `-w` harus menunjuk file di repo. Hasil `-o json` dibaca lewat `kiterunner-jsonl`. |
| [graphql-cop](https://github.com/dolevf/graphql-cop) | Pemeriksaan konfigurasi dan kelemahan umum GraphQL | Aktif dan dapat menghasilkan banyak request; scope serta approval harus berlaku. |
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | Crawling browser dan pengujian web dinamis yang lebih luas | Sidecar opsional; ARTEX sudah punya browser dan capture, jadi integrasikan hanya kemampuan yang belum ditutup. |
| [WPScan](https://github.com/wpscanteam/wpscan) | Pemeriksaan WordPress core, plugin, dan theme | Aktifkan hanya bila fingerprint menunjukkan WordPress; periksa lisensi dan syarat API untuk penggunaan komersial. |

### P2 — Scanner khusus dalam sidecar

**Status: selesai untuk secret scanning, SBOM/package risk, dan static analysis,
dijalankan di dalam worker, bukan sidecar terpisah.** Worker sudah merupakan
sandbox yang diminta paragraf ini: rootfs read-only, uid 10001, `--cap-drop ALL`,
`no-new-privileges`, dan proxy egress per task (mode full-auto: proxy meneruskan
setiap target, tanpa allowlist yang menolak). Menambah
container lain hanya menggandakan batas yang sudah ada, sementara repo yang
dinilai memang berada di dalam worker. Yang belum dipasang: GVM/OpenVAS (butuh
feed NVT dan resource besar), GuardDog, dan keluarga AI/LLM security (garak,
PyRIT, Giskard, promptfoo) — semuanya menunggu keputusan resource dan RoE
terpisah, sesuai [rekomendasi urutan](#rekomendasi-urutan). Semgrep termasuk
yang sudah terpasang, dengan catatan di tabel di bawah.

| Kelompok | Kandidat | Kegunaan |
|---|---|---|
| Network vulnerability management | [GVM/OpenVAS](https://github.com/greenbone/openvas-scanner) | Pemeriksaan layanan jaringan berbasis feed NVT. RedAmon menyediakan integrasi ini sebagai pelengkap scanner web; kebutuhan CPU, memori, penyimpanan, dan durasi scan membuatnya cocok sebagai sidecar opsional. |
| Secret scanning | [TruffleHog](https://github.com/trufflesecurity/trufflehog) atau [Gitleaks](https://github.com/gitleaks/gitleaks) | Cari secret pada repo/riwayat Git yang secara eksplisit diberikan untuk assessment. Verifikasi status credential harus menjadi langkah terpisah yang memerlukan izin khusus. |
| SBOM dan package risk | [Syft](https://github.com/anchore/syft) + [OSV-Scanner](https://github.com/google/osv-scanner), lalu [GuardDog](https://github.com/DataDog/guarddog) opsional | Buat/injest SBOM, cocokkan versi paket dengan advisori, dan tandai pola paket berbahaya. Proses source, lockfile, atau tarball tak tepercaya di sandbox tanpa secret. |
| AI/LLM security | [garak](https://github.com/NVIDIA/garak), [PyRIT](https://github.com/Azure/PyRIT), [Giskard](https://github.com/Giskard-AI/giskard), atau [promptfoo](https://github.com/promptfoo/promptfoo) | Uji endpoint LLM yang ditemukan atau diberikan operator. Buat profil terpisah, simpan prompt/response sebagai bukti, dan gunakan model judge lokal bila data tidak boleh keluar. Mulai dengan uji non-destruktif dan persetujuan RoE eksplisit. |
| Static analysis | [Semgrep](https://github.com/semgrep/semgrep) | Terpasang dengan rule set terpin di `/opt/semgrep-rules`; `--config=p/...` mengunduh rule setiap run dan tidak punya cache lokal, jadi wrapper selalu menunjuk direktori itu dan `--metrics=off --disable-version-check`. Hasil statis tetap kandidat sampai kode dibaca. |

Masscan, Hydra, dan Metasploit juga muncul dalam toolchain RedAmon. Ketiganya tidak disarankan untuk menjadi default ARTEX: scan berkecepatan tinggi, credential testing, dan eksploitasi stateful harus terpisah, nonaktif secara bawaan, dibatasi scope, dan memerlukan approval eksplisit. ARTEX sudah memiliki C2; integrasi Metasploit perlu alasan use-case yang jelas agar tidak menggandakan fungsi.

## Pola integrasi yang disarankan

1. Sediakan toolchain pada worker image, bukan hanya image panel, karena sandbox terisolasi adalah mode default.
2. Bungkus scanner terpilih dengan input terstruktur: target harus berasal dari task scope, port/URL dibatasi, timeout dan laju ditetapkan, dan tool aktif berisiko harus melewati approval.
3. Pin versi binary, checksum, template, dan wordlist. Catat versi serta argumen scan bersama hasilnya.
4. Normalisasi hasil ke asset, fact, atau finding dengan provenance. Hasil scanner tetap kandidat sampai bukti direproduksi atau diverifikasi; temuan tidak boleh dianggap confirmed hanya karena scanner memberi label CVE.
5. Mulai dari profil yang jelas: passive recon, web discovery, vulnerability scan, API test, dan high-impact test. Profil terakhir harus meminta konfirmasi operator dan hanya berjalan pada target yang diizinkan.
6. Tinjau lisensi setiap tool dan dependensinya, ukuran image, pembaruan feed/template, serta apakah tool mengirim data ke layanan eksternal.

Keenam pola ini sekarang dijaga oleh kode, bukan hanya konvensi: tool hanya
tersedia di worker (1), argumen scan lewat tool schema dengan scope dari task
(2), versi dan checksum dipin serta diverifikasi saat build (3), ingestion
memetakan ke asset/fact dengan provenance dan hasil scanner tidak pernah menjadi
finding terkonfirmasi dengan sendirinya (4), profil mengikuti
[kontrak sandbox](SANDBOX.md) (5), dan lisensi serta ukuran image dicatat di
tabel di atas (6).

## Rekomendasi urutan

1. **P0 — selesai.** Nuclei, httpx, Subfinder, Katana, ffuf, Dalfox, sqlmap, dan
   BBOT tersedia secara terkontrol pada worker, dengan ingestion hasil prioritas.
2. **P1 — selesai.** Naabu, dnsx, tlsx, gau, lalu API discovery (Arjun,
   Kiterunner) dan pemeriksaan GraphQL.
3. **P2 — selesai sebagian.** OSV/SBOM dan secret scanning berjalan di dalam
   worker pada repo atau artefak yang berada dalam scope.
4. **Opsional:** GVM/OpenVAS dan AI Gauntlet, setelah kebutuhan resource,
   penyimpanan bukti, penggunaan model lokal, dan approval RoE disepakati.
5. **Tunda:** Metasploit, Hydra, dan scanner agresif lain sampai ada alur
   persetujuan serta kasus penggunaan yang jelas.

## Sumber

- [RedAmon repository](https://github.com/samugit83/redamon)
- [RedAmon recon pipeline dan tool matrix](https://github.com/samugit83/redamon#reconnaissance-pipeline)
- [RedAmon agent tool arsenal](https://github.com/samugit83/redamon#agent-tool-arsenal)
- [RedAmon GVM scanner](https://github.com/samugit83/redamon#gvm-vulnerability-scanner)
- [RedAmon AI Gauntlet](https://github.com/samugit83/redamon#ai-gauntlet-offensive-aillm-testing)
- [RedAmon secret multiscanner](https://github.com/samugit83/redamon#secret-multiscanner)
- [RedAmon supply-chain scanner](https://github.com/samugit83/redamon#supply-chain--malicious-package-detection)
- [RedAmon CypherFix](https://github.com/samugit83/redamon#cypherfix-automated-vulnerability-remediation)
- ARTEX: [scanner image](../Dockerfile), [worker image](../Dockerfile.worker), [sandbox](SANDBOX.md), dan [scanner ingestion](../agent/scan_ingest_tool.go).
