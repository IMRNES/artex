# Riset RedAmon dan kandidat tool pentest untuk ARTEX

Tanggal riset: 5 Desember 2026

Dokumen ini merangkum fitur yang ditawarkan [samugit83/redamon](https://github.com/samugit83/redamon) dan membandingkannya dengan toolchain ARTEX saat ini. RedAmon menyebut dirinya platform pentest self-hosted berbasis Python, dengan pipeline recon, agent, Neo4j, dan beberapa scanner khusus. README repositorinya saat riset menunjuk rilis v8.0.0 (28 November 2026) dan commit terbaru 3 Desember 2026 (bfa40dbe). Deskripsi fitur di bawah merujuk pada dokumentasi publik RedAmon; ini bukan audit independen terhadap keamanan atau kualitas hasil scannya.

> 🧠 **From Hindsight memory (Component map)** — ARTEX tercatat memakai graf aset dan graf eksplorasi, MCP/skills, serta beberapa backend sandbox. README dan kode aktif dikonfirmasi sebelum menentukan tool mana yang belum tersedia pada worker.

## Kesimpulan utama

ARTEX sudah memiliki Nmap, Nuclei, httpx, subfinder, Katana, ffuf, Dalfox, sqlmap, dan BBOT di image utama. Namun, mode sandbox required aktif secara default dan image worker terisolasi hanya menyertakan Nmap dari kelompok scanner tersebut. Karena itu, langkah pertama yang paling berguna bukan menambah banyak scanner baru: buat toolchain yang sudah ada tersedia dengan aman di worker, lalu rapikan wrapper dan ingestion hasilnya.

Setelah itu, prioritas tambahan yang paling bernilai adalah DNS/TLS dan port discovery, pengujian API/GraphQL, serta scanner terisolasi untuk supply chain dan rahasia. GVM/OpenVAS dan scanner AI sebaiknya menjadi integrasi opsional karena kebutuhan resource dan profil risiko yang berbeda.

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
| Nuclei | Ada di image utama; tidak ada di image worker default | Template dipin pada build image utama. Worker perlu binary dan template set yang kompatibel. |
| httpx | Ada di image utama; tidak ada di image worker default | Hasil JSON dapat dimasukkan ke graph. |
| Subfinder | Ada di image utama; tidak ada di image worker default | Discovery pasif. Cocok untuk mengisi graph aset dari scope yang telah disetujui. |
| Katana | Ada di image utama; tidak ada di image worker default | Crawling dan endpoint discovery. |
| ffuf | Ada di image utama; tidak ada di image worker default | Content/route discovery aktif; perlu batas laju dan scope. |
| Dalfox | Ada di image utama; tidak ada di image worker default | Scanner XSS aktif; hasil perlu diverifikasi sebelum menjadi finding terkonfirmasi. |
| sqlmap | Ada di image utama; tidak ada di image worker default | Pengujian SQL injection aktif dan berisiko mengubah data; jangan aktifkan otomatis. |
| BBOT | Ada di image utama dan memiliki skill recon; tidak ada di image worker default | Orkestrator recon yang bisa menggabungkan modul. Perhatikan lisensi AGPL-3.0 dan paket dependensinya. |

Default worker image menyediakan Nmap dan utilitas dasar, bukan seluruh daftar scanner di image utama. Lihat [Dockerfile](../Dockerfile), [Dockerfile.worker](../Dockerfile.worker), dan [kontrak sandbox](SANDBOX.md). Tool tersedia di panel tidak otomatis tersedia saat ARTEX menjalankan perintah dalam worker.

Saat ini [ingestion hasil scanner](../agent/scan_ingest_tool.go) menerima Nmap XML, Nuclei JSONL, httpx JSONL, dan ffuf JSON. Scanner lain sebaiknya menghasilkan format terstruktur dan memiliki ingestion path sebelum ditawarkan sebagai tool agen.

## Kandidat tool tambahan

### P0 — Lengkapi scanner yang sudah dibundel

Tambahkan binary dan data yang diperlukan ke worker image dengan versi dan checksum yang dipin:

- Nuclei beserta template set yang dipin; jangan biarkan update template terjadi tanpa kontrol saat runtime.
- httpx, Subfinder, Katana, ffuf, Dalfox, dan sqlmap.
- BBOT sebagai opsi workflow recon, bukan proses otomatis untuk setiap task.

Selain memasang binary, tambahkan pemeriksaan ketersediaan versi saat build dan dokumentasikan ukuran image, dependensi, lisensi, serta format output. Untuk tool yang hasilnya dipakai sebagai bukti, tambahkan parser agar output masuk sebagai asset/fact/finding berprovenance, bukan dump teks panjang ke model.

### P1 — Lengkapi network dan API discovery

| Tool | Kegunaan | Saran integrasi |
|---|---|---|
| [Naabu](https://github.com/projectdiscovery/naabu) | Discovery port TCP cepat sebelum identifikasi layanan dengan Nmap | Opsi scan terkontrol; batasi port, concurrency, dan packet rate. |
| [dnsx](https://github.com/projectdiscovery/dnsx) | Resolusi dan pemeriksaan record DNS untuk daftar host | Simpan jawaban dan sumbernya pada graph; gunakan resolver yang dikonfigurasi operator. |
| [tlsx](https://github.com/projectdiscovery/tlsx) | Pengambilan sertifikat dan metadata TLS dari port layanan | Kaitkan SAN, issuer, masa berlaku, versi TLS, dan hostname yang ditemukan ke aset terkait. |
| [gau](https://github.com/lc/gau) | URL historis dari sumber arsip publik | Tandai hasil sebagai kandidat historis, lalu cek ulang sebelum dianggap aktif. |
| [Arjun](https://github.com/s0md3v/Arjun) | Penemuan parameter HTTP | Aktif; jalankan hanya pada URL dalam scope dan dengan profil laju rendah. |
| [Kiterunner](https://github.com/assetnote/kiterunner) | Penemuan route/API | Tambahkan sebagai opsional dengan wordlist/version tercatat. Skill API ARTEX saat ini juga menyebutnya, tetapi binary tidak ditemukan pada image worker. |
| [graphql-cop](https://github.com/dolevf/graphql-cop) | Pemeriksaan konfigurasi dan kelemahan umum GraphQL | Aktif dan dapat menghasilkan banyak request; scope serta approval harus berlaku. |
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | Crawling browser dan pengujian web dinamis yang lebih luas | Sidecar opsional; ARTEX sudah punya browser dan capture, jadi integrasikan hanya kemampuan yang belum ditutup. |
| [WPScan](https://github.com/wpscanteam/wpscan) | Pemeriksaan WordPress core, plugin, dan theme | Aktifkan hanya bila fingerprint menunjukkan WordPress; periksa lisensi dan syarat API untuk penggunaan komersial. |

### P2 — Scanner khusus dalam sidecar

| Kelompok | Kandidat | Kegunaan |
|---|---|---|
| Network vulnerability management | [GVM/OpenVAS](https://github.com/greenbone/openvas-scanner) | Pemeriksaan layanan jaringan berbasis feed NVT. RedAmon menyediakan integrasi ini sebagai pelengkap scanner web; kebutuhan CPU, memori, penyimpanan, dan durasi scan membuatnya cocok sebagai sidecar opsional. |
| Secret scanning | [TruffleHog](https://github.com/trufflesecurity/trufflehog) atau [Gitleaks](https://github.com/gitleaks/gitleaks) | Cari secret pada repo/riwayat Git yang secara eksplisit diberikan untuk assessment. Verifikasi status credential harus menjadi langkah terpisah yang memerlukan izin khusus. |
| SBOM dan package risk | [Syft](https://github.com/anchore/syft) + [OSV-Scanner](https://github.com/google/osv-scanner), lalu [GuardDog](https://github.com/DataDog/guarddog) opsional | Buat/injest SBOM, cocokkan versi paket dengan advisori, dan tandai pola paket berbahaya. Proses source, lockfile, atau tarball tak tepercaya di sandbox tanpa secret. |
| AI/LLM security | [garak](https://github.com/NVIDIA/garak), [PyRIT](https://github.com/Azure/PyRIT), [Giskard](https://github.com/Giskard-AI/giskard), atau [promptfoo](https://github.com/promptfoo/promptfoo) | Uji endpoint LLM yang ditemukan atau diberikan operator. Buat profil terpisah, simpan prompt/response sebagai bukti, dan gunakan model judge lokal bila data tidak boleh keluar. Mulai dengan uji non-destruktif dan persetujuan RoE eksplisit. |
| Static analysis | [Semgrep](https://github.com/semgrep/semgrep) | Cocok untuk assessment white-box pada source code yang memang diserahkan. Hasil statis perlu ditriase atau diverifikasi sebelum menjadi finding. |

Masscan, Hydra, dan Metasploit juga muncul dalam toolchain RedAmon. Ketiganya tidak disarankan untuk menjadi default ARTEX: scan berkecepatan tinggi, credential testing, dan eksploitasi stateful harus terpisah, nonaktif secara bawaan, dibatasi scope, dan memerlukan approval eksplisit. ARTEX sudah memiliki C2; integrasi Metasploit perlu alasan use-case yang jelas agar tidak menggandakan fungsi.

## Pola integrasi yang disarankan

1. Sediakan toolchain pada worker image, bukan hanya image panel, karena sandbox terisolasi adalah mode default.
2. Bungkus scanner terpilih dengan input terstruktur: target harus berasal dari task scope, port/URL dibatasi, timeout dan laju ditetapkan, dan tool aktif berisiko harus melewati approval.
3. Pin versi binary, checksum, template, dan wordlist. Catat versi serta argumen scan bersama hasilnya.
4. Normalisasi hasil ke asset, fact, atau finding dengan provenance. Hasil scanner tetap kandidat sampai bukti direproduksi atau diverifikasi; temuan tidak boleh dianggap confirmed hanya karena scanner memberi label CVE.
5. Mulai dari profil yang jelas: passive recon, web discovery, vulnerability scan, API test, dan high-impact test. Profil terakhir harus meminta konfirmasi operator dan hanya berjalan pada target yang diizinkan.
6. Tinjau lisensi setiap tool dan dependensinya, ukuran image, pembaruan feed/template, serta apakah tool mengirim data ke layanan eksternal.

## Rekomendasi urutan

1. **P0:** Buat Nuclei, httpx, Subfinder, Katana, ffuf, Dalfox, sqlmap, dan BBOT tersedia secara terkontrol pada worker; lengkapi ingestion hasil prioritas.
2. **P1:** Tambahkan Naabu, dnsx, tlsx, gau, lalu API discovery (Arjun/Kiterunner) dan pemeriksaan GraphQL.
3. **P2:** Tambahkan OSV/SBOM dan secret scanning sebagai sidecar yang memproses hanya repo atau artefak dalam scope.
4. **Opsional:** GVM/OpenVAS dan AI Gauntlet, setelah kebutuhan resource, penyimpanan bukti, penggunaan model lokal, dan approval RoE disepakati.
5. **Tunda:** Metasploit, Hydra, dan scanner agresif lain sampai ada alur persetujuan serta kasus penggunaan yang jelas.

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
