# Ketahanan restart ARTEX — 10 Desember 2026

Lanjutan dari [audit live](workflow-audit-live-2026-12-10.md). Dokumen ini khusus
menjawab satu keluhan operator: **setiap kali VPS restart, sandbox error lagi.**

Jawabannya: ada **tiga** penyebab berbeda, dan ketiganya sudah diperbaiki serta
diuji dengan restart sungguhan. Task yang tadinya harus di-resume manual sekarang
pulih sendiri.

## Penyebab 1 — alamat proxy egress berubah

`.env` menyimpan `ARTEX_DAYTONA_EGRESS_PROXY` sebagai **alamat IP container**
(`http://192.168.96.4:8888`). Alamat container Docker berubah setiap kali stack
dibuat ulang, termasuk saat reboot. Sandbox mewarisi `HTTP_PROXY` yang mati,
sehingga setiap perintah agen gagal dengan `all proxies are dead` — padahal
proxy-nya sendiri sehat.

Dua hal yang membuat ini sulit dilihat:

- Proxy dan Daytona API sama-sama "healthy" di dashboard, jadi tidak ada yang
  menunjuk ke proxy.
- Kegagalannya muncul **di dalam intent**, sebagai "sandbox tidak tersedia",
  bukan sebagai kesalahan konfigurasi saat startup.

**Perbaikan**

- Konfigurasi memakai **nama**, bukan IP: `http://artex-vpn-proxy:8888`
  (`/opt/artex/.env`).
- Backend Daytona me-resolve nama itu **pada setiap exec**
  (`sandbox/daytona.go:egressProxyAddr`), bukan menyimpannya saat sandbox dibuat.
  Alamat yang berpindah diikuti pada perintah berikutnya, tanpa membuat ulang
  sandbox.
- `Ping` (dipakai health check runner) sekarang juga **menguji koneksi TCP ke
  proxy**. Proxy mati jadi satu peringatan saat startup, bukan kegagalan di dalam
  setiap intent.
- Runner adalah proses host dan tidak bisa me-resolve nama Docker, jadi
  `artex-egress-hosts.service` menulis alamat container ke `/etc/hosts` dan
  memperbaruinya setiap 15 detik. Unit ini juga berjalan sebelum runner start.

## Penyebab 2 — task yang dipause sandbox tidak pernah bangun

Saat runner tidak terjangkau, task dipause. Penandanya hanya ada **di memori**.
Setelah restart, penanda itu hilang, sehingga pause-nya tidak bisa dibedakan dari
pause operator — dan tidak ada yang melanjutkannya. Task tinggal `paused`
selamanya.

**Perbaikan**

- Kolom baru `tasks.pause_reason` menyimpan `agent.AbortCause` code
  (`db/schema.sql`, `db/tasks.go`). Admission mengosongkannya, jadi pause
  berikutnya mencatat alasannya sendiri.
- Saat startup, task dengan `pause_reason='sandbox_unavailable'` di-resume
  otomatis **hanya jika** health check runner lulus. Kalau runner belum siap,
  task tetap paused dan dicoba lagi.
- Sweep recovery periodik (20 detik) juga mengenali alasan yang tersimpan, bukan
  hanya penanda memori. Ini penting karena setelah reboot proxy dan runner butuh
  beberapa detik; sweep pertama sering berjalan sebelum keduanya siap.
- `Engine.Run` yang gagal karena runner mati sekarang melaporkan penyebabnya
  lewat hook, sehingga pause-nya tercatat sebagai pause sandbox.

Pause operator **tidak** tersentuh: alasannya `paused_by_user`, dan sweep
mengabaikannya.

## Penyebab 3 — sandbox basi di-cache selamanya

Sudah diperbaiki sebelumnya (`ae52917c`), tetap relevan untuk reboot: sandbox yang
mati di sisi Daytona membuat setiap exec berikutnya menjawab
`502 sandbox task not found`. Sekarang entri basi dibuang, sandbox baru dibuat,
dan perintah diulang sekali.

## Bukti

Diuji pada instance produksi ini (`0.28.20`, commit `313589c1`), target milik
operator `www.kabarjagad.id`.

| Uji | Hasil |
| --- | --- |
| Proxy mati (IP salah) lalu restart | Startup melaporkan `runner is currently unavailable ... egress proxy`; tidak ada intent yang jalan dengan proxy mati |
| Alamat container dipindah saat sistem hidup | `/etc/hosts` diperbarui otomatis dalam ≤15 detik; `curl -x http://artex-vpn-proxy:8888` → 200 |
| Task dipause sandbox, lalu semua unit di-restart bersamaan | Task otomatis resume; `pause_reason` kosong; 37 activity dalam 90 detik |
| Task yang sama menyelesaikan scan | `ingest_scan_output` → `events=3, facts_written=3, assets_written=3` |
| Task dipause operator, lalu restart | Tetap `paused`, `pause_reason='paused_by_user'` |
| Runner masih mati saat startup | Task tetap paused, dengan log `stays paused: runner still unavailable` |

Test otomatis yang menyertainya (semua lulus):

- `TestEgressProxyAddrResolvesName` — nama di-resolve, IP literal tidak diubah.
- `TestDaytonaPingChecksEgressProxy` — proxy mati terbaca sebagai unavailable.
- `TestDaytonaExecResolvesProxyPerExec` — alamat di-resolve ulang tiap exec.
- `TestDaytonaExecReplacesStaleSandbox` — sandbox mati diganti.
- `TestSandboxPauseReasonSurvivesReload` — alasan pause bertahan lintas load.
- `TestOperatorPauseRecordsItsOwnReason` — pause operator mencatat alasannya.
- `TestRestoreResumesOnlySandboxPauses` — hanya pause sandbox yang di-resume.
- `TestRestoreKeepsSandboxPauseWhileRunnerDown` — runner mati → tetap paused.
- `TestRunnerDownAtStartReportsSandboxCause` — `Run` melaporkan penyebabnya.
- `TestDaytonaCreateOmitsResourceSizing` — sizing tidak dikirim bersama snapshot.

## Yang perlu diketahui operator

1. **Unit baru:** `artex-egress-hosts.service` (loop 15 detik). Sudah enabled.
   Salinannya ada di `docs/examples/artex-egress-hosts.service` dan
   `scripts/egress-proxy-hosts.sh`. Tanpa unit ini, nama proxy tidak bisa
   di-resolve oleh runner. Script itu punya test sendiri,
   `scripts/test-egress-proxy-hosts.sh`, yang menjalankan satu putaran script
   asli di bawah `/bin/sh` dengan `docker` di-stub.
2. **`.env` berubah:** `ARTEX_DAYTONA_EGRESS_PROXY=http://artex-vpn-proxy:8888`.
   Jangan dikembalikan ke IP.
3. **Container proxy harus bernama `artex-vpn-proxy`.** Kalau dibuat ulang dengan
   nama lain, ubah argumen unit atau nama container.
4. **`ARTEX_DAYTONA_CPU/MEMORY_GIB/DISK_GIB` tidak boleh diisi** saat memakai
   snapshot — Daytona menolaknya. Runner sekarang menolak konfigurasi itu saat
   startup dengan pesan jelas, bukan gagal per exec.

## Ukuran sandbox

Snapshot aktif adalah **`artex-worker-v11`**: 2 vCPU, 4 GiB memori, 10 GiB disk.
`.env` harus berisi `ARTEX_DAYTONA_SNAPSHOT=artex-worker-v11`.

Diverifikasi di dalam sandbox (`/process/execute` lewat toolbox):

```
$ cat /sys/fs/cgroup/memory.max   -> 4294967296
$ cat /sys/fs/cgroup/cpu.max      -> 200000 100000   (2 vCPU)
$ nproc                           -> 2
$ command -v nuclei bbot          -> /usr/local/bin/nuclei, /usr/local/bin/bbot
```

### Membuat snapshot baru (ukuran tidak bisa diubah di tempat)

Daytona menolak resource saat memakai snapshot, dan snapshot yang sudah `active`
tidak bisa di-`resize`. Satu-satunya jalan: buat snapshot baru dengan nama baru
dari image yang sudah ada.

```bash
DT=$(grep -oP '^ARTEX_DAYTONA_API_KEY=\K.*' /opt/artex/.env)
curl -s -X POST -H "Authorization: Bearer $DT" -H 'Content-Type: application/json' \
  http://127.0.0.1:3000/api/snapshots \
  -d '{"name":"artex-worker-v12","imageName":"registry:6000/daytona/artex-worker:sha-<tag>",
       "cpu":2,"memory":4,"disk":10}'
# lalu pantau: GET /api/snapshots/artex-worker-v12 -> state active
```

Build butuh runner yang **benar-benar bebas**. Ambang yang dipakai Daytona untuk
memilih *initial runner* adalah `RUNNER_AVAILABILITY_SCORE_THRESHOLD` (10) +
`RUNNER_INITIAL_RUNNER_SCORE_ADDON` (20) = **30**, dan skornya TOPSIS dari tujuh
metrik: CPU, memori, disk, CPU teralokasi, memori teralokasi, disk teralokasi,
dan jumlah sandbox berjalan. Kalau build berhenti di `pending` dengan log
`Failed to get initial runner: No available runners`, artinya skor di bawah 30.

Penyebab yang pernah kejadian: disk host 86% terpakai karena image lama.
`docker image prune -a -f` + `docker volume prune -f` menaikkan skor 13 → 69 dan
build langsung jalan. Jadi urutannya: hapus sandbox yang tidak dipakai, bersihkan
image/volume, tunggu satu-dua menit sampai heartbeat runner memperbarui skor,
baru buat snapshot.

## Sisa risiko

- **Ukuran sandbox terikat snapshot.** Untuk memori lebih besar dari 4 GiB,
  snapshot baru harus dibuat dengan cara di atas; tidak ada jalan lain.
- **Daytona sendiri** adalah titik tunggal: kalau stack Daytona belum siap saat
  panel start, task tetap paused sampai runner sehat. Perilaku ini disengaja
  (tidak ada fallback host), dan sekarang terlihat sebagai log yang jelas.
- **Skill di `/opt/artex/skills`** kini ikut ter-deploy: `deploy.sh` mode
  systemd menjalankan `scripts/sync-skills.sh` pada arsip rilis, sehingga body
  skill baru (termasuk `nuclei-scan` dan `bbot-recon`) masuk bersama binary.
  Untuk instalasi manual, jalankan helper yang sama (lihat
  [docs/production-systemd-migration.md](production-systemd-migration.md) langkah 4).
