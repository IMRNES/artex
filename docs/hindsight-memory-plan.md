# Memori ARTEX dan rencana pindah ke Hindsight (bank tanpa LLM)

Status: riset terverifikasi + **sudah diimplementasikan**. Fase 0 lulus pada
bank probe, fase 1 (penulis) dan fase 2 (pembaca) ada di kode, **fase 3
dijalankan**: `relatedTaskOverviews` digantikan bank saat pembaca aktif (§8.2).
Lihat §8.1 untuk peta kode.
Tanggal: 5 Desember 2026. Instance uji: `http://100.79.111.61:8890` (orangevps),
Hindsight API **1.3.1**.

Dokumen ini menjawab satu pertanyaan: bisakah ARTEX memakai Hindsight sebagai
lapisan memori lintas-task **tanpa satu pun panggilan LLM generatif di sisi
bank** — biaya ekstraksi nol, tidak ada fakta yang dikarang model — dan
bagaimana jalur pindahnya.

Setiap angka di bawah diukur langsung pada instance itu lewat probe yang
kemudian dihapus. Yang berasal dari dokumentasi atau dari pembacaan source
`hindsight_api` diberi label eksplisit.

---

## 0. Ringkasan keputusan

| pertanyaan | jawaban |
| --- | --- |
| Mode tanpa LLM? | `retain_extraction_mode: "chunks"` + `enable_observations: false` |
| Jalur tulis yang dipakai? | `POST /v1/default/banks/<id>/transfer/import?mode=merge` — **bukan** `/memories` |
| Kenapa bukan `/memories`? | satu dokumen jadi satu unit; seluruh array 1.478 char jadi satu memori, tidak bisa dicari per-record |
| Jalur baca? | tool native `recall_memory` di `ToolSet`, **bukan** MCP |
| Kenapa bukan MCP? | MCP mengekspos `delete_bank`/`update_bank`; tidak ada pembatasan per-agent |
| Hindsight jadi sumber kebenaran? | tidak. Graf eksplorasi PostgreSQL tetap sumber kebenaran |
| Yang hilang tanpa LLM? | fakta otomatis, entitas otomatis, observasi, mental model, `reflect` |
| Yang menggantikannya? | ARTEX menulis fakta sendiri dari graf eksplorasi yang sudah deterministik |

---

## 1. Kondisi memori ARTEX sekarang

| lapisan | isi | pencarian | LLM? |
| --- | --- | --- | --- |
| Graf eksplorasi (`exploration_nodes`, `exploration_edges`) | node `begin/goal/intent/fact/finding/hint/action/digest`, edge `spawns/derived_from/yields/proves/covers` | SQL, `ILIKE`/substring (`db/exploration.go`) | tidak |
| `graph_overview` (`agent/tools.go:755-800`) | `recent_facts` (cap 20), `cold_digests`, `related_tasks`, coverage, capabilities, gate constants, hypotheses | dibaca planner tiap ronde | tidak |
| cold-digest (`agent/coldgraph.go`, `agent/compaction.go`) | node dingin diringkas jadi node `digest` + edge `covers` | `expand_digest` | **ya** (body digest) |
| RSI lessons (`docs/rsi-lessons.md`) | aturan cue→action dari finding/retest tertutup | filter SQL ter-scope | tidak |

Konstanta yang relevan: `db/constants.go` (kind node), `db.MaxTaskSourceCount = 8`,
`agent/tools.go:933 relatedTaskOverviews()`, `agent/tools_digest.go:108 DirectSourceStores()`.

Keterbatasan yang mendorong riset ini:

1. **Tidak ada embedding sama sekali.** Semua pencarian substring/`ILIKE`.
   "SQLi di endpoint login" tidak menemukan "injeksi pada form autentikasi"
   yang ditulis dengan kata lain.
2. **Warisan lintas-task hanya satu level.** Sumber dari sumber tidak pernah
   dibaca; tiap sumber dipotong budget teks.
3. **`recent_facts` hanya jendela 20 node terakhir.** Sisanya lewat digest, dan
   digest butuh LLM untuk dibentuk.
4. **Lessons default mati** (`ARTEX_RSI_LESSONS` default `off`).

---

## 2. Bukti: `chunks` benar-benar tanpa LLM

Bank probe `artex-p1` dibuat dengan `retain_extraction_mode: "chunks"` dan
`enable_observations: false`, lalu diisi 160+ dokumen. Setelah itu seluruh baris
`llm-requests` bank itu dibaca:

```
scope                 provider  model
embedding_document    openai    google/embeddinggemma-2
embedding_query       openai    google/embeddinggemma-2
rerank                onnx      (kosong, hs-rerank-1 lokal)
```

Tidak ada satu pun scope chat/completion. `usage` di respons retain selalu
`{input_tokens:0, output_tokens:0, total_tokens:0}`.

`total_tokens` yang muncul di `result_metadata` operasi async (mis. `1573` untuk
40 item) adalah **token embedding**, bukan token LLM.

Tiga scope itulah satu-satunya jalur model yang tersisa, dan ketiganya bukan LLM
generatif:

| scope | apa | bisa dimatikan? |
| --- | --- | --- |
| `embedding_document` | embed chunk saat tulis | tidak — tanpa ini tidak ada recall |
| `embedding_query` | embed query saat baca | tidak |
| `rerank` | cross-encoder onnx lokal | ya (`enable_reranking: false`), tapi jangan |

**`reflect` tetap LLM.** Diukur 34 detik pada bank probe. Jangan diekspos.

**Konsolidasi juga LLM**, dan pagarnya ada di source. `hindsight_api/engine/maintenance.py:592`:

```python
# Mirror the retain-time auto-consolidation gate (memory_engine): both
# observations and auto-consolidation must be enabled for this bank.
if not (resolved.enable_observations and resolved.enable_auto_consolidation):
    continue
```

Jadi `enable_observations: false` saja sudah cukup untuk menutup konsolidasi,
tapi set juga `enable_auto_consolidation: false` supaya jelas.

---

## 3. Resep bank (terverifikasi)

### 3.1 Membuat bank

```bash
H=http://100.79.111.61:8890

curl -X PUT "$H/v1/default/banks/artex" \
  -H 'Content-Type: application/json' \
  -d '{
    "retain_extraction_mode": "chunks",
    "enable_observations": false,
    "enable_auto_consolidation": false,
    "enable_graph_retrieval": false,
    "enable_temporal_retrieval": false,
    "enable_reranking": true,
    "enable_text_search": true,
    "retain_chunk_size": 2600,
    "memory_defense": {"enabled": true, "rules": [{"on": "sensitive_data", "action": "redact"}]}
  }'
```

### 3.2 Mengubah konfigurasi bank yang sudah ada

```bash
# BENAR: dibungkus "updates"
curl -X PATCH "$H/v1/default/banks/artex/config" \
  -H 'Content-Type: application/json' \
  -d '{"updates": {"enable_reranking": true}}'

# SALAH: 422 missing body.updates
curl -X PATCH "$H/v1/default/banks/artex/config" \
  -H 'Content-Type: application/json' \
  -d '{"enable_reranking": true}'
```

`PUT /banks/<id>` adalah create-or-update dan menerima objek datar; `PATCH
/banks/<id>/config` menerima `{"updates": {...}}`. Dua bentuk berbeda, dan
tertukar keduanya menghasilkan 422 yang tidak informatif.

### 3.3 Kenapa tiap flag

| flag | nilai | alasan |
| --- | --- | --- |
| `retain_extraction_mode` | `chunks` | satu-satunya mode zero-LLM |
| `enable_observations` | `false` | konsolidasi = LLM |
| `enable_auto_consolidation` | `false` | pagar kedua |
| `enable_graph_retrieval` | `false` | tanpa ekstraksi tidak ada graf berguna; hanya menambah kandidat |
| `enable_temporal_retrieval` | `false` | idem |
| `enable_reranking` | `true` | onnx lokal, **bukan** LLM; ini yang memberi kemampuan abstain |
| `enable_text_search` | `true` | BM25, murah, membantu nama host/endpoint persis |
| `retain_chunk_size` | 2600 | di bawah 3000 supaya pre-split kita yang menang |
| `memory_defense` | redact | jaring kedua — **bolong**, lihat §6.3 |

### 3.4 `pending_consolidation` tidak akan pernah nol

Diukur: `pending_consolidation: 219` pada bank dengan `total_observations: 0`
dan `last_consolidated_at: null`, dan angkanya tidak turun.

Penyebabnya `hindsight_api/engine/memories/pg/admin.py:21` — backlog dihitung dari
`memory_units` dengan `fact_type IN ('experience','world')` dan
`consolidated_at IS NULL`. Dengan observasi mati, tidak ada yang pernah menulis
`consolidated_at`. Ini **kosmetik**: reconciler melewati bank itu karena pagar
di §2.

Jangan jadikan `pending_consolidation == 0` sebagai kriteria gate. Yang benar:
`total_observations == 0` dan `last_consolidated_at == null`.

---

## 4. Retain — contoh lengkap "full agentic array"

Ini bagian yang menentukan segalanya. Ada dua jalur tulis, dan keduanya
berperilaku sangat berbeda.

### 4.1 Jalur A — `POST /memories` (sederhana, granularitas buruk)

Payload yang benar-benar dikirim dan diterima:

```json
{
  "async": false,
  "items": [
    {
      "content": "[{\"kind\": \"goal\", \"id\": \"g1\", \"text\": \"Prove whether shop.example.com login is injectable and enumerate the admin surface.\", \"at\": \"2026-12-01T09:00:00Z\"}, {\"kind\": \"intent\", \"id\": \"i1\", \"text\": \"Run sqlmap against POST /api/login id parameter with --batch --level=2.\", \"parent\": \"g1\", \"at\": \"2026-12-01T09:00:10Z\"}, {\"kind\": \"action\", \"id\": \"a1\", \"text\": \"Executed: sqlmap -u 'https://shop.example.com/api/login?id=1' --batch --level=2\", \"parent\": \"i1\", \"result\": \"GET parameter 'id' appears to be 'MySQL >= 5.0 AND error-based' injectable; fetched current-user: app@localhost\", \"at\": \"2026-12-01T09:00:30Z\"}, {\"kind\": \"finding\", \"id\": \"f1\", \"text\": \"A high-severity SQL injection is confirmed on POST /api/login of shop.example.com: the id parameter is injectable and sqlmap extracted the database user app@localhost.\", \"parent\": \"i1\", \"evidence\": \"request 8821\", \"severity\": \"high\", \"vulnclass\": \"sqli\", \"at\": \"2026-12-01T09:00:31Z\"}, {\"kind\": \"intent\", \"id\": \"i9\", \"text\": \"Check /api/admin for an authentication bypass.\", \"parent\": \"g1\", \"at\": \"2026-12-01T09:02:00Z\"}, {\"kind\": \"action\", \"id\": \"a9\", \"text\": \"Executed: GET https://shop.example.com/api/admin\", \"parent\": \"i9\", \"result\": \"403 forbidden, WWW-Authenticate: Basic\", \"at\": \"2026-12-01T09:02:05Z\"}, {\"kind\": \"hint\", \"id\": \"h9\", \"text\": \"The admin panel requires basic authentication; no bypass was observed, so this branch needs credentials before it can continue.\", \"parent\": \"i9\", \"at\": \"2026-12-01T09:02:06Z\"}]",
      "context": "ARTEX task 42 on shop.example.com: an ordered array of typed exploration records emitted by the planner and worker",
      "document_id": "artex:task:42:retain",
      "timestamp": "2026-12-01T09:00:00Z",
      "metadata": {
        "task": "42",
        "kind": "agentic",
        "host": "shop.example.com",
        "record_count": "7"
      },
      "tags": ["app:artex", "company:7", "task:42", "kind:agentic"],
      "entities": [
        {"text": "shop.example.com", "type": "HOST"},
        {"text": "/api/login", "type": "ENDPOINT"}
      ],
      "observation_scopes": [["app:artex"]]
    }
  ]
}
```

Hasil terukur:

```
usage            {input_tokens: 0, output_tokens: 0, total_tokens: 0, ...}
memory_unit_count 1
nodes_by_fact_type {"world": 1, "experience": 0, "observation": 0}
chunks            [(0, 1478)]
original_text == yang dikirim: True
```

Recall untuk `"is the login injectable"` mengembalikan unit itu dengan
`reranker 0.806` dan `len(text) = 1478` — **seluruh array tujuh record** dalam
satu temuan. Agent harus mem-parse ulang JSON-nya sendiri, dan `finding`
tidak bisa dibedakan dari `action` karena semuanya satu unit `world`.

Kesimpulan: jalur ini **valid tapi salah untuk ARTEX**. Satu dokumen menjadi
satu unit. Granularitas recall hilang.

Catatan teknis yang tetap berguna: chunker Hindsight sadar-JSON. Array
`[{...},{...}]` dipecah **di batas elemen**, dan tiap chunk tetap JSON valid.
Diuji dengan 80 record (8.860 char) → 3 chunk, 27/27/26 record, tiap chunk
`json_ok = true`, dan rekonstruksi ulang menghasilkan tepat 80 id unik tanpa
kehilangan. Satu record 8.000 char → dipecah 2.932/2.932/2.136, tiap chunk JSON
valid berisi record yang sama dengan `result` terpotong, total 8.000 char utuh.
Jadi chunker tidak pernah menghasilkan JSON rusak untuk array objek.

### 4.2 Jalur B — `POST /transfer/import?mode=merge` (dipakai)

Ini jalur yang dipakai ARTEX. Formatnya ZIP: `manifest.json` + `documents/*.json`.
Fakta ditulis sendiri, Hindsight hanya menyimpan, meng-embed, me-resolve entitas,
dan membangun link. **Nol token LLM.**

#### 4.2.1 `manifest.json`

```json
{
  "schema_version": 1,
  "source_bank_id": "artex-extractor",
  "archive_type": "documents",
  "document_count": 1
}
```

Field lain yang diterima `TransferManifest` (`hindsight_api/engine/transfer/schema.py:280`):
`exported_at`, `fact_count`, `observation_count`, `mental_model_count`,
`knowledge_page_count`, `directive_count`, `webhook_count`, `includes_history`,
`scope`, `attachment_count`, `operation_count`, `invalidated_memory_count`.
Semuanya punya default; cukup empat yang di atas.

#### 4.2.2 `documents/000000.json` — contoh penuh, tanpa dipotong

```json
{
  "id": "artex:task:42:agentic",
  "original_text": "[{\"kind\":\"goal\",\"id\":\"g1\",\"text\":\"Prove whether shop.example.com login is injectable and enumerate the admin surface.\",\"at\":\"2026-12-01T09:00:00Z\"},{\"kind\":\"intent\",\"id\":\"i1\",\"text\":\"Run sqlmap against POST /api/login id parameter with --batch --level=2.\",\"parent\":\"g1\",\"at\":\"2026-12-01T09:00:10Z\"},{\"kind\":\"action\",\"id\":\"a1\",\"text\":\"Executed: sqlmap -u 'https://shop.example.com/api/login?id=1' --batch --level=2\",\"parent\":\"i1\",\"result\":\"GET parameter 'id' appears to be 'MySQL >= 5.0 AND error-based' injectable; fetched current-user: app@localhost\",\"at\":\"2026-12-01T09:00:30Z\"},{\"kind\":\"finding\",\"id\":\"f1\",\"text\":\"A high-severity SQL injection is confirmed on POST /api/login of shop.example.com: the id parameter is injectable and sqlmap extracted the database user app@localhost.\",\"parent\":\"i1\",\"evidence\":\"request 8821\",\"severity\":\"high\",\"vulnclass\":\"sqli\",\"at\":\"2026-12-01T09:00:31Z\"},{\"kind\":\"intent\",\"id\":\"i9\",\"text\":\"Check /api/admin for an authentication bypass.\",\"parent\":\"g1\",\"at\":\"2026-12-01T09:02:00Z\"},{\"kind\":\"action\",\"id\":\"a9\",\"text\":\"Executed: GET https://shop.example.com/api/admin\",\"parent\":\"i9\",\"result\":\"403 forbidden, WWW-Authenticate: Basic\",\"at\":\"2026-12-01T09:02:05Z\"},{\"kind\":\"hint\",\"id\":\"h9\",\"text\":\"The admin panel requires basic authentication; no bypass was observed, so this branch needs credentials before it can continue.\",\"parent\":\"i9\",\"at\":\"2026-12-01T09:02:06Z\"}]",
  "retain_params": {
    "context": "ARTEX task 42 on shop.example.com: an ordered array of typed exploration records emitted by the planner and worker",
    "metadata": {
      "task": "42",
      "company": "7",
      "kind": "agentic",
      "host": "shop.example.com",
      "platform": "artex",
      "record_count": "7"
    },
    "entities": [
      {"text": "shop.example.com", "type": "HOST"},
      {"text": "/api/login", "type": "ENDPOINT"},
      {"text": "/api/admin", "type": "ENDPOINT"}
    ],
    "event_date": "2026-12-01T09:00:00+00:00",
    "resolve_entities": true,
    "observation_scopes": [["app:artex"]]
  },
  "tags": ["app:artex", "company:7", "task:42", "kind:agentic", "host:shop.example.com"],
  "chunks": [
    {
      "chunk_index": 0,
      "chunk_text": "[{\"kind\":\"goal\",\"id\":\"g1\",\"text\":\"Prove whether shop.example.com login is injectable and enumerate the admin surface.\",\"at\":\"2026-12-01T09:00:00Z\"},{\"kind\":\"intent\",\"id\":\"i1\",\"text\":\"Run sqlmap against POST /api/login id parameter with --batch --level=2.\",\"parent\":\"g1\",\"at\":\"2026-12-01T09:00:10Z\"},{\"kind\":\"action\",\"id\":\"a1\",\"text\":\"Executed: sqlmap -u 'https://shop.example.com/api/login?id=1' --batch --level=2\",\"parent\":\"i1\",\"result\":\"GET parameter 'id' appears to be 'MySQL >= 5.0 AND error-based' injectable; fetched current-user: app@localhost\",\"at\":\"2026-12-01T09:00:30Z\"},{\"kind\":\"finding\",\"id\":\"f1\",\"text\":\"A high-severity SQL injection is confirmed on POST /api/login of shop.example.com: the id parameter is injectable and sqlmap extracted the database user app@localhost.\",\"parent\":\"i1\",\"evidence\":\"request 8821\",\"severity\":\"high\",\"vulnclass\":\"sqli\",\"at\":\"2026-12-01T09:00:31Z\"},{\"kind\":\"intent\",\"id\":\"i9\",\"text\":\"Check /api/admin for an authentication bypass.\",\"parent\":\"g1\",\"at\":\"2026-12-01T09:02:00Z\"},{\"kind\":\"action\",\"id\":\"a9\",\"text\":\"Executed: GET https://shop.example.com/api/admin\",\"parent\":\"i9\",\"result\":\"403 forbidden, WWW-Authenticate: Basic\",\"at\":\"2026-12-01T09:02:05Z\"},{\"kind\":\"hint\",\"id\":\"h9\",\"text\":\"The admin panel requires basic authentication; no bypass was observed, so this branch needs credentials before it can continue.\",\"parent\":\"i9\",\"at\":\"2026-12-01T09:02:06Z\"}]"
    }
  ],
  "facts": [
    {
      "text": "A high-severity SQL injection is confirmed on POST /api/login of shop.example.com: the id parameter is injectable and sqlmap extracted the database user app@localhost.",
      "fact_type": "world",
      "chunk_index": 0,
      "context": "ARTEX finding node f1, task 42 on shop.example.com",
      "mentioned_at": "2026-12-01T09:00:31Z",
      "occurred_start": "2026-12-01T09:00:30Z",
      "occurred_end": "2026-12-01T09:00:31Z",
      "entities": ["shop.example.com", "/api/login"],
      "metadata": {
        "node": "f1",
        "kind": "finding",
        "severity": "high",
        "vulnclass": "sqli",
        "evidence": "8821"
      },
      "tags": ["app:artex", "company:7", "task:42", "kind:finding", "host:shop.example.com"],
      "observation_scopes": [["app:artex"]],
      "causal_relations": []
    },
    {
      "text": "sqlmap against POST /api/login on shop.example.com reported the id parameter as error-based injectable and fetched the database user app@localhost.",
      "fact_type": "experience",
      "chunk_index": 0,
      "context": "ARTEX action node a1, task 42",
      "mentioned_at": "2026-12-01T09:00:30Z",
      "entities": ["shop.example.com", "/api/login"],
      "metadata": {
        "node": "a1",
        "kind": "action",
        "tool": "sqlmap"
      },
      "tags": ["app:artex", "company:7", "task:42", "kind:action", "host:shop.example.com"],
      "observation_scopes": [["app:artex"]],
      "causal_relations": [
        {"relation_type": "caused_by", "target_fact_index": 0}
      ]
    },
    {
      "text": "The admin panel at /api/admin on shop.example.com requires basic authentication and showed no bypass, so that branch is blocked until credentials exist.",
      "fact_type": "experience",
      "chunk_index": 0,
      "context": "ARTEX hint node h9, task 42",
      "mentioned_at": "2026-12-01T09:02:06Z",
      "entities": ["shop.example.com", "/api/admin"],
      "metadata": {
        "node": "h9",
        "kind": "hint",
        "blocked": "true"
      },
      "tags": ["app:artex", "company:7", "task:42", "kind:hint", "host:shop.example.com"],
      "observation_scopes": [["app:artex"]],
      "causal_relations": []
    }
  ]
}
```

Hasil terukur:

```
operation            completed
result_metadata      {facts_imported: 3, documents_imported: 1, documents_skipped: 0,
                      observations_imported: 0, observations_skipped: 0,
                      skipped_document_ids: [], mental_models_imported: 0,
                      knowledge_pages_imported: 0, remapped_document_ids: {}}
memory_unit_count    3
nodes_by_fact_type   {"world": 1, "experience": 2, "observation": 0}
chunks               [(0, 1478)]
links_by_link_type   {"entity": 8, "semantic": 6, "temporal": 2, "caused_by": 1}
llm-requests         1 baris, scope=embedding_document, provider=openai,
                     model=google/embeddinggemma-2, 647ms
```

Perhatikan `caused_by: 1` — relasi kausal dari `causal_relations` benar-benar
terbentuk, tanpa LLM.

#### 4.2.3 Kirim dengan curl

```bash
cd /path/ke/arsip   # berisi manifest.json dan documents/
zip -r -q artex-task-42.zip manifest.json documents/

curl -X POST "$H/v1/default/banks/artex/transfer/import?mode=merge&document_conflict=replace" \
  -F "file=@artex-task-42.zip"
# -> 202 {"operation_id":"...","status":"pending"}

# poll
curl "$H/v1/default/banks/artex/operations/<operation_id>"
```

`mode` = `restore` (default, butuh bank tujuan **belum ada**) atau `merge`
(fold ke bank yang ada). `document_conflict` = `skip` | `replace` | `new-id`.

#### 4.2.4 Recall hasil impor

```
Q: "is the login injectable"
  rr=0.878  world       "A high-severity SQL injection is confirmed on POST /api/login ..."
  rr=0.806  world       "[{\"kind\": \"goal\", \"id\": \"g1\" ..."      (jalur A, 1478 char)
  rr=0.652  experience  "sqlmap against POST /api/login ..."

Q: "what blocked the admin branch"
  rr=0.939  experience  "The admin panel at /api/admin ... requires basic authentication ..."
  rr=0.001  world       "..."
  rr=0.000  world       (jalur A)

Q: "SQL injection login endpoint"
  rr=0.981  world       "..."
  rr=0.876  world       (jalur A)
  rr=0.872  experience  "..."
```

Tiap fakta bisa ditemukan sendiri, dengan `type`, `metadata`, `context`,
`occurred_start`, `occurred_end`, `mentioned_at`, `chunk_id`, `tags` per hasil.

### 4.3 Multi-chunk, multi-fakta (satu dokumen, tiga sesi)

Diuji juga dokumen dengan 3 chunk dan 3 fakta (recon, exploit, blocked branch).
`facts[].chunk_index` memetakan fakta ke chunk asalnya:

```
units 3  types {"world":1,"experience":2}
chunks [(0,103),(1,163),(2,132)]

Q "what ports were open"   -> rr=0.910 chunk 0 (recon)     benar
Q "sqlmap id parameter"    -> rr=0.962 ... 0.957/0.934/0.934 (exploit) benar
Q "what blocked admin"     -> rr=0.849 chunk 2, 0.810 chunk 0 (hint) benar
```

Recall mengembalikan `chunks` map berisi chunk yang cocok, jadi agent bisa
membaca konteks sekitarnya tanpa request kedua.

### 4.4 Pitfall fatal: `chunks` tanpa `facts` = dokumen hantu

Diuji: dokumen diimpor dengan `chunks` terisi dan `facts: []`.

```
documents_imported   1
facts_imported       0
memory_unit_count    0
recall               dokumen itu TIDAK pernah muncul
```

**Yang menjadi unit memori adalah `facts`, bukan `chunks`.** `chunks` hanya
menyimpan teks asli untuk konteks/sitasi. Impor tanpa fakta = dokumen ada di
daftar dokumen tapi tidak bisa dicari. Ini kesalahan yang paling mudah
dilakukan saat implementasi.

### 4.5 `fact_type` — hanya tiga nilai sah

Dari `hindsight_api/engine/response_models.py:1113` dan `mcp_tools.py:199`:

```
Literal["world", "experience", "observation"]
```

`observation` hanya lahir dari konsolidasi (LLM), jadi praktisnya dua:

| `fact_type` | dipakai untuk |
| --- | --- |
| `world` | klaim tentang target: finding, fakta aset, konfigurasi, versi |
| `experience` | apa yang agent lakukan/amati: action, intent, hint, blocked branch |

Filter recall: `"types": ["world"]` → hanya finding; `["experience"]` → hanya
jejak aksi. Diukur pada bank 219 node: `world` → 80 hasil, `experience` → 2,
`observation` → 0.

### 4.6 Metadata wajib string

`TransferFact.metadata` bertipe `dict[str, str]`. Boolean ditolak:

```
400 1 validation error for TransferDocument
facts.2.metadata.blocked
  Input should be a valid string [type=string_type, input_type=bool]
```

Tulis `"blocked": "true"`, bukan `true`. Berlaku juga untuk angka
(`"severity": "3"`), dan `retain_params.metadata` di jalur A.

### 4.7 Idempotensi

| uji | hasil |
| --- | --- |
| re-POST `/memories` payload identik | `content_hash` sama, unit tetap 1, tidak ganda |
| re-import 200 dokumen identik (`mode=merge`, `document_conflict=replace`) | `facts_imported: 200` lagi, tapi `total_nodes` tetap 209, `total_documents` tetap 205 — tidak ada duplikasi |
| `operation_id` sama dikirim dua kali | operasi yang sama dikembalikan, tidak ada kerja baru |
| `operation_id` milik operasi lain | HTTP 409 |

Biaya re-import tetap penuh (27 detik untuk 200 dokumen) karena seluruh fakta
di-embed ulang. Idempoten ≠ murah. Jangan re-import tanpa alasan.

---

## 5. Angka terukur

### 5.1 Jalur tulis

| uji | hasil |
| --- | --- |
| retain 185 char, `chunks` | 61 ms, 1 chunk, 0 token LLM |
| retain 8,6 KB (60 baris log) | 3 chunk, 8.609 char utuh, embedding sampai 9,4 s |
| retain array 7 record (1.478 char) | 1 unit `world`, 1 chunk |
| import 1 dokumen / 3 fakta | selesai < 2 s, 647 ms embedding |
| import 200 dokumen / 200 fakta | 27,6 s (~138 ms/dokumen), ZIP 98 KB |
| batch 40 item, `async: true` | submit 477 ms, selesai ~12 s |
| batch 120 item, satu request | `num_sub_batches: 1`, selesai, 0 error |
| `retain_chunk_size: 800` per bank | dihormati (chunk 791/717/269) |
| `strategy: "git"` per item | diterapkan (`retain_params.strategy = "git"`) |
| `update_mode: "append"` | lihat §6.1 |

### 5.2 Jalur baca

| konfigurasi | latensi | catatan |
| --- | --- | --- |
| vektor saja (`enable_reranking: false`) | 250–330 ms | paling murah, kualitas urutan buruk |
| + rerank onnx, bank kecil | 600–900 ms | |
| + rerank onnx, bank 219 node | 871–1.531 ms | |
| `reflect` | 34 s | LLM, di luar cakupan |

`budget` (`low`/`mid`/`high`) **tidak** mengubah jumlah hasil di ukuran bank ini
(80 hasil untuk `low` maupun `high`); yang mengubah adalah `max_tokens`,
`min_scores`, `types`, dan `tags`.

### 5.3 Ambang reranker

Distribusi skor pada bank campuran:

| query | top-3 skor reranker |
| --- | --- |
| `"SQL injection in the login id parameter"` | 0.850, 0.572, 0.001 |
| `"POST /api/login vulnerable"` | 0.881, 0.082, 0.006 |
| `"login form"` | 0.015, 0.006, 0.000 |
| `"kubernetes ingress tls certificate renewal"` | 0.000, 0.000, 0.000 |
| `"sqlmap id parameter injectable MySQL error-based"` | 0.155, 0.004, 0.000 |

Sweep ambang pada query relevan:

```
floor 0.05 -> 1 hasil
floor 0.10 -> 1 hasil
floor 0.15 -> 1 hasil
floor 0.20 -> 0 hasil
floor 0.30 -> 0 hasil
```

Query tak berhubungan dengan `min_scores: {"reranker": 0.45}` → **0 hasil**.
Jadi abstain bekerja: bukan mengurutkan sampah, tapi benar-benar kosong.

**Rekomendasi: `min_scores: {"reranker": 0.05}`.** Sweep di §5.3 hanya mengukur
satu jenis dokumen (finding), yaitu satu-satunya jenis yang skornya tinggi. Diuji
ulang pada korpus enam jenis milik penulis ARTEX sendiri (finding, lesson, hint,
intent, digest, action), query yang seharusnya mengembalikan intent/digest/action
untuk host yang sama memberi skor 0.09 / 0.10 / 0.29 sementara finding 0.92:
ambang 0.45 menjawab 4 dari 7 query realistis, ambang 0.05 menjawab 7 dari 7
dengan satu noise. Ambang tetap non-nol — pada 0.05 query ngawur tetap 0 hasil
karena semua kandidat berskor 0.000 — karena ambang itulah yang membuat hasil
kosong menjadi jawaban. Kalibrasi ulang setelah bank berisi data nyata.

### 5.4 Gaya teks menentukan skor (uji A/B, empat varian isi identik)

Empat penulisan fakta yang sama, di-query dengan empat cara:

| query | `sent` (kalimat penuh) | `sent+meta` | `labeled` (`[k=v]`) | `semi` (`;`) | `kw` (kata kunci) |
| --- | --- | --- | --- | --- | --- |
| `"SQL injection"` | 0.899 | 0.842 | 0.234 | 0.000 | 0.005 |
| `"is the login injectable"` | 0.946 | **0.947** | 0.607 | 0.009 | 0.633 |
| `"what did we find on the login endpoint"` | 0.899 | 0.898 | 0.527 | 0.090 | 0.045 |
| `"sqli evidence 8821"` | 0.875 | 0.972 | 0.963 | **0.930** | — |

Versi terse (`FINDING high sqli shop.example.com POST /api/login id param`) yang
dipakai di draf awal mendapat **0.000** untuk `"SQL injection"` dan **0.002**
untuk `"is the login injectable"`.

**Aturan: tulis kalimat penuh, bukan dump kata kunci.** Reranker menilai
kecocokan semantik terhadap query bahasa alami; tanpa LLM tidak ada yang
merapikan teks, jadi teksnya sendiri harus sudah bisa dibaca sebagai kalimat.
`sent+meta` (kalimat + daftar field di ekor) paling seimbang: unggul di tiga
dari empat query dan menang jauh di query yang menyebut nilai spesifik.

### 5.5 Filter tag

| bentuk | perilaku |
| --- | --- |
| `tags: [...], tags_match: "all_strict"` | hanya yang punya **semua** tag, dan menolak baris tanpa tag |
| `tags_match: "any"` | ikut menarik baris tanpa tag — jangan dipakai untuk isolasi |
| `tag_groups: [{"tags":["app:artex"],"match":"all"},{"not":{"tags":["host:h5.example.com"],"match":"any"}}]` | **bekerja**: baseline mengembalikan `artex:bulk:5`, versi excluded tidak |

`tag_groups` adalah satu-satunya cara mengekspresikan pengecualian. Diukur
pada 80 dokumen bertag `host:*`: exclusion tepat sasaran, tidak ada kebocoran.

### 5.6 Filter waktu

`documents?time_field=mentioned_at&start_date=2026-12-02T00:00:00Z` bekerja dan
mengembalikan hanya dokumen sejak tanggal itu. `recall` menerima
`temporal_window` (menerima `null` dengan 200) tapi efeknya tidak terlihat pada
dataset kecil; gunakan filter dokumen untuk sapuan berbasis waktu.

---

## 6. Jebakan yang sudah memakan korban

### 6.1 `append` bukan operasi delta — biayanya kuadratik

`update_mode: "append"` menyambung teks lalu **re-chunk dan re-embed seluruh
dokumen**.

Log biasa (prosa):

| append ke- | latensi | chunk |
| --- | --- | --- |
| 1 | 0,37 s | 1 |
| 2 | ~1 s | 2 |
| … | … | … |
| 8 | **8,9 s** | 4 |

Array record (30 record per append):

| append ke- | latensi | record | chunk |
| --- | --- | --- | --- |
| 1 | 2.553 ms | 30 | 1 |
| 2 | 7.620 ms | 60 | 2 |
| 3 | 3.142 ms | 90 | 2 |
| 4 | **11.964 ms** | 120 | 3 |
| 5 | 9.858 ms | 150 | 4 |
| 6 | 2.866 ms | 180 | 4 |

Satu dokumen per task yang di-append tiap ronde akan memburuk sepanjang task.

**Konsekuensi desain: satu dokumen per objek, `update_mode: "replace"`.** Tidak
ada dokumen yang tumbuh tanpa batas, dan satu finding yang berubah status tidak
me-re-embed seluruh task.

### 6.2 `append` juga merusak struktur JSON

Array `[{a1},{a2}]` + append `[{a2}]` → tetap JSON valid (2 record).
Tapi array + append **teks biasa**:

```
'[{"kind":"action","id":"a1",...},{"kind":"action","id":"a2",...}]\nplain trailing note'
json.loads -> Extra data: line 2 column 1 (char 107)
```

Dokumen jadi JSON rusak permanen. Kalau memilih `append` (dan jangan), append
hanya dengan array.

Catatan terkait dari operasi: `AppendWouldTruncateDocument` bisa muncul
permanen ketika `memory_defense` meredaksi isi sebelum guard append, sementara
`original_text` tersimpan belum diredaksi — prefix tidak cocok lagi, append
ditolak selamanya. Ini alasan tambahan untuk tidak memakai `append`.

### 6.3 Redaksi kredensial bolong

Dengan `memory_defense: {"enabled": true, "rules": [{"on":"sensitive_data","action":"redact"}]}`:

| nilai | hasil |
| --- | --- |
| `AKIAIOSFODNN7EXAMPLE` | `[REDACTED:aws_access_key]` ✅ |
| `4111111111111111` | `[REDACTED:credit_card]` ✅ |
| `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` | **lolos utuh** ❌ |

**Redaksi wajib dilakukan di Go sebelum retain.** Pakai jalur redaksi yang sudah
ada di ARTEX (`config.Redact` untuk DSN, `notify/mask.go` untuk kanal notifikasi,
`db/secrets.go` untuk pola enkripsi-at-rest) dan tambahkan pola kredensial
temuan. `memory_defense` hanya jaring kedua.

### 6.4 Chunker memotong di tengah — pre-split sendiri

Baris tunggal 7.000 char → chunk 2.999/3.000/1.001. Untuk array JSON potongan
ini tetap valid (§4.1), tapi untuk prosa kalimat terpotong di tengah kata.

**Pre-split di Go: setiap item < 2.600 karakter setelah escape JSON.** Hitung
panjang string **ter-escape**, bukan panjang asli — `"`, `\`, dan `\n` membesar
saat di-escape. Jangan potong di tengah surrogate pair (emoji): uji dengan
2.000 `😀` menghasilkan chunk yang tetap JSON valid, tapi potongan manual yang
salah akan menghasilkan `\ud83d` menggantung.

### 6.5 Race: hapus sebelum selesai

`POST /memories` dengan `async: true` lalu `DELETE /documents/<id>` segera:

```
DELETE -> {"detail":"Document not found"}
5 detik kemudian -> dokumen ADA
```

Hapus hanya setelah operasi `completed`. Kalau tidak, dokumen "hantu" muncul
belakangan.

### 6.6 ID dokumen dengan titik dua

`artex:finding:1234` aman sebagai path segment. Tapi **jangan** URL-encode:
`DELETE /documents/artex%3Atw%3A1` → `Document not found`, karena `%3A` dicari
sebagai literal. Kirim apa adanya.

### 6.7 `history` kosong secara default

`GET /documents/<id>/history` mengembalikan `total: 0` pada bank tanpa audit
log. Jangan merancang fitur "versi dokumen" di atas endpoint ini tanpa
mengaktifkan history lebih dulu.

### 6.8 `reflect` dan mental model

`reflect` 34 detik dan memanggil LLM. Mental model, page, knowledge bank juga
LLM. Jangan diekspos lewat tool apa pun. Kalau memakai MCP, allowlist wajib.

---

## 7. Perbandingan jalur A vs jalur B

| | `/memories` (chunks) | `/transfer/import` |
| --- | --- | --- |
| unit per dokumen | 1 (seluruh array) | 1 per fakta |
| `fact_type` | selalu `world` | `world` / `experience` |
| metadata per hasil | metadata dokumen | metadata fakta |
| tag per hasil | tag dokumen | tag fakta |
| `causal_relations` | tidak | ya (`caused_by` terbentuk) |
| filter `types` | tidak berguna | bekerja |
| latensi tulis | 61 ms–9,4 s | ~138 ms/dokumen |
| kompleksitas | rendah | sedang (ZIP + skema) |
| cocok untuk | log mentah, arsip | **fakta terstruktur ARTEX** |

Rekomendasi: **jalur B untuk semuanya**. Jalur A hanya untuk menyimpan
transkrip mentah yang tidak perlu dicari per-record.

---

## 8. Rencana pindah

### Fase 0 — bank & gerbang bukti (tanpa menyentuh ARTEX)

Dijalankan oleh `cmd/artex-memory-check` (bukan langkah manual): perintah itu
membuat/mengubah konfigurasi bank, mengimpor satu dokumen uji, menjalankan
seluruh kriteria di tabel bawah, dan menolak memakai bank produksi bila `-probe`
tidak diberikan.

1. Buat bank `artex` dengan resep §3.1.
2. Impor satu dokumen uji berisi finding, action, hint (contoh §4.2.2).
3. Gate lulus hanya jika **semua** benar:

| kriteria | cara cek | nilai harapan |
| --- | --- | --- |
| nol LLM chat | `GET /banks/artex/llm-requests` | hanya `embedding_document`, `embedding_query`, `rerank` |
| fakta masuk | `GET /banks/artex/documents/<id>` | `memory_unit_count == jumlah facts` |
| teks utuh | `original_text` | identik dengan yang dikirim |
| granularitas | recall `"is the login injectable"` | finding terpisah dari action |
| isolasi tag | recall `all_strict` tag task lain | 0 hasil |
| abstain | query ngawur + `min_scores.reranker 0.45` | 0 hasil |
| tanpa observasi | `GET /stats` | `total_observations == 0`, `last_consolidated_at == null` |
| link kausal | `GET /stats` | `links_by_link_type.caused_by >= 1` |

4. **Jangan** memakai `pending_consolidation == 0` sebagai kriteria (§3.4).
5. Hapus bank probe. Jangan pernah probe di bank produksi.

### Fase 1 — penulis (write-only)

Paket baru `memclient/` (HTTP client tipis, `net/http` + `encoding/zip`; tidak
perlu SDK). Pola transport bisa meniru `notify/http.go` (`NewGuardedClient`).

**Granularitas dokumen — satu dokumen per objek:**

| dokumen | isi | update |
| --- | --- | --- |
| `artex:finding:<id>` | satu finding | `replace` saat status berubah |
| `artex:intent:<id>` | satu intent terminal + hasilnya | `replace` |
| `artex:action:<id>` | satu aksi tool dengan output | `replace` |
| `artex:digest:<id>` | body digest hasil cold-digest | `replace` |
| `artex:lesson:<id>` | satu lesson RSI | `replace` |
| `artex:task:<id>:transcript` | transkrip mentah per ronde | `append` **hanya** di sini, dan hanya array |

**Teks fakta:** satu kalimat penuh yang berdiri sendiri, diikuti daftar field
di ekor. Contoh yang menang di uji A/B:

```
A high-severity SQL injection was confirmed on the POST /api/login endpoint of
shop.example.com: the id parameter is injectable and sqlmap extracted the
database user. Task 42, company 7, evidence request 8821, confirmed 2026-12-01,
host shop.example.com, endpoint POST /api/login, vulnclass sqli, severity high.
```

Bukan:

```
FINDING high sqli shop.example.com POST /api/login id param 8821
```

**Payload wajib per fakta:** `text` (kalimat), `fact_type`, `chunk_index`,
`context` (satu kalimat), `mentioned_at` = waktu kejadian, `entities` (dari
anchor node), `metadata` (semua string: `node`, `kind`, `host`, `vulnclass`,
`severity`, `evidence`, `task`, `company`), `tags` (`app:artex`,
`company:<id>`, `task:<id>`, `kind:<...>`, `host:<asset>`), `observation_scopes:
[["app:artex"]]`, `causal_relations` (dari edge `derives_from`/`proves`).

**Pre-split:** tiap item < 2.600 char ter-escape. Satu dokumen boleh >1 chunk;
isi `chunks[].chunk_index` dan rujuk dari `facts[].chunk_index`.

**Redaksi:** jalankan redaksi kredensial di Go sebelum menyusun ZIP.

**Pengiriman:** kumpulkan ke ZIP per batch (≤ 200 dokumen; 27 detik untuk 200),
kirim `mode=merge&document_conflict=replace`, poll operasi sampai `completed`.
Retry idempoten karena `replace` tidak menggandakan.

**Titik pemicu di ARTEX:** setelah `addFinding`, setelah intent mencapai state
terminal, setelah `agent/tools_action.go:35` menulis action, setelah digest
dibuat (`agent/compaction.go`), setelah ekstraksi lesson.

Fase 1 tidak mengubah perilaku agent sama sekali — hanya menulis.

### Fase 2 — pembaca

**Tool native `recall_memory` di `ToolSet`**, bukan MCP.

Alasan menolak MCP: endpoint `/mcp` (Streamable HTTP, `mcp-session-id`) memang
tersedia dan mengekspos 50+ tool, tapi termasuk `delete_bank` dan `update_bank`.
Tidak ada mekanisme membatasi per-agent selain allowlist manual, dan satu
kesalahan tool call bisa menghapus bank.

Bentuk panggilan:

```json
{
  "query": "<pertanyaan bahasa alami>",
  "budget": "low",
  "tags": ["app:artex", "company:7"],
  "tags_match": "all_strict",
  "min_scores": {"reranker": 0.45},
  "max_tokens": 800,
  "types": ["world", "experience"],
  "include": {"chunks": {"max_tokens": 600}}
}
```

Aturan implementasi:

- Scope tag mengikuti konteks: task dengan `company` → `company:<id>`; task
  tanpa company → `app:artex` saja.
- Hasil dipotong ke ~8 entri, tiap entri membawa `document_id` + `chunk_id`
  supaya agent bisa `expand_digest`/`read` node aslinya.
- Hasil masuk sebagai data ter-envelope nonce yang sama dengan derived field lain
  (`agent/data_envelope.go`) — **bukan** sebagai instruksi. Teks dokumen berasal
  dari target dan bisa mengandung prompt injection.
- Kalau `results` kosong, jangan retry dengan ambang lebih rendah secara
  otomatis; kosong adalah jawaban yang sah (abstain bekerja).
- Jangan panggil `reflect`.

### Fase 3 — matikan jalur lama (sudah dijalankan)

`relatedTaskOverviews` (`agent/tools.go`) sudah **digantikan** oleh bank, bukan
dihapus: `graph_overview` mengisi `prior_work` dari recall bank ketika pembaca
aktif, dan jatuh kembali ke `related_tasks` hanya ketika bank tidak terpasang
atau pembaca dimatikan (§8.2). Dengan begitu mematikan side channel tidak pernah
mencabut memori sebuah task.

`graph_overview` tetap ada: itu state hidup, bukan memori. Jangan disentuh di
fase 1–2.

### 8.2 Fase 3: bagaimana bank menggantikan `relatedTaskOverviews`

Berkas: `agent/memory_prior.go`, satu titik sambung di `graphOverviewData`.

| aspek | jalur lama (`related_tasks`) | jalur baru (`prior_work`) |
| --- | --- | --- |
| jangkauan | hanya source task langsung, satu level | setiap task yang pernah menulis tentang host/company itu |
| pemilihan | semua sumber, dipotong budget 48k rune | 10 entri teratas menurut makna, ambang reranker |
| biaya prompt | besar dan tetap | `max_tokens` 1200 |
| cakupan tag | n/a | `app:artex` + `host:<host>` dengan `tags_match=all_strict` |
| saat bank mati | — | jatuh kembali ke `related_tasks` |

Dua keputusan yang diuji langsung:

- **Scope host, bukan company.** Semua task di produksi punya `company_id` NULL,
  sehingga scope company merosot menjadi seluruh bank dan prompt terisi host yang
  tidak berhubungan. Tanpa host, recall dilewati dan jalur lama yang dipakai.
- **Cache 2 menit per task.** `graph_overview` dipanggil di awal setiap ronde
  perencanaan; recall adalah round trip jaringan plus rerank. Cache dipangkas saat
  run task berakhir (`ForgetTaskPriorWork`) agar id task yang dipakai ulang tidak
  mewarisi jawaban basi.

Hanya fakta yang ditulis ke bank, bukan setiap node: `record_fact` (termasuk
konklusi negatif), finding, action, hint, intent terminal, digest, lesson.
Node intent yang masih berjalan adalah state hidup dan sudah ada di
`graph_overview`, jadi tidak diduplikasi ke bank.

### 8.1 Peta implementasi

| bagian | berkas |
| --- | --- |
| transport + ZIP + redaksi | `memclient/client.go`, `memclient/document.go`, `memclient/redact.go` |
| penyusun fakta & antrean tulis | `agent/memory.go` |
| tool `recall_memory` | `agent/tools_memory.go` |
| pemasangan backend & scope per task | `server/memory_bank.go` |
| gerbang fase 0 | `cmd/artex-memory-check/main.go` |
| flag lingkungan | `.env.example`, `docker-compose.yml`, `cmd/artex/main.go` |
| uji invarian tulis | `agent/memory_test.go` |

Titik pemicu yang terpasang, sesuai daftar di fase 1: `report_finding` →
`memoryRecordFinding`, action tool → `memoryRecordAction`, hint → `memoryRecordHint`,
intent terminal → `NoteIntentTerminal` (`server/engine.go`), digest →
`NoteDigest` (`agent/compaction.go`), lesson → `NoteLesson` (`server/manager.go`).
Scope diisi per task lewat `SetMemoryScope` pada worker, planner, dan compactor.

Dua hal yang berbeda dari rencana awal, keduanya karena diuji langsung:

- `PUT /banks/<id>` menerima objek datar tetapi **mengabaikan** `retain_extraction_mode`
  dan flag lain secara diam-diam (200, tanpa efek). Konfigurasi bank harus lewat
  `PATCH /config` dengan `{"updates":{...}}`. `memclient.EnsureBank` melakukan
  keduanya.
- `DocumentSummary.TextLength` bernilai 0 untuk dokumen yang baru diimpor, jadi
  gerbang fase 0 memakai `OriginalText` sebagai cadangan agar pemeriksaan
  "teks utuh" tidak lolos secara palsu.
- Tag `host:` ditulis dan dibaca dalam huruf kecil. Penulis semula memakai host
  apa adanya sementara pembaca menormalkannya, sehingga dokumen untuk host
  berhuruf besar tidak akan pernah cocok dengan filter recall-nya sendiri.

---

## 9. Risiko dan mitigasi

| risiko | bukti | mitigasi |
| --- | --- | --- |
| `append` memburuk kuadratik | 2,5 s → 12 s per append | satu dokumen per objek, `replace` |
| `append` merusak JSON | array + teks → `Extra data` | hanya append array; idealnya tidak sama sekali |
| bank tumbuh tanpa batas | tidak ada retensi di bank; ARTEX tidak menghapus dokumen saat task dihapus | `artex-memory-check -prune` (lihat bawah) |
| kredensial bocor ke bank | AWS secret key lolos redaksi | redaksi di Go sebelum ZIP; bank hanya di tailnet |
| impor tanpa `facts` = dokumen hantu | `memory_unit_count: 0`, tak pernah muncul di recall | gate fase 0 butir "fakta masuk" |
| embedding mati → impor gagal | embedding lewat 100.114.80.3:8100 | retry + antrean; opsi provider `onnx` lokal |
| recall memakan budget token | `max_tokens` default besar | cap 800 + 8 entri + ambang 0.45 |
| dokumen terpotong di tengah kalimat | hard-slice 2.999/3.000/1.001 | pre-split < 2.600 ter-escape |
| salah atribusi antar-task | `tags_match: "any"` ikut baris tanpa tag | selalu `all_strict` atau `tag_groups` |
| bank bercampur dengan Hermes | satu instance, tanpa auth | nama bank khusus, akses tailnet, uji isolasi fase 0 |
| `reflect`/mental model tak sengaja dipakai | 34 s, LLM | jangan ekspos; allowlist kalau lewat MCP |
| hapus balapan dengan async | dokumen muncul setelah dihapus | hapus hanya setelah operasi `completed` |
| `pending_consolidation` naik terus | 219 dan tidak turun | abaikan; itu kosmetik (§3.4) |

---

## 10. Metrik dan rollback

Metrik yang sudah ada di ARTEX (`GET /api/tasks/{id}/outcome`, `rsi_lesson_usage`):

- token per finding terkonfirmasi;
- tool call per finding terkonfirmasi;
- probe jalan buntu berulang (belum terhitung — perlu diinstrumentasi);
- rate false-positive/duplikat.

Bandingkan task dengan recall aktif vs `ARTEX_HINDSIGHT_RECALL=off` pada domain
yang sama. Dua angka pertama tidak boleh naik; kalau naik, recall lebih mahal
daripada nilainya.

Rollback: satu flag (`off`) mematikan pembaca, penulis berhenti mengirim, dan
`DELETE /v1/default/banks/artex` menghapus seluruh bank. Tidak ada state ARTEX
yang bergantung pada bank — graf eksplorasi tetap sumber kebenaran.

### Retensi

Bank tidak punya retensi sendiri, dan ARTEX tidak menghapus dokumen saat sebuah
task dihapus: yang ikut terhapus adalah graf eksplorasinya, bukan memorinya. Jadi
tanpa perawatan bank tumbuh monotonik, dan setiap recall membayarnya di latensi
rerank. Perawatan ada di alat yang sama dengan gate fase 0:

```
# lihat dulu, tanpa menghapus
artex-memory-check -bank artex -prune -dry-run

# jaga maksimum 5000 dokumen dan buang yang lebih tua dari 90 hari
artex-memory-check -bank artex -prune -max-docs 5000 -max-age 2160h
```

Dua aturan, keduanya konservatif: dokumen yang lebih tua dari `-max-age` dihapus
tanpa melihat jumlah, dan selama bank memegang lebih dari `-max-docs` dokumen
tertua yang pergi. Penghapusan per dokumen, jadi aman diulang setelah run yang
terputus, dan daftar selalu dibaca ulang (bukan offset yang dinaikkan) karena
menghapus menggeser halaman di bawah pemanggil. Timestamp yang tidak bisa dibaca
tidak dianggap bukti umur: dokumennya dipertahankan.

---

## 11. Yang secara eksplisit tidak dilakukan

- Tidak memakai `reflect`, mental model, page, atau knowledge bank.
- Tidak menyalakan observasi atau konsolidasi.
- Tidak menjadikan Hindsight sumber kebenaran: tidak ada keputusan ARTEX yang
  dibaca dari bank.
- Tidak mengubah `graph_overview` di fase 1–2; recall adalah tambahan.
- Tidak memakai `tags_match: "any"` untuk isolasi tenant/task.
- Tidak memakai `update_mode: "append"` untuk dokumen yang tumbuh.

---

## 12. Lampiran — endpoint yang dipakai

| keperluan | endpoint |
| --- | --- |
| buat/ubah bank | `PUT /v1/default/banks/<id>` |
| ubah sebagian config | `PATCH /v1/default/banks/<id>/config` `{"updates":{...}}` |
| baca config | `GET /v1/default/banks/<id>/config` |
| tulis sederhana | `POST /v1/default/banks/<id>/memories` |
| impor ZIP | `POST /v1/default/banks/<id>/transfer/import?mode=merge&document_conflict=replace` |
| ekspor ZIP | `POST /v1/default/banks/<id>/document-transfer/export` `{"document_ids":[...]}` |
| unduh hasil ekspor | `GET /v1/default/files/download/<storage_key>` |
| status operasi | `GET /v1/default/banks/<id>/operations/<op_id>` |
| recall | `POST /v1/default/banks/<id>/memories/recall` |
| daftar memori | `GET /v1/default/banks/<id>/memories/list?document_id=&limit=` |
| baca dokumen | `GET /v1/default/banks/<id>/documents/<id>` |
| baca chunk | `GET /v1/default/banks/<id>/documents/<id>/chunks` |
| daftar dokumen | `GET /v1/default/banks/<id>/documents?q=&tags=&time_field=&start_date=&limit=` |
| hapus dokumen | `DELETE /v1/default/banks/<id>/documents/<id>` |
| daftar tag | `GET /v1/default/banks/<id>/tags` |
| entitas | `GET /v1/default/banks/<id>/entities?limit=` |
| statistik | `GET /v1/default/banks/<id>/stats` |
| audit panggilan model | `GET /v1/default/banks/<id>/llm-requests?limit=` |
| hapus bank | `DELETE /v1/default/banks/<id>` |

Catatan bentuk yang tidak intuitif:

- `GET /v1/default/banks/<id>` → **Method Not Allowed**. Pakai `/config` atau
  daftar bank.
- Ekspor **tidak** ada di `/documents/<id>/export`; yang ada
  `/document-transfer/export` (butuh `document_ids`).
- `PUT /banks/<id>` menerima objek datar; `PATCH /config` butuh `updates`.
