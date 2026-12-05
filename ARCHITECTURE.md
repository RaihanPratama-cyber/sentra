# Arsitektur Sentra — Desain Siap Eksekusi (1 Des 2026)

Dokumen ini adalah cetak biru. Semua yang tertulis di sini adalah
**rencana** — implementasinya ditulis selama sprint 1–7 Des, bukan
sebelumnya. Kalau ada konflik antara dokumen ini dan kode yang sudah ada
di `src/`, dokumen ini yang benar.

## 1. Gambaran sistem

```
                    ┌─────────────────────────────────────────────┐
                    │              Sentra (FastAPI)               │
                    │                                             │
  Alert mentah ──►  │  Intake ──► Enricher ──► Correlator        │
  (paste / API /   │     │            │             │             │
   file upload)    │     ▼            ▼             ▼             │
                    │  Responder ──► Reporter ──► Incident Store │
                    │     │                          │            │
                    │     └──── Agent Trace + Audit Log ──────────┘
                    │                                             │
                    │  Lapisan deterministik (selalu jalan)       │
                    │  Lapisan LLM (opsional, dengan fallback)    │
                    └─────────────────────────────────────────────┘
                              │                    │
                    SQLite (insiden,      LLM API (1 provider,
                    trace, cache)         model murah, JSON mode)
```

**Stack (semua library yang sudah ada, bukan kode inti):** Python 3.12,
FastAPI + Uvicorn, Pydantic v2, httpx, SQLite (stdlib `sqlite3`),
Jinja2 + vanilla JS untuk UI (tanpa build step — satu file HTML + satu
file JS supaya deploy 5 menit), pytest/unittest untuk tes.
**Deploy:** satu container di Render Free (atau Fly.io) + SQLite file.
**LLM:** satu provider saja, model termurah dengan JSON mode
(diputuskan hari 1 — lihat §5; kandidat: Gemini Flash via API gratis
atau GPT-4o-mini; JANGAN pakai dua provider sekaligus, itu buang waktu).

## 2. Skema data (kontrak — lihat `src/sentra/schemas.py`)

- `RawAlert` — sumber, timestamp, teks mentah, metadata opsional.
- `Alert` — hasil normalisasi: id, severity mentah, IOC terekstrak
  (domain, IPv4, URL, hash, email, nomor telepon), teks bersih.
- `Enrichment` — per IOC: reputasi (blocklist lokal / skor),
  sumber, waktu cek, dari cache atau live.
- `Incident` — sekelompok alert yang berkorelasi: id, skor risiko
  0–100, severity akhir, daftar alert, IOC bersama, ringkasan,
  langkah containment, confidence per langkah.
- `TraceStep` — satu langkah satu agent: agent, input ringkas, output
  ringkas, bukti (IOC / aturan yang cocok), confidence 0–1, durasi ms,
  status (ok / fallback / error).
- `TriageResult` — hasil akhir satu pemrosesan: incident(s) + trace
  lengkap + waktu total.

Aturan skema: **semua keluaran agent (termasuk LLM) harus lolos
validasi Pydantic.** Keluaran LLM yang tidak valid → retry 1x → fallback
template deterministik. Tidak ada jalan pintas.

## 3. Lima agent (kontrak — lihat `src/sentra/agents.py`)

| Agent | Input → Output | Deterministik | LLM |
|---|---|---|---|
| **IntakeAgent** | `RawAlert` → `Alert` | Normalisasi, dedup (hash teks), ekstraksi IOC via regex, severity awal dari kata kunci | Tidak |
| **EnricherAgent** | `Alert` → `Enrichment` | Blocklist lokal (domain/IP/hash contoh), cache SQLite 24 jam | Tidak (v1); opsional di hari 6 |
| **CorrelatorAgent** | `Alert` + riwayat → `Incident` (draf) | Graph: alert berbagi ≥1 IOC dalam jendela 24 jam = satu insiden; skor korelasi = IOC bersama / total IOC | Tidak |
| **ResponderAgent** | `Incident` draf → skor + langkah | Skor = bobot (severity, IOC jahat, jumlah alert, keragaman sumber) — rumus eksplisit, teruji | Ya: penjelasan risiko 2–3 kalimat + validasi langkah |
| **ReporterAgent** | `Incident` → laporan | Template ringkasan + tabel bukti | Ya: ringkasan naratif singkat |

**Kontrak agent (ABC):** setiap agent punya `name`, `run(input) ->
AgentResult` (synchronous, pure function atas data — tanpa I/O
langsung kecuali lewat tool yang di-inject), dan `describe()` untuk
dokumentasi trace. Tool (HTTP client, DB) di-inject lewat constructor
— agent tidak pernah membuat koneksi sendiri. Ini yang membuat agent
bisa diuji tanpa jaringan.

## 4. Orchestrator (kontrak — lihat `src/sentra/orchestrator.py`)

State machine eksplisit, satu arah, tanpa lompatan:

```
RECEIVED → NORMALIZED → ENRICHED → CORRELATED → SCORED → REPORTED → DONE
   │           │            │            │           │           │
   └───── FAILED (di langkah mana pun → simpan trace + error, lanjutkan alert berikut)
```

- `Orchestrator.run(raw_alert)` mengeksekusi kelima agent berurutan,
  mencatat `TraceStep` tiap langkah (termasuk durasi + status).
- **Kegagalan satu agent tidak mematikan pipeline:** langkah yang gagal
  dicatat sebagai `fallback` (pakai hasil deterministik) atau `error`
  (langkah dilewati, insiden tetap dibuat dari data yang ada).
- **Timeout per langkah LLM:** 20 detik; lewat dari itu → fallback.
- **Idempotensi:** alert yang sama (hash teks) tidak diproses dua kali.

## 5. Keputusan yang harus dibuat hari 1 (dan tidak boleh ditunda)

1. **Provider LLM:** satu saja. Rekomendasi awal: **Gemini Flash**
   (API gratis tier, JSON mode, cukup cepat) — fallback: GPT-4o-mini.
   Kriteria: JSON mode + murah + tidak butuh kartu kredit. Kalau
   keduanya butuh kartu kredit, pakai **mode deterministik penuh** dan
   jadikan LLM opsional (sistem tetap lengkap tanpa LLM — ini justru
   memperkuat cerita "deterministic-first").
2. **Deploy:** Render Free (paling mudah, deploy dari GitHub otomatis)
   — alternatif Fly.io. Putuskan hari 1, jangan ganti di tengah sprint.
3. **Batas scope v1 (beku hari 1):** input = paste teks + upload file
   (.txt/.json/.csv) + API POST. TIDAK ada: integrasi SIEM asli,
   streaming real-time, multi-user/auth, dashboard grafik berat.
   Semua yang tidak ada di daftar ini adalah "nanti", bukan "sprint".

## 6. Keamanan & kejujuran demo

- **Data demo 100% sintetis.** Generator alert sintetis (`scripts/`
  — ditulis saat sprint) membuat alert dari pola serangan umum +
  variasi acak. Tidak ada data serangan asli, tidak ada data pribadi.
- **Tidak ada klaim palsu.** Video dan README tidak boleh mengklaim
  "terdeteksi serangan nyata" atau skor akurasi dari data yang tidak
  ada. Semua angka di demo berasal dari pengujian yang benar-benar
  dijalankan (tes + evaluasi atas data sintetis, dilabeli sebagai
  sintetis).
- **Tidak ada pemindaian / serangan aktif.** Sentra hanya membaca alert
  yang diberikan pengguna — tidak pernah memindai atau menyerang
  sistem lain. Tulis ini eksplisit di README repo saat sprint.

## 7. Struktur repo saat sprint (target akhir)

```
sentra/
├── src/sentra/
│   ├── __init__.py
│   ├── schemas.py        # Pydantic models (kerangka sudah ada)
│   ├── agents.py         # 5 agent (implementasi saat sprint)
│   ├── orchestrator.py   # State machine (implementasi saat sprint)
│   ├── enrichment.py     # Blocklist + cache (sprint)
│   ├── generator.py      # Generator alert sintetis (sprint)
│   ├── store.py          # SQLite store (sprint)
│   ├── llm.py            # Client LLM + validasi + fallback (sprint)
│   └── app.py            # FastAPI: routes + UI (sprint)
├── static/               # index.html + app.js (sprint)
├── tests/                # target ≥ 40 tes
├── scripts/demo_seed.py  # Seed 5 insiden demo (sprint)
├── Dockerfile
├── requirements.txt
├── README.md             # Ditulis ulang saat sprint (arsitektur + cara jalan)
└── LICENSE (MIT)
```

## 8. Risiko teknis & mitigasi

| Risiko | Mitigasi |
|---|---|
| API LLM lambat / gagal saat demo | Fallback deterministik selalu aktif; demo direkam dengan mode yang sama seperti yang dinilai (jangan demo dengan mock lalu submit yang berbeda) |
| Deploy gratis tidur (cold start) | Render free tidur setelah idle — video direkam setelah warm-up; tulis di README bahwa cold start ~30–60 dtk |
| Scope membengkak | Scope beku hari 1; setiap ide baru masuk daftar "nanti" |
| Skor korelasi buruk di data sintetis | Evaluasi hari 5 atas 100 alert sintetis berlabel; sesuaikan bobot, bukan arsitektur |
