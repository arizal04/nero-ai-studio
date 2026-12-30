# NERO AI Studio — Cloudflare Worker Router

Router pusat NERO AI Studio: antrean tugas atomik untuk sampai **10 akun Muse
pekerja** (`muse-1` sampai `muse-10`), mengikuti
[ARSITEKTUR.md](../ARSITEKTUR.md). Setiap akun Muse polling keluar ke Worker
ini untuk mengklaim tugas, mengirim heartbeat dan status limit, lalu
mengembalikan hasil. Worker tidak menyimpan kata sandi, cookie, OTP, atau sesi
login Muse.

**Kamu yang mendeploy Worker ini ke akun Cloudflare-mu sendiri.** Nero tidak
mendaftarkan akun atas namamu dan tidak memegang kredensial Cloudflare-mu.
Tier gratis Cloudflare cukup untuk skala ini.

## Isi folder

```text
worker/
├── src/index.js               # Worker: semua endpoint API
├── migrations/0001_init.sql   # skema D1: workers, limit_status, tasks, task_results, logs
├── wrangler.toml              # konfigurasi contoh, tanpa rahasia
├── scripts/buat-api-key.mjs   # membuat API key pekerja/admin + hash-nya
└── test/uji-lokal.mjs         # uji logika inti dengan mock D1 (node test/uji-lokal.mjs)
```

## Endpoint

Semua endpoint memakai HTTPS + JSON dan header `x-api-key`.

| Method | Path | Kunci | Fungsi |
|---|---|---|---|
| GET | `/health` | — | cek Worker hidup |
| POST | `/api/tasks` | admin | buat tugas (idempoten via `telegram_update_id` / `client_task_id`) |
| POST | `/api/tasks/claim` | pekerja | klaim atomik satu tugas menunggu |
| POST | `/api/tasks/{task_id}/result` | pekerja | kirim hasil (idempoten per `attempt_id`) |
| POST | `/api/workers/{worker_id}/heartbeat` | pekerja | perpanjang lease + laporan limit |
| POST | `/api/workers/{worker_id}/limit-status` | pekerja | laporan status limit saja |
| GET | `/api/dashboard` | admin | status 10 pekerja + hitungan tugas |
| POST | `/telegram/webhook` | — | **nonaktif secara bawaan** (lihat catatan di bawah) |

Aturan tugas: klaim atomik (satu tugas satu pekerja), lease 5 menit yang
diperpanjang heartbeat, lease kedaluwarsa mengembalikan tugas ke antrean
dengan backoff 1/5/15 menit, maksimum 3 percobaan lalu `menyerah`, hasil
terlambat dari pekerja lama ditolak. API key satu pekerja tidak bisa dipakai
atas nama pekerja lain. D1 hanya menyimpan hash SHA-256 API key.

### Catatan router Telegram

Endpoint webhook disiapkan tetapi **nonaktif secara bawaan**
(`TELEGRAM_WEBHOOK_ENABLED = "false"`). Alasannya: bot Telegram yang aktif
sekarang masih polling dari akun Muse; webhook dengan token yang sama akan
membuat keduanya berebut update. Aktifkan hanya pada tahap 4 arsitektur,
setelah polling lama dimatikan. Token bot, bila kelak dipakai, hanya sebagai
secret Worker (`wrangler secret put TELEGRAM_BOT_TOKEN`), tidak pernah di repo.

## Deploy

Butuh Node.js di laptop, atau terminal di ponsel (mis. Termux) dengan Node.js.
Semua perintah dijalankan dari folder `worker/` ini.

### 1. Masuk Cloudflare dan buat D1

```bash
npx wrangler login
npx wrangler d1 create nero-ai-studio
```

Perintah kedua menampilkan `database_id`. Salin ke `wrangler.toml` menggantikan
`GANTI_DENGAN_DATABASE_ID_DARI_WRANGLER_D1_CREATE`.

### 2. Jalankan migrasi skema

```bash
npx wrangler d1 migrations apply nero-ai-studio --remote
```

### 3. Buat API key admin dan atur hash-nya sebagai secret

```bash
node scripts/buat-api-key.mjs admin
npx wrangler secret put ADMIN_API_KEY_HASH
```

Skrip menampilkan API key admin sekali (simpan di password manager) dan
hash-nya. Tempel **hash** saat `wrangler secret put` memintanya. API key asli
tidak pernah masuk repo atau server.

### 4. Deploy Worker

```bash
npx wrangler deploy
```

Catat URL hasilnya, misalnya `https://nero-ai-studio-router.<subdomain>.workers.dev`.
URL HTTPS inilah yang nanti didaftarkan sebagai host custom connector pada
tiap akun Muse pekerja.

### 5. Buat API key tiap pekerja

Untuk setiap akun (`muse-1` sampai `muse-10`):

```bash
node scripts/buat-api-key.mjs muse-1
```

Skrip menampilkan API key sekali dan perintah `wrangler d1 execute` siap salin
untuk memasukkan pekerja beserta hash kuncinya ke D1. Jalankan perintah itu,
lalu simpan API key asli di penyimpanan aman Muse pada akun pekerja tersebut
(bukan di file workspace, bukan di chat). Menjalankan skrip lagi untuk pekerja
yang sama mengganti kuncinya; kunci lama langsung tidak berlaku.

## Menguji endpoint dengan curl

Ganti `URL_WORKER`, `KUNCI_ADMIN`, dan `KUNCI_MUSE_1` dengan milikmu.

```bash
# Cek hidup
curl https://URL_WORKER/health

# Buat tugas dummy (admin)
curl -X POST https://URL_WORKER/api/tasks \
  -H "x-api-key: KUNCI_ADMIN" -H "content-type: application/json" \
  -d '{"type":"chat","title":"Tugas uji pertama","payload":{"pesan":"halo"}}'

# Klaim sebagai muse-1
curl -X POST https://URL_WORKER/api/tasks/claim \
  -H "x-api-key: KUNCI_MUSE_1" -H "content-type: application/json" \
  -d '{"worker_id":"muse-1","limit_percent_used":72,"limit_reset_at":"2027-01-05T01:12:00Z"}'

# Kirim hasil (task_id dan attempt_id dari respons klaim)
curl -X POST https://URL_WORKER/api/tasks/TASK_ID/result \
  -H "x-api-key: KUNCI_MUSE_1" -H "content-type: application/json" \
  -d '{"worker_id":"muse-1","attempt_id":"ATTEMPT_ID","status":"sukses","result":{"summary":"beres"},"limit_percent_used":75}'

# Dashboard status 10 pekerja (admin)
curl https://URL_WORKER/api/dashboard -H "x-api-key: KUNCI_ADMIN"
```

## Uji lokal tanpa Cloudflare

```bash
node test/uji-lokal.mjs
```

Uji ini menjalankan handler Worker asli dengan mock D1 di memori: buat tugas,
idempotensi, isolasi kunci pekerja, klaim atomik, heartbeat, hasil ganda,
retry menyerah, lease kedaluwarsa dialihkan, dashboard 10 pekerja, dan webhook
nonaktif.

## Langkah berikutnya setelah deploy

1. Daftarkan custom connector NERO AI Studio pada satu akun Muse pekerja
   dengan host URL Worker dan API key pekerja itu (header `x-api-key`).
2. Buat scheduled task polling pada akun tersebut untuk klaim–kerjakan–hasil.
3. Ulangi untuk akun lain sampai 10 pekerja.
4. Router Telegram (tahap 4) hanya setelah polling Telegram lama dimatikan.

Batasan jujur dari arsitektur tetap berlaku: sistem ini polling, bukan
real-time; persentase limit bergantung laporan tiap akun; daftar region video
generator belum terverifikasi sehingga `recommended_regions` kosong.
