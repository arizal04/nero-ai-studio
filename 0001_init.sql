-- NERO AI Studio — skema D1 awal
-- Kapasitas 10 akun pekerja (muse-1 sampai muse-10).
-- API key pekerja hanya disimpan sebagai hash SHA-256, bukan kunci asli.
-- Tidak ada kata sandi, cookie, OTP, atau sesi login Muse di skema ini.

CREATE TABLE IF NOT EXISTS workers (
  id TEXT PRIMARY KEY,              -- muse-1 ... muse-10
  display_name TEXT NOT NULL,       -- nama tampil di dashboard
  avatar_url TEXT,                  -- avatar Muse akun tersebut
  api_key_hash TEXT NOT NULL,       -- hash SHA-256 API key pekerja
  capabilities TEXT NOT NULL DEFAULT '["chat"]', -- JSON: ["chat","video","research"]
  enabled INTEGER NOT NULL DEFAULT 1,
  last_seen_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS limit_status (
  worker_id TEXT PRIMARY KEY REFERENCES workers(id),
  percent_used REAL,                -- 0..100, null jika belum diketahui
  percent_remaining REAL,           -- 100 - percent_used
  video_limit_remaining INTEGER,    -- sisa generasi video bila diketahui
  exhausted INTEGER NOT NULL DEFAULT 0,
  reset_at TEXT,                    -- waktu reset ISO-8601 UTC
  region TEXT,                      -- region yang dilaporkan/dipakai
  vpn_active INTEGER,               -- 1 aktif, 0 tidak, null tidak diketahui
  reported_at TEXT NOT NULL,
  source TEXT NOT NULL              -- "worker_report" | "manual" | "inferred"
);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  telegram_update_id INTEGER UNIQUE, -- idempotensi update Telegram
  telegram_chat_id TEXT,
  type TEXT NOT NULL,               -- chat | video | automation | approval
  title TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'menunggu',
    -- menunggu|diklaim|berjalan|selesai|gagal|butuh_persetujuan|menyerah
  priority INTEGER NOT NULL DEFAULT 0,
  preferred_worker_id TEXT,         -- pekerja pilihan rotasi, bila ada
  worker_id TEXT,                   -- pekerja yang sedang memegang tugas
  current_attempt_id TEXT,          -- percobaan aktif, untuk idempotensi hasil
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  available_at TEXT,                -- tugas baru boleh diklaim setelah waktu ini (backoff)
  claimed_at TEXT,
  lease_expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tasks_claim
  ON tasks (status, available_at, priority DESC, created_at ASC);

CREATE TABLE IF NOT EXISTS task_results (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id),
  worker_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  status TEXT NOT NULL,             -- sukses | gagal | butuh_persetujuan
  result_json TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(task_id, attempt_id)       -- hasil ganda percobaan yang sama ditolak
);

CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT,
  worker_id TEXT,
  event TEXT NOT NULL,
  detail_json TEXT,                 -- jangan pernah mencatat API key/token di sini
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_task ON logs (task_id, created_at);
