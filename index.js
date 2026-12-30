// NERO AI Studio — Cloudflare Worker router
// Satu router pusat: antrean tugas atomik untuk sampai 10 akun Muse pekerja.
// Pekerja polling keluar ke Worker ini; Worker tidak menyimpan sesi login Muse.
//
// Autentikasi: header x-api-key per pekerja. D1 hanya menyimpan hash SHA-256
// API key, bukan kunci asli. Endpoint admin (buat tugas, daftar dashboard
// lengkap) memakai x-api-key admin yang hash-nya disimpan sebagai secret
// ADMIN_API_KEY_HASH. Token bot Telegram, bila kelak dipakai, hanya sebagai
// secret Worker (TELEGRAM_BOT_TOKEN) dan tidak pernah ditulis di repo.
//
// Router Telegram: endpoint webhook /telegram/webhook disiapkan tetapi
// NONAKTIF secara bawaan (variabel TELEGRAM_WEBHOOK_ENABLED="false").
// Alasan: konektor Telegram yang aktif sekarang masih polling dari akun Muse;
// mengaktifkan webhook dengan token yang sama akan membuat keduanya berebut
// update. Aktifkan hanya setelah polling lama dimatikan (tahap 4 arsitektur).

const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_LEASE_SECONDS = 300;
const RETRY_BACKOFF_SECONDS = [60, 300, 900];
const MAX_WORKERS = 10;

function nowIso() {
  return new Date().toISOString();
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function errorResponse(message, status = 400) {
  return jsonResponse({ error: message }, status);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// Perbandingan konstan-waktu untuk hash hex sama panjang.
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function readJsonBody(request) {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    throw new Error("payload_too_large");
  }
  if (!text) return {};
  return JSON.parse(text);
}

async function logEvent(db, taskId, workerId, event, detail) {
  await db
    .prepare(
      "INSERT INTO logs (task_id, worker_id, event, detail_json, created_at) VALUES (?, ?, ?, ?, ?)"
    )
    .bind(taskId, workerId, event, detail ? JSON.stringify(detail) : null, nowIso())
    .run();
}

// Autentikasi pekerja: x-api-key harus cocok dengan hash pekerja yang diminta.
// Mengembalikan baris worker atau null. API key muse-1 tidak bisa dipakai
// untuk muse-2 (isolasi pekerja).
async function authenticateWorker(db, request, workerId) {
  const apiKey = request.headers.get("x-api-key");
  if (!apiKey || !workerId) return null;
  const worker = await db
    .prepare("SELECT * FROM workers WHERE id = ? AND enabled = 1")
    .bind(workerId)
    .first();
  if (!worker) return null;
  const hash = await sha256Hex(apiKey);
  if (!timingSafeEqual(hash, worker.api_key_hash)) return null;
  return worker;
}

async function authenticateAdmin(env, request) {
  const apiKey = request.headers.get("x-api-key");
  if (!apiKey || !env.ADMIN_API_KEY_HASH) return false;
  const hash = await sha256Hex(apiKey);
  return timingSafeEqual(hash, env.ADMIN_API_KEY_HASH);
}

async function touchWorker(db, workerId) {
  const ts = nowIso();
  await db
    .prepare("UPDATE workers SET last_seen_at = ?, updated_at = ? WHERE id = ?")
    .bind(ts, ts, workerId)
    .run();
}

// Perbarui status limit bila laporan menyertakannya. Tidak mengarang angka:
// field yang tidak dilaporkan mempertahankan nilai lama.
async function upsertLimitStatus(db, workerId, report, source) {
  const existing = await db
    .prepare("SELECT * FROM limit_status WHERE worker_id = ?")
    .bind(workerId)
    .first();
  const percentUsed =
    report.percent_used !== undefined && report.percent_used !== null
      ? Number(report.percent_used)
      : existing?.percent_used ?? null;
  const percentRemaining =
    percentUsed === null ? null : Math.max(0, Math.min(100, 100 - percentUsed));
  const exhausted =
    report.exhausted !== undefined && report.exhausted !== null
      ? report.exhausted
        ? 1
        : 0
      : percentRemaining !== null && percentRemaining <= 0
        ? 1
        : existing?.exhausted ?? 0;
  await db
    .prepare(
      `INSERT INTO limit_status
         (worker_id, percent_used, percent_remaining, video_limit_remaining,
          exhausted, reset_at, region, vpn_active, reported_at, source)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(worker_id) DO UPDATE SET
         percent_used = excluded.percent_used,
         percent_remaining = excluded.percent_remaining,
         video_limit_remaining = excluded.video_limit_remaining,
         exhausted = excluded.exhausted,
         reset_at = excluded.reset_at,
         region = excluded.region,
         vpn_active = excluded.vpn_active,
         reported_at = excluded.reported_at,
         source = excluded.source`
    )
    .bind(
      workerId,
      percentUsed,
      percentRemaining,
      report.video_limit_remaining ?? existing?.video_limit_remaining ?? null,
      exhausted,
      report.reset_at ?? existing?.reset_at ?? null,
      report.region ?? existing?.region ?? null,
      report.vpn_active === undefined || report.vpn_active === null
        ? existing?.vpn_active ?? null
        : report.vpn_active
          ? 1
          : 0,
      nowIso(),
      source
    )
    .run();
}

// Kembalikan tugas yang lease-nya kedaluwarsa ke antrean, atau tandai
// menyerah bila percobaan habis. Dipanggil di awal klaim dan daftar status.
async function releaseExpiredTasks(db) {
  const ts = nowIso();
  const expired = await db
    .prepare(
      `SELECT id, attempt_count, max_attempts, worker_id FROM tasks
       WHERE status IN ('diklaim', 'berjalan')
         AND lease_expires_at IS NOT NULL AND lease_expires_at < ?`
    )
    .bind(ts)
    .all();
  for (const task of expired.results) {
    if (task.attempt_count >= task.max_attempts) {
      await db
        .prepare(
          `UPDATE tasks SET status = 'menyerah', worker_id = NULL,
             lease_expires_at = NULL, updated_at = ?
           WHERE id = ? AND status IN ('diklaim', 'berjalan')`
        )
        .bind(ts, task.id)
        .run();
      await logEvent(db, task.id, task.worker_id, "menyerah_lease_kedaluwarsa", null);
    } else {
      const backoff =
        RETRY_BACKOFF_SECONDS[
          Math.min(task.attempt_count, RETRY_BACKOFF_SECONDS.length - 1)
        ];
      const availableAt = new Date(Date.now() + backoff * 1000).toISOString();
      await db
        .prepare(
          `UPDATE tasks SET status = 'menunggu', worker_id = NULL,
             claimed_at = NULL, lease_expires_at = NULL,
             available_at = ?, updated_at = ?
           WHERE id = ? AND status IN ('diklaim', 'berjalan')`
        )
        .bind(availableAt, ts, task.id)
        .run();
      await logEvent(db, task.id, task.worker_id, "lease_kedaluwarsa_dialihkan", {
        available_at: availableAt,
      });
    }
  }
}

// POST /api/tasks — buat tugas (admin). Idempoten lewat telegram_update_id
// unik dan client_task_id opsional: pengiriman ulang mengembalikan tugas lama.
async function handleCreateTask(env, request) {
  if (!(await authenticateAdmin(env, request))) {
    return errorResponse("unauthorized", 401);
  }
  const body = await readJsonBody(request);
  if (!body.type || !body.title) {
    return errorResponse("type dan title wajib diisi");
  }
  const db = env.DB;
  if (body.telegram_update_id !== undefined && body.telegram_update_id !== null) {
    const existing = await db
      .prepare("SELECT id, status FROM tasks WHERE telegram_update_id = ?")
      .bind(body.telegram_update_id)
      .first();
    if (existing) {
      return jsonResponse({ task: existing, duplicate: true });
    }
  }
  const id = body.client_task_id || `task_${crypto.randomUUID()}`;
  const ts = nowIso();
  try {
    await db
      .prepare(
        `INSERT INTO tasks
           (id, telegram_update_id, telegram_chat_id, type, title, payload_json,
            status, priority, preferred_worker_id, attempt_count, max_attempts,
            available_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'menunggu', ?, ?, 0, ?, ?, ?, ?)`
      )
      .bind(
        id,
        body.telegram_update_id ?? null,
        body.telegram_chat_id ?? null,
        body.type,
        body.title,
        JSON.stringify(body.payload ?? {}),
        body.priority ?? 0,
        body.preferred_worker_id ?? null,
        body.max_attempts ?? 3,
        body.available_at ?? ts,
        ts,
        ts
      )
      .run();
  } catch (err) {
    // client_task_id sama dikirim ulang: kembalikan tugas yang sudah ada.
    const existing = await db
      .prepare("SELECT id, status FROM tasks WHERE id = ?")
      .bind(id)
      .first();
    if (existing) return jsonResponse({ task: existing, duplicate: true });
    throw err;
  }
  await logEvent(db, id, null, "tugas_dibuat", { type: body.type });
  return jsonResponse({ task: { id, status: "menunggu" } }, 201);
}

// POST /api/tasks/claim — klaim atomik satu tugas menunggu.
// Urutan: tugas yang diprioritaskan untuk pekerja ini dulu, lalu prioritas
// tertinggi, lalu paling lama menunggu. Tugas yang available_at-nya belum
// tiba (masa backoff retry) dilewati.
async function handleClaim(env, request) {
  const body = await readJsonBody(request);
  const workerId = body.worker_id;
  const worker = await authenticateWorker(env.DB, request, workerId);
  if (!worker) return errorResponse("unauthorized", 401);
  const db = env.DB;
  await touchWorker(db, workerId);
  if (body.limit_percent_used !== undefined || body.limit_reset_at) {
    await upsertLimitStatus(
      db,
      workerId,
      {
        percent_used: body.limit_percent_used,
        reset_at: body.limit_reset_at,
        region: body.region,
        vpn_active: body.vpn_active,
      },
      "worker_report"
    );
  }
  await releaseExpiredTasks(db);

  const ts = nowIso();
  const candidate = await db
    .prepare(
      `SELECT * FROM tasks
       WHERE status = 'menunggu'
         AND (available_at IS NULL OR available_at <= ?)
         AND (preferred_worker_id IS NULL OR preferred_worker_id = ?)
       ORDER BY (preferred_worker_id = ?) DESC, priority DESC, created_at ASC
       LIMIT 1`
    )
    .bind(ts, workerId, workerId)
    .first();
  if (!candidate) return jsonResponse({ task: null });

  const leaseSeconds = Number(env.LEASE_SECONDS || DEFAULT_LEASE_SECONDS);
  const leaseExpiresAt = new Date(Date.now() + leaseSeconds * 1000).toISOString();
  const attemptId = `attempt_${candidate.attempt_count + 1}_${crypto.randomUUID()}`;
  // Klaim atomik: hanya berhasil bila status masih 'menunggu'.
  const result = await db
    .prepare(
      `UPDATE tasks
       SET status = 'diklaim', worker_id = ?, attempt_count = attempt_count + 1,
           current_attempt_id = ?, claimed_at = ?, lease_expires_at = ?,
           updated_at = ?
       WHERE id = ? AND status = 'menunggu'`
    )
    .bind(workerId, attemptId, ts, leaseExpiresAt, ts, candidate.id)
    .run();
  if (!result.meta || result.meta.changes !== 1) {
    // Pekerja lain memenangkan tugas ini; beri tahu untuk polling lagi.
    return jsonResponse({ task: null, retry: true });
  }
  await logEvent(db, candidate.id, workerId, "tugas_diklaim", {
    attempt_id: attemptId,
  });
  return jsonResponse({
    task: {
      id: candidate.id,
      type: candidate.type,
      title: candidate.title,
      payload: JSON.parse(candidate.payload_json),
      attempt_id: attemptId,
      attempt_count: candidate.attempt_count + 1,
      lease_expires_at: leaseExpiresAt,
    },
  });
}

// POST /api/tasks/{task_id}/result — kirim hasil. Idempoten per
// (task_id, attempt_id): pengiriman ulang percobaan yang sama diabaikan.
// Hasil dari pekerja yang lease-nya sudah kedaluwarsa dan tugasnya diklaim
// ulang ditolak (409), kecuali belum ada hasil lain yang diterima.
async function handleResult(env, request, taskId) {
  const body = await readJsonBody(request);
  const workerId = body.worker_id;
  const worker = await authenticateWorker(env.DB, request, workerId);
  if (!worker) return errorResponse("unauthorized", 401);
  if (!body.attempt_id || !body.status) {
    return errorResponse("attempt_id dan status wajib diisi");
  }
  const db = env.DB;
  await touchWorker(db, workerId);

  const existing = await db
    .prepare("SELECT id FROM task_results WHERE task_id = ? AND attempt_id = ?")
    .bind(taskId, body.attempt_id)
    .first();
  if (existing) {
    return jsonResponse({ ok: true, duplicate: true });
  }

  const task = await db
    .prepare("SELECT * FROM tasks WHERE id = ?")
    .bind(taskId)
    .first();
  if (!task) return errorResponse("tugas tidak ditemukan", 404);
  if (task.status === "selesai") {
    return jsonResponse({ ok: true, duplicate: true });
  }
  if (task.worker_id !== workerId || task.current_attempt_id !== body.attempt_id) {
    return errorResponse(
      "percobaan tidak lagi memegang tugas ini (lease kedaluwarsa atau dialihkan)",
      409
    );
  }

  const ts = nowIso();
  await db
    .prepare(
      `INSERT INTO task_results
         (id, task_id, worker_id, attempt_id, status, result_json, error_message, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      `result_${crypto.randomUUID()}`,
      taskId,
      workerId,
      body.attempt_id,
      body.status,
      body.result ? JSON.stringify(body.result) : null,
      body.error_message ?? null,
      ts
    )
    .run();

  if (body.status === "sukses") {
    await db
      .prepare(
        `UPDATE tasks SET status = 'selesai', lease_expires_at = NULL,
           completed_at = ?, updated_at = ? WHERE id = ?`
      )
      .bind(ts, ts, taskId)
      .run();
  } else if (body.status === "butuh_persetujuan") {
    await db
      .prepare(
        `UPDATE tasks SET status = 'butuh_persetujuan', lease_expires_at = NULL,
           updated_at = ? WHERE id = ?`
      )
      .bind(ts, taskId)
      .run();
  } else {
    // gagal: retry terbatas dengan backoff, atau menyerah.
    if (task.attempt_count >= task.max_attempts) {
      await db
        .prepare(
          `UPDATE tasks SET status = 'menyerah', worker_id = NULL,
             lease_expires_at = NULL, updated_at = ? WHERE id = ?`
        )
        .bind(ts, taskId)
        .run();
    } else {
      const backoff =
        RETRY_BACKOFF_SECONDS[
          Math.min(task.attempt_count - 1, RETRY_BACKOFF_SECONDS.length - 1)
        ];
      const availableAt = new Date(Date.now() + backoff * 1000).toISOString();
      await db
        .prepare(
          `UPDATE tasks SET status = 'menunggu', worker_id = NULL,
             claimed_at = NULL, lease_expires_at = NULL,
             available_at = ?, updated_at = ? WHERE id = ?`
        )
        .bind(availableAt, ts, taskId)
        .run();
    }
  }

  if (body.limit_percent_used !== undefined || body.limit_reset_at) {
    await upsertLimitStatus(
      db,
      workerId,
      {
        percent_used: body.limit_percent_used,
        reset_at: body.limit_reset_at,
        region: body.region,
        vpn_active: body.vpn_active,
      },
      "worker_report"
    );
  }
  await logEvent(db, taskId, workerId, "hasil_diterima", { status: body.status });
  const updated = await db
    .prepare("SELECT status FROM tasks WHERE id = ?")
    .bind(taskId)
    .first();
  return jsonResponse({ ok: true, task_status: updated.status });
}

// POST /api/workers/{worker_id}/heartbeat — perpanjang lease + status limit.
async function handleHeartbeat(env, request, workerId) {
  const body = await readJsonBody(request);
  const worker = await authenticateWorker(env.DB, request, workerId);
  if (!worker) return errorResponse("unauthorized", 401);
  const db = env.DB;
  await touchWorker(db, workerId);
  let leaseExpiresAt = null;
  if (body.task_id) {
    const leaseSeconds = Number(env.LEASE_SECONDS || DEFAULT_LEASE_SECONDS);
    leaseExpiresAt = new Date(Date.now() + leaseSeconds * 1000).toISOString();
    const result = await db
      .prepare(
        `UPDATE tasks SET status = 'berjalan', lease_expires_at = ?, updated_at = ?
         WHERE id = ? AND worker_id = ? AND status IN ('diklaim', 'berjalan')`
      )
      .bind(leaseExpiresAt, nowIso(), body.task_id, workerId)
      .run();
    if (!result.meta || result.meta.changes !== 1) {
      return errorResponse("tugas tidak dipegang pekerja ini", 409);
    }
  }
  if (
    body.limit_percent_used !== undefined ||
    body.limit_reset_at ||
    body.region ||
    body.vpn_active !== undefined
  ) {
    await upsertLimitStatus(
      db,
      workerId,
      {
        percent_used: body.limit_percent_used,
        reset_at: body.limit_reset_at,
        region: body.region,
        vpn_active: body.vpn_active,
      },
      "worker_report"
    );
  }
  return jsonResponse({ ok: true, lease_expires_at: leaseExpiresAt });
}

// POST /api/workers/{worker_id}/limit-status — laporan status limit saja.
async function handleLimitStatus(env, request, workerId) {
  const body = await readJsonBody(request);
  const worker = await authenticateWorker(env.DB, request, workerId);
  if (!worker) return errorResponse("unauthorized", 401);
  await touchWorker(env.DB, workerId);
  await upsertLimitStatus(env.DB, workerId, body, "worker_report");
  return jsonResponse({ ok: true });
}

// GET /api/tasks/{task_id} — baca status dan hasil satu tugas (admin).
// Dipakai aplikasi Android untuk memantau jawaban chat pekerja.
// Hanya membaca; tidak mengubah perilaku endpoint lain.
async function handleGetTask(env, request, taskId) {
  if (!(await authenticateAdmin(env, request))) {
    return errorResponse("unauthorized", 401);
  }
  const db = env.DB;
  await releaseExpiredTasks(db);
  const task = await db
    .prepare(
      `SELECT id, type, title, status, preferred_worker_id, worker_id,
              attempt_count, max_attempts, created_at, updated_at, completed_at
       FROM tasks WHERE id = ?`
    )
    .bind(taskId)
    .first();
  if (!task) return errorResponse("tugas tidak ditemukan", 404);
  const row = await db
    .prepare(
      `SELECT worker_id, attempt_id, status, result_json, error_message, created_at
       FROM task_results WHERE task_id = ?
       ORDER BY created_at DESC LIMIT 1`
    )
    .bind(taskId)
    .first();
  let result = null;
  if (row) {
    let parsed = null;
    if (row.result_json) {
      try {
        parsed = JSON.parse(row.result_json);
      } catch {
        parsed = row.result_json;
      }
    }
    result = {
      worker_id: row.worker_id,
      attempt_id: row.attempt_id,
      status: row.status,
      result: parsed,
      error_message: row.error_message,
      created_at: row.created_at,
    };
  }
  return jsonResponse({ task, result });
}

// GET /api/dashboard — status sampai 10 pekerja untuk dashboard.
// Memerlukan API key admin agar status akun tidak terbuka untuk publik.
async function handleDashboard(env, request) {
  if (!(await authenticateAdmin(env, request))) {
    return errorResponse("unauthorized", 401);
  }
  const db = env.DB;
  await releaseExpiredTasks(db);
  const rows = await db
    .prepare(
      `SELECT w.id, w.display_name, w.avatar_url, w.enabled, w.last_seen_at,
              l.percent_used, l.percent_remaining, l.video_limit_remaining,
              l.exhausted, l.reset_at, l.region, l.vpn_active, l.reported_at,
              l.source
       FROM workers w
       LEFT JOIN limit_status l ON l.worker_id = w.id
       ORDER BY w.id ASC
       LIMIT ?`
    )
    .bind(MAX_WORKERS)
    .all();
  const onlineWindowMs = Number(env.ONLINE_WINDOW_SECONDS || 900) * 1000;
  const workers = rows.results.map((row) => ({
    id: row.id,
    display_name: row.display_name,
    avatar_url: row.avatar_url,
    enabled: row.enabled === 1,
    online:
      row.last_seen_at !== null &&
      Date.now() - Date.parse(row.last_seen_at) < onlineWindowMs,
    last_seen_at: row.last_seen_at,
    percent_used: row.percent_used,
    percent_remaining: row.percent_remaining,
    video_limit_remaining: row.video_limit_remaining,
    exhausted: row.exhausted === 1,
    reset_at: row.reset_at,
    region: row.region,
    vpn_active: row.vpn_active === null ? null : row.vpn_active === 1,
    reported_at: row.reported_at,
    source: row.source,
  }));
  const counts = await db
    .prepare("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")
    .all();
  const taskCounts = {};
  for (const row of counts.results) taskCounts[row.status] = row.n;
  return jsonResponse({
    workers,
    task_counts: taskCounts,
    // Daftar region belum terverifikasi; jangan tampilkan sebagai saran resmi
    // sebelum pengguna memverifikasinya (keputusan terbuka di arsitektur).
    recommended_regions: [],
    regions_verified: false,
    updated_at: nowIso(),
  });
}

// POST /telegram/webhook — NONAKTIF secara bawaan. Lihat catatan di atas.
async function handleTelegramWebhook(env, request) {
  if (env.TELEGRAM_WEBHOOK_ENABLED !== "true") {
    return errorResponse("webhook Telegram nonaktif", 404);
  }
  // Tahap 4 arsitektur: verifikasi secret token webhook, simpan update_id
  // unik, buat tugas, dan balas lewat Bot API dengan TELEGRAM_BOT_TOKEN
  // (secret Worker). Sengaja belum diimplementasikan agar tidak berebut
  // update dengan polling Telegram yang masih aktif.
  return errorResponse("webhook Telegram belum diimplementasikan", 501);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (request.method === "GET" && path === "/health") {
        return jsonResponse({ ok: true, service: "nero-ai-studio-router" });
      }
      if (request.method === "POST" && path === "/api/tasks") {
        return await handleCreateTask(env, request);
      }
      if (request.method === "POST" && path === "/api/tasks/claim") {
        return await handleClaim(env, request);
      }
      const getTaskMatch = path.match(/^\/api\/tasks\/([^/]+)$/);
      if (request.method === "GET" && getTaskMatch) {
        return await handleGetTask(
          env,
          request,
          decodeURIComponent(getTaskMatch[1])
        );
      }
      const resultMatch = path.match(/^\/api\/tasks\/([^/]+)\/result$/);
      if (request.method === "POST" && resultMatch) {
        return await handleResult(env, request, decodeURIComponent(resultMatch[1]));
      }
      const heartbeatMatch = path.match(/^\/api\/workers\/([^/]+)\/heartbeat$/);
      if (request.method === "POST" && heartbeatMatch) {
        return await handleHeartbeat(
          env,
          request,
          decodeURIComponent(heartbeatMatch[1])
        );
      }
      const limitMatch = path.match(/^\/api\/workers\/([^/]+)\/limit-status$/);
      if (request.method === "POST" && limitMatch) {
        return await handleLimitStatus(
          env,
          request,
          decodeURIComponent(limitMatch[1])
        );
      }
      if (request.method === "GET" && path === "/api/dashboard") {
        return await handleDashboard(env, request);
      }
      if (request.method === "POST" && path === "/telegram/webhook") {
        return await handleTelegramWebhook(env, request);
      }
      return errorResponse("tidak ditemukan", 404);
    } catch (err) {
      if (err.message === "payload_too_large") {
        return errorResponse("payload terlalu besar", 413);
      }
      if (err instanceof SyntaxError) {
        return errorResponse("JSON tidak valid", 400);
      }
      return errorResponse("kesalahan internal", 500);
    }
  },
};
