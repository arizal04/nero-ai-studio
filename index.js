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
const MAX_DISCUSSION_ROUNDS = 30;
const LOW_LIMIT_PERCENT = 10;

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


// ---------- Diskusi grup multi-agen (adopsi rancangan Momo) ----------
// Resepsionis utama tetap sumber kebenaran anggota, kunci, status, limit,
// dan antrean. Tabel diskusi hanya menambah ruang grup: topik, pesan,
// giliran bicara, kesimpulan, dan memori bersama. Tugas diskusi memakai
// antrean tasks yang sama dengan preferred_worker_id peserta terpilih.

function cleanText(value, maxLength) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (!text || text.length > maxLength) return null;
  return text;
}

function parseAgentIds(value) {
  if (!Array.isArray(value)) return null;
  const ids = [...new Set(value.filter((id) => typeof id === "string" && id.trim()).map((id) => id.trim()))];
  if (ids.length < 1 || ids.length > MAX_WORKERS) return null;
  return ids;
}

async function fetchWorkerRow(db, workerId) {
  return await db
    .prepare("SELECT id, display_name, enabled, last_seen_at FROM workers WHERE id = ?")
    .bind(workerId)
    .first();
}

async function validateDiscussionAgents(db, agentIds) {
  const workers = [];
  for (const id of agentIds) {
    const worker = await fetchWorkerRow(db, id);
    if (!worker) return { error: `agen tidak terdaftar: ${id}` };
    if (worker.enabled !== 1) return { error: `agen nonaktif: ${id}` };
    workers.push(worker);
  }
  return { workers };
}

async function workerLimitInfo(db, worker) {
  const limit = await db
    .prepare("SELECT * FROM limit_status WHERE worker_id = ?")
    .bind(worker.id)
    .first();
  const remaining = limit?.percent_remaining ?? null;
  const exhausted = limit?.exhausted === 1 || (remaining !== null && remaining <= 0);
  const low = remaining !== null && remaining < LOW_LIMIT_PERCENT;
  return { worker, limit, remaining, exhausted, low };
}

async function discussionCandidates(db, agentIds) {
  const candidates = [];
  for (const id of agentIds) {
    const worker = await fetchWorkerRow(db, id);
    if (!worker || worker.enabled !== 1) continue;
    candidates.push(await workerLimitInfo(db, worker));
  }
  return candidates;
}

// Pilih peserta berikutnya dalam urutan giliran. Data limit adalah laporan
// pekerja, bukan angka pasti: yang diketahui habis dilewati, yang sisa
// laporannya di bawah 10% dipakai hanya bila tidak ada pilihan lain, dan
// yang belum melaporkan limit tetap boleh mendapat giliran.
async function chooseNextDiscussionWorker(db, agentIds, startIndex) {
  const candidates = await discussionCandidates(db, agentIds);
  const byId = new Map(candidates.map((c) => [c.worker.id, c]));
  const ordered = [];
  for (let i = 0; i < agentIds.length; i++) {
    const id = agentIds[(startIndex + i) % agentIds.length];
    const candidate = byId.get(id);
    if (candidate && !candidate.exhausted) ordered.push(candidate);
  }
  return ordered.find((c) => !c.low) ?? ordered[0] ?? null;
}

// Untuk pesan admin tanpa @nama: utamakan sisa limit laporan terbesar.
// Limit tidak diketahui berada di bawah limit diketahui yang masih cukup,
// tetapi di atas limit rendah; ini estimasi dari laporan, bukan kepastian.
async function chooseBestDiscussionWorker(db, agentIds) {
  const candidates = (await discussionCandidates(db, agentIds)).filter((c) => !c.exhausted);
  if (!candidates.length) return null;
  const score = (c) => {
    if (c.remaining !== null && !c.low) return 200 + c.remaining;
    if (c.remaining === null) return 100;
    return c.remaining;
  };
  return candidates.sort((a, b) => score(b) - score(a))[0];
}

async function insertQueuedTask(db, fields) {
  const ts = nowIso();
  await db
    .prepare(
      `INSERT INTO tasks
         (id, telegram_update_id, telegram_chat_id, type, title, payload_json,
          status, priority, preferred_worker_id, attempt_count, max_attempts,
          available_at, created_at, updated_at, discussion_id, kind)
       VALUES (?, ?, ?, ?, ?, ?, 'menunggu', ?, ?, 0, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      fields.id,
      fields.telegram_update_id ?? null,
      fields.telegram_chat_id ?? null,
      fields.type,
      fields.title,
      JSON.stringify(fields.payload ?? {}),
      fields.priority ?? 0,
      fields.preferred_worker_id ?? null,
      fields.max_attempts ?? 3,
      fields.available_at ?? ts,
      ts,
      ts,
      fields.discussion_id ?? null,
      fields.kind ?? null
    )
    .run();
  await logEvent(db, fields.id, null, "tugas_dibuat", {
    type: fields.type,
    discussion_id: fields.discussion_id ?? null,
    kind: fields.kind ?? null,
  });
  return fields.id;
}

async function fetchDiscussion(db, discussionId) {
  return await db
    .prepare("SELECT * FROM discussions WHERE id = ?")
    .bind(discussionId)
    .first();
}

async function fetchDiscussionMessages(db, discussionId, limit = 200) {
  const rows = await db
    .prepare(
      `SELECT * FROM discussion_messages
       WHERE discussion_id = ? ORDER BY id ASC LIMIT ?`
    )
    .bind(discussionId, limit)
    .all();
  return rows.results;
}

async function insertDiscussionMessage(db, discussionId, sender, senderWorkerId, content, kind, taskId) {
  await db
    .prepare(
      `INSERT INTO discussion_messages
         (discussion_id, sender, sender_worker_id, content, kind, task_id,
          telegram_sent, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
    )
    .bind(discussionId, sender, senderWorkerId, content, kind, taskId, nowIso())
    .run();
}

async function updateDiscussionState(db, discussion, status, turnIndex, turnsCompleted, completedAt = null) {
  await db
    .prepare(
      `UPDATE discussions
       SET status = ?, turn_index = ?, turns_completed = ?,
           updated_at = ?, completed_at = ?
       WHERE id = ?`
    )
    .bind(status, turnIndex, turnsCompleted, nowIso(), completedAt, discussion.id)
    .run();
}

async function createDiscussionTask(db, discussion, workerId, kind) {
  const agentIds = JSON.parse(discussion.agent_ids_json);
  const messages = await fetchDiscussionMessages(db, discussion.id, 50);
  const history = messages.map((m) => ({ sender: m.sender, content: m.content }));
  const isGroupTask = discussion.mode === "tugas_grup";
  const instruction = isGroupTask
    ? kind === "kesimpulan"
      ? "Kamu koordinator grup Worker. Semua peserta sudah membahas tugas pengguna. Baca topik dan seluruh pesan, lalu putuskan rencana akhir dan SATU pelaksana dari peserta. Tulis keputusan dan rencana singkat di grup. Baris TERAKHIR jawabanmu WAJIB persis berbentuk PELAKSANA: muse-x (ganti muse-x dengan id peserta terpilih, misalnya muse-2). Pelaksana akan menerima tugas eksekusi terpisah setelah keputusan ini. Kirim hasil dengan result berisi field reply berisi keputusanmu."
      : kind === "eksekusi"
        ? "Kamu pelaksana terpilih untuk tugas grup Worker ini. Baca tugas pengguna, diskusi tim, dan keputusan koordinator di riwayat pesan, lalu KERJAKAN tugasnya sekarang sesuai rencana. Setelah selesai, laporkan hasilnya langsung di grup: sebut bahwa kamu yang mengerjakan, hasil akhirnya, dan batasan atau hal yang perlu dinilai pengguna. Bila tugas butuh persetujuan, uang, pengiriman ke orang lain, atau tindakan berkonsekuensi lain, jangan lakukan; kirim status butuh_persetujuan. Kirim hasil dengan result berisi field reply berisi laporan hasilmu."
        : kind === "revisi"
          ? "Pengguna meminta revisi atas hasil tugas grup Worker ini. Baca riwayat pesan termasuk laporan sebelumnya dan pesan revisi terakhir, lalu kerjakan revisinya sekarang. Laporkan hasil revisi langsung di grup. Kirim hasil dengan result berisi field reply berisi laporan revisimu."
          : kind === "pesan_admin"
            ? "Admin mengirim pesan lanjutan dalam grup Worker. Baca riwayat pesan dan balas pesan admin terakhir. Kirim hasil dengan result berisi field reply berisi balasanmu."
            : "Ini giliran bicaramu dalam grup Worker. Pengguna memberi tugas, tetapi tugas BELUM dieksekusi. Bahas ide dan cara terbaik mengerjakannya, kritik atau lengkapi pendapat rekan, pertimbangkan sisa limit, dan usulkan siapa pelaksana yang paling tepat beserta alasannya. Jangan mengklaim tugas sudah dikerjakan. Kirim hasil dengan result berisi field reply berisi pesan grupmu."
    : kind === "kesimpulan"
      ? "Kamu koordinator diskusi grup ini. Baca topik dan seluruh pesan, lalu buat kesimpulan akhir yang jelas dan dapat ditindaklanjuti. Kirim hasil dengan result berisi field reply berisi kesimpulanmu."
      : kind === "pesan_admin"
        ? "Admin mengirim pesan lanjutan dalam diskusi grup ini. Baca riwayat pesan dan balas pesan admin terakhir. Kirim hasil dengan result berisi field reply berisi balasanmu."
        : "Ini giliran bicaramu dalam diskusi grup tim AI. Baca topik dan riwayat pesan, beri kontribusi yang menambah nilai, kritik atau lengkapi pendapat sebelumnya bila perlu, dan jangan mengulang persis. Kirim hasil dengan result berisi field reply berisi pesan grupmu.";
  const title =
    kind === "kesimpulan"
      ? `${isGroupTask ? "Keputusan pelaksana" : "Kesimpulan diskusi"}: ${discussion.topic}`
      : kind === "eksekusi"
        ? `Eksekusi tugas grup: ${discussion.topic}`
        : kind === "revisi"
          ? `Revisi tugas grup: ${discussion.topic}`
          : `Diskusi grup: ${discussion.topic}`;
  return await insertQueuedTask(db, {
    id: `task_${crypto.randomUUID()}`,
    type: "chat",
    title: title.slice(0, 200),
    payload: {
      message: discussion.topic,
      discussion_id: discussion.id,
      kind,
      topic: discussion.topic,
      participants: agentIds,
      history,
      instruction,
    },
    preferred_worker_id: workerId,
    discussion_id: discussion.id,
    kind,
  });
}

function extractDiscussionReply(body) {
  let result = body.result;
  if (typeof result === "string" && result.trim()) {
    try {
      const parsed = JSON.parse(result);
      if (parsed && typeof parsed === "object") result = parsed;
      else return result.trim();
    } catch {
      return result.trim();
    }
  }
  if (result && typeof result === "object") {
    for (const field of ["reply", "message", "text", "summary", "answer", "result"]) {
      if (typeof result[field] === "string" && result[field].trim()) {
        return result[field].trim();
      }
    }
  }
  if (typeof body.error_message === "string" && body.error_message.trim()) {
    return body.error_message.trim();
  }
  return "Selesai.";
}

function parseExecutor(reply, agentIds, fallbackId) {
  const matches = [...String(reply).matchAll(/PELAKSANA:\s*(muse-\d+)/gi)];
  const chosen = matches.length ? matches[matches.length - 1][1].toLowerCase() : null;
  return chosen && agentIds.includes(chosen) ? chosen : fallbackId;
}

// Majukan diskusi setelah hasil tugas diskusi diterima. Dipanggil hanya
// setelah hasil tercatat; idempotensi attempt di handleResult dan cek
// pesan per task_id di sini mencegah pesan/giliran ganda.
async function handleDiscussionResult(db, task, worker, body, taskStatus) {
  if (!task.discussion_id) return;
  const existingMessage = await db
    .prepare("SELECT id FROM discussion_messages WHERE task_id = ?")
    .bind(task.id)
    .first();
  if (existingMessage) return;
  const discussion = await fetchDiscussion(db, task.discussion_id);
  if (!discussion || discussion.status === "selesai") return;
  const agentIds = JSON.parse(discussion.agent_ids_json);
  const reply = extractDiscussionReply(body);

  if (body.status === "butuh_persetujuan") {
    await insertDiscussionMessage(
      db, discussion.id, "ORCHESTRATOR", null,
      `${worker.display_name} butuh persetujuan admin sebelum melanjutkan diskusi.`,
      "sistem", task.id
    );
    await updateDiscussionState(db, discussion, "butuh_persetujuan", discussion.turn_index, discussion.turns_completed);
    return;
  }

  if (task.kind === "kesimpulan") {
    if (body.status === "sukses") {
      await insertDiscussionMessage(db, discussion.id, "ORCHESTRATOR", worker.id, reply, "kesimpulan", task.id);
      if (discussion.mode === "tugas_grup") {
        const executorId = parseExecutor(reply, agentIds, discussion.coordinator_worker_id || agentIds[0]);
        await createDiscussionTask(db, discussion, executorId, "eksekusi");
        await updateDiscussionState(db, discussion, "dikerjakan", discussion.turn_index, discussion.turns_completed);
      } else {
        await updateDiscussionState(db, discussion, "selesai", discussion.turn_index, discussion.turns_completed, nowIso());
      }
    } else if (taskStatus === "menyerah") {
      await insertDiscussionMessage(db, discussion.id, "ORCHESTRATOR", null, "Koordinator gagal membuat kesimpulan setelah beberapa percobaan.", "sistem", task.id);
      await updateDiscussionState(db, discussion, "gagal", discussion.turn_index, discussion.turns_completed, nowIso());
    }
    return;
  }

  if (task.kind === "eksekusi" || task.kind === "revisi") {
    if (body.status === "sukses") {
      await insertDiscussionMessage(db, discussion.id, worker.display_name, worker.id, reply, "laporan", task.id);
      await updateDiscussionState(db, discussion, "selesai", discussion.turn_index, discussion.turns_completed, nowIso());
    } else if (taskStatus === "menyerah") {
      await insertDiscussionMessage(db, discussion.id, "ORCHESTRATOR", null, `${worker.display_name} gagal menyelesaikan tugas setelah beberapa percobaan.`, "sistem", task.id);
      await updateDiscussionState(db, discussion, "gagal", discussion.turn_index, discussion.turns_completed, nowIso());
    }
    return;
  }

  if (task.kind === "pesan_admin") {
    if (body.status === "sukses") {
      await insertDiscussionMessage(db, discussion.id, worker.display_name, worker.id, reply, "pesan", task.id);
      await updateDiscussionState(db, discussion, "berjalan", discussion.turn_index, discussion.turns_completed);
    } else if (taskStatus === "menyerah") {
      await insertDiscussionMessage(db, discussion.id, "ORCHESTRATOR", null, `${worker.display_name} gagal membalas pesan admin setelah beberapa percobaan.`, "sistem", task.id);
      await updateDiscussionState(db, discussion, "berjalan", discussion.turn_index, discussion.turns_completed);
    }
    return;
  }

  if (task.kind !== "giliran_bicara") return;
  if (body.status !== "sukses" && taskStatus !== "menyerah") return;

  if (body.status === "sukses") {
    await insertDiscussionMessage(db, discussion.id, worker.display_name, worker.id, reply, "pesan", task.id);
  } else {
    await insertDiscussionMessage(db, discussion.id, "ORCHESTRATOR", null, `${worker.display_name} gagal mengambil giliran setelah beberapa percobaan, giliran dialihkan.`, "sistem", task.id);
  }

  const turnsCompleted = discussion.turns_completed + 1;
  const currentIndex = Math.max(0, agentIds.indexOf(worker.id));
  const nextIndex = (currentIndex + 1) % agentIds.length;

  if (turnsCompleted >= discussion.max_rounds) {
    const coordinatorId = discussion.coordinator_worker_id || agentIds[0];
    const existingTasks = await db
      .prepare(
        `SELECT id, discussion_id, kind, type, title, status, preferred_worker_id,
                worker_id, attempt_count, max_attempts, created_at, updated_at, completed_at
         FROM tasks WHERE discussion_id = ? ORDER BY created_at ASC`
      )
      .bind(discussion.id)
      .all();
    const activeConclusion = existingTasks.results.some(
      (t) => t.kind === "kesimpulan" && ["menunggu", "diklaim", "berjalan", "selesai"].includes(t.status)
    );
    if (!activeConclusion) {
      await createDiscussionTask(db, discussion, coordinatorId, "kesimpulan");
    }
    await updateDiscussionState(db, discussion, "kesimpulan", nextIndex, turnsCompleted);
    return;
  }

  const next = await chooseNextDiscussionWorker(db, agentIds, nextIndex);
  if (!next) {
    await insertDiscussionMessage(db, discussion.id, "ORCHESTRATOR", null, "Semua peserta sedang kehabisan limit menurut laporan terakhir. Diskusi menunggu peserta tersedia.", "sistem", null);
    await updateDiscussionState(db, discussion, "menunggu", nextIndex, turnsCompleted);
    return;
  }
  const chosenIndex = agentIds.indexOf(next.worker.id);
  await createDiscussionTask(db, discussion, next.worker.id, "giliran_bicara");
  await updateDiscussionState(db, discussion, "berjalan", chosenIndex, turnsCompleted);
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
      discussion_id: candidate.discussion_id ?? null,
      kind: candidate.kind ?? null,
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
  // Beberapa pekerja mengirim "selesai" untuk hasil berhasil. Normalisasi
  // agar hasil yang sudah dikerjakan tidak dianggap gagal dan diulang.
  if (["selesai", "success", "completed", "done"].includes(body.status)) {
    body.status = "sukses";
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
  const afterResult = await db
    .prepare("SELECT status FROM tasks WHERE id = ?")
    .bind(taskId)
    .first();
  await handleDiscussionResult(db, task, worker, body, afterResult.status);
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
  const rowTask = await db
    .prepare("SELECT * FROM tasks WHERE id = ?")
    .bind(taskId)
    .first();
  if (!rowTask) return errorResponse("tugas tidak ditemukan", 404);
  const task = {
    id: rowTask.id, type: rowTask.type, title: rowTask.title,
    status: rowTask.status, preferred_worker_id: rowTask.preferred_worker_id,
    worker_id: rowTask.worker_id, attempt_count: rowTask.attempt_count,
    max_attempts: rowTask.max_attempts, created_at: rowTask.created_at,
    updated_at: rowTask.updated_at, completed_at: rowTask.completed_at,
    discussion_id: rowTask.discussion_id ?? null, kind: rowTask.kind ?? null,
  };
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


// POST /api/discussions — buat diskusi grup (admin).
async function handleCreateDiscussion(env, request) {
  if (!(await authenticateAdmin(env, request))) return errorResponse("unauthorized", 401);
  const body = await readJsonBody(request);
  const topic = cleanText(body.topic, 2000);
  const agentIds = parseAgentIds(body.agent_ids);
  const mode = body.mode ?? "group";
  const maxRounds = body.max_rounds ?? (agentIds ? agentIds.length : 1);
  if (!topic) return errorResponse("topic wajib diisi dan maksimal 2000 karakter");
  if (!agentIds) return errorResponse("agent_ids wajib berisi 1 sampai 10 agen unik");
  if (!["group", "tugas_grup"].includes(mode)) {
    return errorResponse("mode yang didukung: group atau tugas_grup");
  }
  if (!Number.isInteger(maxRounds) || maxRounds < 1 || maxRounds > MAX_DISCUSSION_ROUNDS) {
    return errorResponse(`max_rounds harus bilangan bulat 1 sampai ${MAX_DISCUSSION_ROUNDS}`);
  }
  const db = env.DB;
  const validation = await validateDiscussionAgents(db, agentIds);
  if (validation.error) return errorResponse(validation.error);
  const coordinatorId = body.coordinator_worker_id ?? agentIds[0];
  if (!agentIds.includes(coordinatorId)) {
    return errorResponse("coordinator_worker_id harus salah satu peserta diskusi");
  }
  const id = body.client_discussion_id || `discussion_${crypto.randomUUID()}`;
  const existing = await fetchDiscussion(db, id);
  if (existing) return jsonResponse({ discussion: existing, duplicate: true });
  const ts = nowIso();
  const first = await chooseNextDiscussionWorker(db, agentIds, 0);
  const status = first ? "berjalan" : "menunggu";
  const turnIndex = first ? agentIds.indexOf(first.worker.id) : 0;
  await db
    .prepare(
      `INSERT INTO discussions
         (id, topic, mode, status, agent_ids_json, coordinator_worker_id,
          max_rounds, turn_index, turns_completed, telegram_chat_id,
          created_at, updated_at, completed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, NULL)`
    )
    .bind(id, topic, mode, status, JSON.stringify(agentIds), coordinatorId, maxRounds, turnIndex, body.telegram_chat_id ?? null, ts, ts)
    .run();
  await insertDiscussionMessage(db, id, "ADMIN", null, topic, "topik", null);
  const discussion = await fetchDiscussion(db, id);
  let taskId = null;
  if (first) {
    taskId = await createDiscussionTask(db, discussion, first.worker.id, "giliran_bicara");
  } else {
    await insertDiscussionMessage(db, id, "ORCHESTRATOR", null, "Semua peserta sedang kehabisan limit menurut laporan terakhir. Diskusi menunggu peserta tersedia.", "sistem", null);
  }
  return jsonResponse({
    discussion: {
      id, topic, mode, status, agent_ids: agentIds,
      coordinator_worker_id: coordinatorId, max_rounds: maxRounds,
      turn_index: turnIndex, turns_completed: 0,
    },
    task_id: taskId,
    next_worker_id: first?.worker.id ?? null,
  }, 201);
}

// GET /api/discussions — daftar diskusi terbaru (admin).
async function handleListDiscussions(env, request) {
  if (!(await authenticateAdmin(env, request))) return errorResponse("unauthorized", 401);
  const db = env.DB;
  const rows = await db
    .prepare("SELECT * FROM discussions ORDER BY created_at DESC LIMIT ?")
    .bind(50)
    .all();
  const discussions = [];
  for (const row of rows.results) {
    const count = await db
      .prepare("SELECT COUNT(*) AS n FROM discussion_messages WHERE discussion_id = ?")
      .bind(row.id)
      .first();
    discussions.push({
      id: row.id, topic: row.topic, mode: row.mode, status: row.status,
      agent_ids: JSON.parse(row.agent_ids_json),
      coordinator_worker_id: row.coordinator_worker_id,
      max_rounds: row.max_rounds, turn_index: row.turn_index,
      turns_completed: row.turns_completed,
      message_count: count?.n ?? 0,
      created_at: row.created_at, updated_at: row.updated_at,
      completed_at: row.completed_at,
    });
  }
  return jsonResponse({ discussions });
}

// GET /api/discussions/{id} — detail, peserta, pesan, dan tugas (admin).
async function handleGetDiscussion(env, request, discussionId) {
  if (!(await authenticateAdmin(env, request))) return errorResponse("unauthorized", 401);
  const db = env.DB;
  await releaseExpiredTasks(db);
  const discussion = await fetchDiscussion(db, discussionId);
  if (!discussion) return errorResponse("diskusi tidak ditemukan", 404);
  const agentIds = JSON.parse(discussion.agent_ids_json);
  const onlineWindowMs = Number(env.ONLINE_WINDOW_SECONDS || 900) * 1000;
  const participants = [];
  for (const id of agentIds) {
    const worker = await fetchWorkerRow(db, id);
    if (!worker) {
      participants.push({ id, display_name: id, registered: false, enabled: false, online: false });
      continue;
    }
    const info = await workerLimitInfo(db, worker);
    participants.push({
      id, display_name: worker.display_name, registered: true,
      enabled: worker.enabled === 1,
      online: worker.last_seen_at !== null && Date.now() - Date.parse(worker.last_seen_at) < onlineWindowMs,
      last_seen_at: worker.last_seen_at,
      percent_remaining: info.remaining,
      exhausted: info.exhausted,
      limit_reported_at: info.limit?.reported_at ?? null,
      limit_source: info.limit?.source ?? null,
    });
  }
  const messages = await fetchDiscussionMessages(db, discussionId, 200);
  const taskRows = await db
    .prepare(
      `SELECT id, discussion_id, kind, type, title, status, preferred_worker_id,
              worker_id, attempt_count, max_attempts, created_at, updated_at, completed_at
       FROM tasks WHERE discussion_id = ? ORDER BY created_at ASC`
    )
    .bind(discussionId)
    .all();
  return jsonResponse({
    discussion: {
      id: discussion.id, topic: discussion.topic, mode: discussion.mode,
      status: discussion.status, agent_ids: agentIds,
      coordinator_worker_id: discussion.coordinator_worker_id,
      max_rounds: discussion.max_rounds, turn_index: discussion.turn_index,
      turns_completed: discussion.turns_completed,
      telegram_chat_id: discussion.telegram_chat_id,
      created_at: discussion.created_at, updated_at: discussion.updated_at,
      completed_at: discussion.completed_at,
    },
    participants,
    messages,
    tasks: taskRows.results,
  });
}

// POST /api/discussions/{id}/messages — pesan admin lanjutan (admin).
// Target eksplisit lewat agent_id/agent_ids atau @nama peserta. Tanpa
// target, sistem memilih peserta layak menurut laporan limit/status.
async function handleDiscussionMessage(env, request, discussionId) {
  if (!(await authenticateAdmin(env, request))) return errorResponse("unauthorized", 401);
  const body = await readJsonBody(request);
  const content = cleanText(body.message ?? body.content, 4000);
  if (!content) return errorResponse("message wajib diisi dan maksimal 4000 karakter");
  const db = env.DB;
  const discussion = await fetchDiscussion(db, discussionId);
  if (!discussion) return errorResponse("diskusi tidak ditemukan", 404);
  const agentIds = JSON.parse(discussion.agent_ids_json);
  const validation = await validateDiscussionAgents(db, agentIds);
  if (validation.error) return errorResponse(validation.error);

  let targetIds = null;
  if (body.agent_id || body.agent_ids) {
    targetIds = parseAgentIds(body.agent_ids ?? [body.agent_id]);
    if (!targetIds) return errorResponse("agent_id/agent_ids tidak valid");
    const outside = targetIds.find((id) => !agentIds.includes(id));
    if (outside) return errorResponse(`agen bukan peserta diskusi: ${outside}`);
  } else {
    const lower = content.toLowerCase();
    const mentioned = validation.workers.find((worker) =>
      lower.includes(`@${worker.display_name.toLowerCase()}`) ||
      lower.includes(`@${worker.id.toLowerCase()}`)
    );
    if (mentioned) targetIds = [mentioned.id];
  }

  await insertDiscussionMessage(db, discussionId, "ADMIN", null, content, "pesan_admin", null);
  if (discussion.mode === "tugas_grup" && /^PENILAIAN:\s*SESUAI/i.test(content)) {
    await updateDiscussionState(db, discussion, "dinilai_sesuai", discussion.turn_index, discussion.turns_completed, discussion.completed_at);
    return jsonResponse({ ok: true, status: "dinilai_sesuai", task_ids: [], target_worker_ids: [] }, 201);
  }
  if (discussion.mode === "tugas_grup" && /^REVISI:/i.test(content)) {
    const prior = await fetchDiscussionMessages(db, discussionId, 200);
    const lastReport = [...prior].reverse().find((m) => m.kind === "laporan" && m.sender_worker_id);
    const executorId = targetIds?.[0] || lastReport?.sender_worker_id || discussion.coordinator_worker_id || agentIds[0];
    const taskId = await createDiscussionTask(db, discussion, executorId, "revisi");
    await updateDiscussionState(db, discussion, "perlu_revisi", discussion.turn_index, discussion.turns_completed);
    return jsonResponse({ ok: true, status: "perlu_revisi", task_ids: [taskId], target_worker_ids: [executorId] }, 201);
  }
  if (discussion.status === "selesai" || discussion.status === "gagal" || discussion.status === "dinilai_sesuai") {
    await updateDiscussionState(db, discussion, "berjalan", discussion.turn_index, discussion.turns_completed);
    discussion.status = "berjalan";
    discussion.completed_at = null;
  }

  if (!targetIds) {
    const best = await chooseBestDiscussionWorker(db, agentIds);
    if (!best) {
      await updateDiscussionState(db, discussion, "menunggu", discussion.turn_index, discussion.turns_completed);
      return jsonResponse({ ok: true, status: "menunggu", task_ids: [], target_worker_ids: [] }, 202);
    }
    targetIds = [best.worker.id];
  }
  const taskIds = [];
  for (const targetId of targetIds) {
    taskIds.push(await createDiscussionTask(db, discussion, targetId, "pesan_admin"));
  }
  return jsonResponse({ ok: true, status: "berjalan", task_ids: taskIds, target_worker_ids: targetIds }, 201);
}

// GET/PUT /api/memory — memori bersama sederhana (admin).
async function handleGetMemory(env, request) {
  if (!(await authenticateAdmin(env, request))) return errorResponse("unauthorized", 401);
  const url = new URL(request.url);
  const scope = cleanText(url.searchParams.get("scope") || "shared", 100);
  const ownerId = (url.searchParams.get("owner_id") || "").slice(0, 100);
  const key = url.searchParams.get("key");
  if (!scope) return errorResponse("scope tidak valid");
  const rows = await env.DB
    .prepare(
      `SELECT scope, owner_id, key, value, created_at, updated_at
       FROM shared_memory WHERE scope = ? AND owner_id = ?
       ORDER BY key ASC LIMIT ?`
    )
    .bind(scope, ownerId, 100)
    .all();
  const memory = key ? rows.results.filter((row) => row.key === key) : rows.results;
  return jsonResponse({ memory });
}

// GET /api/workers/{id}/memory — baca memori bersama untuk pekerja.
// Autentikasi sama seperti endpoint pekerja lain: x-api-key harus cocok
// dengan hash pekerja di path. Baca-saja dan hanya scope "shared"
// (owner kosong, seperti ditulis admin); scope lain tidak pernah bocor.
// ?key=... untuk satu kunci, tanpa key untuk semua kunci bersama.
async function handleGetWorkerMemory(env, request, workerId) {
  const worker = await authenticateWorker(env.DB, request, workerId);
  if (!worker) return errorResponse("unauthorized", 401);
  await touchWorker(env.DB, workerId);
  const url = new URL(request.url);
  const key = url.searchParams.get("key");
  const rows = await env.DB
    .prepare(
      `SELECT scope, owner_id, key, value, created_at, updated_at
       FROM shared_memory WHERE scope = ? AND owner_id = ?
       ORDER BY key ASC LIMIT ?`
    )
    .bind("shared", "", 100)
    .all();
  const memory = key ? rows.results.filter((row) => row.key === key) : rows.results;
  return jsonResponse({ memory });
}

async function handlePutMemory(env, request) {
  if (!(await authenticateAdmin(env, request))) return errorResponse("unauthorized", 401);
  const body = await readJsonBody(request);
  const scope = cleanText(body.scope || "shared", 100);
  const ownerId = typeof body.owner_id === "string" ? body.owner_id.slice(0, 100) : "";
  const key = cleanText(body.key, 200);
  const value = typeof body.value === "string" ? body.value : JSON.stringify(body.value ?? null);
  if (!scope || !key || value.length > 10000) {
    return errorResponse("scope, key, dan value wajib valid; value maksimal 10000 karakter");
  }
  const ts = nowIso();
  await env.DB
    .prepare(
      `INSERT INTO shared_memory (scope, owner_id, key, value, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(scope, owner_id, key) DO UPDATE SET
         value = excluded.value, updated_at = excluded.updated_at`
    )
    .bind(scope, ownerId, key, value, ts, ts)
    .run();
  return jsonResponse({ ok: true, memory: { scope, owner_id: ownerId, key, value } });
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
      if (request.method === "POST" && path === "/api/discussions") {
        return await handleCreateDiscussion(env, request);
      }
      if (request.method === "GET" && path === "/api/discussions") {
        return await handleListDiscussions(env, request);
      }
      const discussionMessageMatch = path.match(/^\/api\/discussions\/([^/]+)\/messages$/);
      if (request.method === "POST" && discussionMessageMatch) {
        return await handleDiscussionMessage(env, request, decodeURIComponent(discussionMessageMatch[1]));
      }
      const discussionMatch = path.match(/^\/api\/discussions\/([^/]+)$/);
      if (request.method === "GET" && discussionMatch) {
        return await handleGetDiscussion(env, request, decodeURIComponent(discussionMatch[1]));
      }
      const workerMemoryMatch = path.match(/^\/api\/workers\/([^/]+)\/memory$/);
      if (request.method === "GET" && workerMemoryMatch) {
        return await handleGetWorkerMemory(
          env,
          request,
          decodeURIComponent(workerMemoryMatch[1])
        );
      }
      if (request.method === "GET" && path === "/api/memory") {
        return await handleGetMemory(env, request);
      }
      if (request.method === "PUT" && path === "/api/memory") {
        return await handlePutMemory(env, request);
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
