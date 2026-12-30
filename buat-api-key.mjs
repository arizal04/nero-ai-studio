#!/usr/bin/env node
// Membuat API key pekerja/admin baru dan menampilkan hash SHA-256-nya.
// API key asli hanya ditampilkan sekali di terminalmu: simpan di penyimpanan
// aman Muse pada akun pekerja tersebut (atau password manager untuk admin),
// jangan commit ke repo. Yang masuk ke D1/secret hanya hash-nya.
//
// Pakai:
//   node scripts/buat-api-key.mjs muse-1
//   node scripts/buat-api-key.mjs admin
//
// Output berisi perintah wrangler siap salin untuk memasukkan pekerja ke D1,
// atau perintah wrangler secret untuk hash admin.

import { randomBytes, createHash } from "node:crypto";

const label = process.argv[2];
if (!label) {
  console.error("Pakai: node scripts/buat-api-key.mjs <muse-1..muse-10|admin>");
  process.exit(1);
}

const apiKey = `nero_${label.replace(/[^a-z0-9-]/gi, "")}_${randomBytes(32).toString("base64url")}`;
const hash = createHash("sha256").update(apiKey).digest("hex");
const now = new Date().toISOString();

console.log(`\nAPI key untuk ${label} (tampil sekali, simpan di penyimpanan aman):`);
console.log(apiKey);
console.log(`\nHash SHA-256 (ini yang disimpan server):`);
console.log(hash);

if (label === "admin") {
  console.log(`\nAtur hash admin sebagai secret Worker:`);
  console.log(`  npx wrangler secret put ADMIN_API_KEY_HASH`);
  console.log(`  lalu tempel hash di atas saat diminta.`);
} else {
  console.log(`\nMasukkan pekerja ke D1 (ganti nama tampil bila perlu):`);
  console.log(
    `  npx wrangler d1 execute nero-ai-studio --remote --command "INSERT INTO workers (id, display_name, api_key_hash, capabilities, enabled, created_at, updated_at) VALUES ('${label}', '${label}', '${hash}', '[\\"chat\\",\\"video\\"]', 1, '${now}', '${now}') ON CONFLICT(id) DO UPDATE SET api_key_hash = excluded.api_key_hash, updated_at = excluded.updated_at;"`
  );
  console.log(
    `\nMenjalankan perintah yang sama lagi akan mengganti (rotasi) API key pekerja itu; kunci lama langsung tidak berlaku.`
  );
}
