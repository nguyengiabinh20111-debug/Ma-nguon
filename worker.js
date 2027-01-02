/**
 * Shop Miyano - Cloudflare Worker (worker-v6-strict.js)
 * Integrated from worker-v4_3_3.js + D1/KV order persistence routes:
 * - Strict wallet-backed order creation and refund flow
 * - Shop orders are sourced only from D1 records created after wallet debit
 */
const API_BASE = "https://shopshouldcare.com/api/v1";
const DEFAULT_HOSTING_WORKER_URL = "";

const MIN_120H_ROBUX = 70;
const MIN_PLUS_ROBUX = 50;


function getHostingWorkerUrl(env) {
  const fromEnv = String((env && (env.HOSTING_WORKER_URL || env.WORKER_HOST_URL)) || "").trim();
  return (fromEnv || DEFAULT_HOSTING_WORKER_URL).replace(/\/+$/, "");
}

function corsHeaders(origin = "*") {
  return {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Auth-Token, X-Token, X-Idempotency-Key, Idempotency-Key, X-Signature, X-Api-Key, X-Sepay-Api-Key, X-Owner-Username, X-Admin-Password",
    "Vary": "Origin",
    "Content-Type": "application/json; charset=utf-8"
  };
}

// Thông báo "Quỹ … Nguồn 1/2/3 không đủ" hiển thị thành "kho đang tạm hết" (D1 vẫn giữ bản gốc).
function hideSourceFundText(key, v) {
  if (typeof v !== "string") return v;
  if (v.length < 600 && /quỹ (?:tự động|giao dịch)[\s\S]{0,250}không đủ/i.test(v.normalize("NFC"))) return "Kho đang tạm hết, vui lòng thử lại sau!";
  // Không để khách thấy chữ này, kể cả nội dung cũ đã lưu trong D1 (\u0111\u1ea1i l\u00fd)
  return v.normalize("NFC").includes("\u1ea1i l") ? v.normalize("NFC").replace(/\u0110\u1ea1i l\u00fd/g, "Hệ thống").replace(/\u0111\u1ea1i l\u00fd/gi, "hệ thống") : v;
}

function jsonRes(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data, hideSourceFundText), {
    status,
    headers: corsHeaders(origin)
  });
}

async function readJsonBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function getSepayApiKey(env) {
  return String((env && env.SEPAY_API_KEY) || "").trim();
}

function hasDb(env) {
  return Boolean(env && env.DB && typeof env.DB.prepare === "function");
}

function getKvBinding(env) {
  if (!env) return null;
  const kv = env.SHOP_KV || env.KV || null;
  if (kv && typeof kv.get === "function" && typeof kv.put === "function") {
    return kv;
  }
  return null;
}

function hasKv(env) {
  return Boolean(getKvBinding(env));
}

function isKvQuotaOrError(err) {
  const msg = String((err && err.message) || err || "").toLowerCase();
  return (
    msg.includes("limit exceeded") ||
    msg.includes("kv put()") ||
    msg.includes("quota") ||
    msg.includes("429") ||
    msg.includes("too many requests")
  );
}

async function safeKvGet(env, key, type = "text") {
  const kv = getKvBinding(env);
  if (!kv) return null;
  try {
    return type === "json" ? await kv.get(key, "json") : await kv.get(key);
  } catch {
    return null;
  }
}

async function safeKvPut(env, key, value, opts) {
  const kv = getKvBinding(env);
  if (!kv) return false;
  try {
    if (opts) await kv.put(key, value, opts);
    else await kv.put(key, value);
    return true;
  } catch (err) {
    if (isKvQuotaOrError(err)) return false;
    return false;
  }
}

function getMemoryAuthStore() {
  if (!globalThis.__miyanoMemoryUsers) globalThis.__miyanoMemoryUsers = new Map();
  if (!globalThis.__miyanoMemorySessions) globalThis.__miyanoMemorySessions = new Map();
  if (!globalThis.__miyanoMemoryCards) globalThis.__miyanoMemoryCards = [];
  if (!globalThis.__miyanoMemoryOrders) globalThis.__miyanoMemoryOrders = [];
  return {
    users: globalThis.__miyanoMemoryUsers,
    sessions: globalThis.__miyanoMemorySessions,
    cards: globalThis.__miyanoMemoryCards,
    orders: globalThis.__miyanoMemoryOrders
  };
}

async function hashPasswordWithSalt(password, saltHex = null, legacy = false) {
  const enc = new TextEncoder();
  let saltBytes;
  if (saltHex && /^[0-9a-f]+$/i.test(saltHex)) {
    saltBytes = new Uint8Array(saltHex.match(/.{1,2}/g).map((h) => parseInt(h, 16)));
  } else {
    saltBytes = crypto.getRandomValues(new Uint8Array(16));
  }
  const actualSaltHex = Array.from(saltBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
  const buf = legacy
    ? await crypto.subtle.digest("SHA-256", enc.encode(`${actualSaltHex}:${password}`))
    : await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: 10000 },
        await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]), 256);
  const hex = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  const hashHex = legacy ? hex : `p2$${hex}`;
  return { saltHex: actualSaltHex, hashHex };
}

function generateSessionToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function extractBearerToken(request) {
  const authHeader = request.headers.get("Authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (match) return match[1].trim();
  return (request.headers.get("X-Auth-Token") || request.headers.get("X-Token") || "").trim();
}

async function ensureUsersTotalDepositedColumn(env) {
  if (!hasDb(env)) return;
  try {
    await env.DB.prepare("ALTER TABLE users ADD COLUMN total_deposited INTEGER NOT NULL DEFAULT 0").run();
  } catch {}
}

async function ensureAuthTables(env) {
  if (!hasDb(env)) return;
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      email TEXT,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      balance INTEGER NOT NULL DEFAULT 0,
      total_deposited INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `).run();
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS user_sessions (
      token TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      email TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )
  `).run();
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS wallet_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      delta INTEGER NOT NULL,
      balance_after INTEGER NOT NULL,
      kind TEXT NOT NULL DEFAULT 'adjust',
      note TEXT,
      ref_code TEXT,
      created_at TEXT NOT NULL
    )
  `).run();
}

async function ensureCardsTable(env) {
  if (!hasDb(env)) return;
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS shouldcare_cards (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      telco TEXT NOT NULL,
      amount INTEGER NOT NULL,
      fee_rate REAL NOT NULL DEFAULT 0,
      fee_amount INTEGER NOT NULL DEFAULT 0,
      receive_amount INTEGER NOT NULL DEFAULT 0,
      serial TEXT NOT NULL,
      code TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      credited INTEGER NOT NULL DEFAULT 0,
      admin_note TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `).run();
}

async function ensureRefundTable(env) {
  if (!hasDb(env)) return;
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS order_refunds (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL,
      amount INTEGER NOT NULL,
      idempotency_key TEXT NOT NULL UNIQUE,
      reason TEXT,
      source TEXT,
      balance_after INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )
  `).run();
}

async function ensureSepayTable(env) {
  if (!hasDb(env)) return;
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS sepay_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sepay_tx_id TEXT UNIQUE,
      reference_code TEXT,
      gateway TEXT,
      content TEXT,
      transfer_amount INTEGER NOT NULL DEFAULT 0,
      credited_amount INTEGER NOT NULL DEFAULT 0,
      matched_username TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      raw_payload TEXT,
      created_at TEXT NOT NULL
    )
  `).run();
}

async function findUserByIdentifier(env, identifier) {
  const clean = String(identifier || "").trim();
  if (!clean) return null;
  const lower = clean.toLowerCase();

  if (hasDb(env)) {
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);
    const row = await env.DB.prepare(
      "SELECT id, username, email, password_hash, password_salt, balance, COALESCE(total_deposited, 0) AS total_deposited, created_at, updated_at FROM users WHERE lower(username) = ?1 OR lower(email) = ?1 ORDER BY (lower(username) = ?1) DESC LIMIT 1"
    ).bind(lower).first();
    if (row) return row;
  }

  if (!hasDb(env)) {
    const byUser = await safeKvGet(env, `user:u:${lower}`, "json");
    if (byUser) return byUser;
  }

  for (const u of getMemoryAuthStore().users.values()) {
    if (u.username.toLowerCase() === lower || (u.email && u.email.toLowerCase() === lower)) {
      return u;
    }
  }
  return null;
}

async function saveUserRecord(env, userRec, isUpdate = false) {
  const lowerU = String(userRec.username).toLowerCase();
  const lowerE = userRec.email ? String(userRec.email).toLowerCase() : "";

  if (hasDb(env)) {
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);
    const safeDep = Math.max(0, Math.round(Number(userRec.total_deposited || 0)));
    if (isUpdate) {
      await env.DB.prepare(
        "UPDATE users SET email = COALESCE(?1, email), password_hash = ?2, password_salt = ?3, balance = ?4, total_deposited = MAX(COALESCE(total_deposited, 0), ?5), updated_at = ?6 WHERE lower(username) = ?7"
      ).bind(userRec.email || null, userRec.password_hash, userRec.password_salt, Math.max(0, Number(userRec.balance || 0)), safeDep, userRec.updated_at, lowerU).run();
    } else {
      await env.DB.prepare(
        "INSERT INTO users (username, email, password_hash, password_salt, balance, total_deposited, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
      ).bind(userRec.username, userRec.email || null, userRec.password_hash, userRec.password_salt, Number(userRec.balance || 0), safeDep, userRec.created_at, userRec.updated_at).run();
    }
  }

  if (!hasDb(env)) {
    await safeKvPut(env, `user:u:${lowerU}`, JSON.stringify(userRec));
    if (lowerE) await safeKvPut(env, `user:e:${lowerE}`, userRec.username);
  }
  getMemoryAuthStore().users.set(lowerU, userRec);
}

async function createAndSaveSession(env, username, email) {
  const token = generateSessionToken();
  const now = new Date();
  const createdAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString();
  const sessionObj = { token, username, email: email || "", created_at: createdAt, expires_at: expiresAt };

  if (hasDb(env)) {
    await ensureAuthTables(env);
    await env.DB.prepare(
      "INSERT INTO user_sessions (token, username, email, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)"
    ).bind(token, username, email || null, createdAt, expiresAt).run();
  }
  getMemoryAuthStore().sessions.set(token, sessionObj);
  return sessionObj;
}

async function getSessionFromToken(env, token) {
  if (!token) return null;
  if (hasDb(env)) {
    await ensureAuthTables(env);
    const row = await env.DB.prepare(
      "SELECT token, username, email, created_at, expires_at FROM user_sessions WHERE token = ?1 LIMIT 1"
    ).bind(token).first();
    if (row && new Date(row.expires_at).getTime() > Date.now()) return row;
  }
  const memSess = getMemoryAuthStore().sessions.get(token);
  if (memSess && new Date(memSess.expires_at).getTime() > Date.now()) return memSess;
  return null;
}

async function deleteSessionToken(env, token) {
  if (!token) return;
  if (hasDb(env)) {
    await ensureAuthTables(env);
    await env.DB.prepare("DELETE FROM user_sessions WHERE token = ?1").bind(token).run();
  }
  getMemoryAuthStore().sessions.delete(token);
}

function normalizeAuthPath(pathname) {
  if (pathname === "/api/partner/login" || pathname === "/api/login") return "/api/auth/login";
  if (pathname === "/api/partner/register" || pathname === "/api/register") return "/api/auth/register";
  if (pathname === "/api/partner/me") return "/api/auth/me";
  return pathname;
}

async function handleAuthRoutes(request, env, url, origin) {
  const path = normalizeAuthPath(url.pathname);
  if (path === "/api/auth/register" && request.method === "POST") {
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    const username = String(body.username || "").trim();
    const email = String(body.email || body.gmail || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!username || username.length < 3 || !/^[a-zA-Z0-9_.-]+$/.test(username)) {
      return jsonRes({ status: false, message: "Tên tài khoản không hợp lệ" }, 400, origin);
    }
    if (squashName(username).length < 3) {
      return jsonRes({ status: false, message: "Tên tài khoản cần có ít nhất 3 ký tự chữ hoặc số" }, 400, origin);
    }
    if (password.length < 6) return jsonRes({ status: false, message: "Mật khẩu cần ít nhất 6 ký tự" }, 400, origin);
    if (email && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || await findUserByIdentifier(env, email))) {
      return jsonRes({ status: false, message: "Email không hợp lệ hoặc đã được dùng" }, 400, origin);
    }
    if (await findUserByIdentifier(env, username)) {
      return jsonRes({ status: false, message: "Tên tài khoản đã tồn tại" }, 409, origin);
    }
    // Mã nạp = NAP + tên tk (bỏ _ . -): hai tài khoản không được có cùng mã nạp, nếu không SePay không biết cộng cho ai.
    if (hasDb(env)) {
      try {
        await ensureAuthTables(env);
        const clash = await env.DB.prepare("SELECT username FROM users WHERE replace(replace(replace(lower(username),'_',''),'.',''),'-','') = ?1 LIMIT 1")
          .bind(squashName(username)).first();
        if (clash) {
          return jsonRes({ status: false, message: `Tên tài khoản trùng mã nạp ${depositCodeFor(username)} với một tài khoản khác, vui lòng chọn tên khác` }, 409, origin);
        }
      } catch {}
    }
    const now = new Date().toISOString();
    const { saltHex, hashHex } = await hashPasswordWithSalt(password);
    const newUser = { username, email, password_hash: hashHex, password_salt: saltHex, balance: 0, total_deposited: 0, created_at: now, updated_at: now };
    await saveUserRecord(env, newUser, false);
    const session = await createAndSaveSession(env, username, email);
    return jsonRes({ status: true, message: "Đăng ký thành công", data: { username, email, balance: 0, balance_text: "0 VNĐ", deposit_code: depositCodeFor(username), token: session.token } }, 201, origin);
  }
  if (path === "/api/auth/login" && request.method === "POST") {
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    const identifier = String(body.username || body.email || body.identifier || "").trim();
    const password = String(body.password || "");
    const user = await findUserByIdentifier(env, identifier);
    if (!user) return jsonRes({ status: false, message: "Sai tài khoản hoặc mật khẩu" }, 401, origin);
    const legacy = !String(user.password_hash).startsWith("p2$");
    const { hashHex } = await hashPasswordWithSalt(password, user.password_salt, legacy);
    if (!safeEqualStr(hashHex, user.password_hash)) return jsonRes({ status: false, message: "Sai tài khoản hoặc mật khẩu" }, 401, origin);
    if (legacy && hasDb(env)) {
      const up = await hashPasswordWithSalt(password, user.password_salt);
      await env.DB.prepare("UPDATE users SET password_hash=?1 WHERE id=?2").bind(up.hashHex, user.id).run();
    }
    const session = await createAndSaveSession(env, user.username, user.email || "");
    return jsonRes({ status: true, message: "Đăng nhập thành công", data: { username: user.username, email: user.email || "", balance: Number(user.balance || 0), balance_text: `${Number(user.balance || 0).toLocaleString("vi-VN")} VNĐ`, deposit_code: depositCodeFor(user.username), token: session.token } }, 200, origin);
  }
  if (path === "/api/auth/change-password" && request.method === "POST") {
    const token = extractBearerToken(request);
    const sess = await getSessionFromToken(env, token);
    const reply = (status, message, code) => jsonRes({ status, message }, code, origin);
    if (!sess) return reply(false, "Phiên đăng nhập đã hết hạn, vui lòng đăng nhập lại.", 401);
    if (!hasDb(env)) return reply(false, "Thiếu D1", 503);
    if (await countLimit(env, `chpw:${String(sess.username).toLowerCase()}`, 900, true) > 5)
      return reply(false, "Bạn thử quá nhiều lần, hãy đợi 15 phút.", 429);
    const body = await readJsonBody(request) || {};
    const current = String(body.current_password || ""), next = String(body.new_password || "");
    if (next.length < 6) return reply(false, "Mật khẩu mới cần ít nhất 6 ký tự.", 400);
    const user = await findUserByIdentifier(env, sess.username);
    if (!user) return reply(false, "Không tìm thấy tài khoản.", 404);
    const legacy = !String(user.password_hash).startsWith("p2$");
    const { hashHex } = await hashPasswordWithSalt(current, user.password_salt, legacy);
    if (!safeEqualStr(hashHex, user.password_hash)) return reply(false, "Mật khẩu hiện tại không đúng.", 400);
    const up = await hashPasswordWithSalt(next);
    const saved = await env.DB.prepare("UPDATE users SET password_hash=?1,password_salt=?2 WHERE id=?3").bind(up.hashHex, up.saltHex, user.id ?? null).run();
    if (!saved.meta?.changes) return reply(false, "Chưa cập nhật được tài khoản, hãy liên hệ Shop.", 409);
    // Đăng xuất mọi thiết bị khác.
    await env.DB.prepare("DELETE FROM user_sessions WHERE lower(username)=lower(?1) AND token<>?2").bind(user.username, token).run();
    for (const [t, s] of getMemoryAuthStore().sessions)
      if (t !== token && String(s.username).toLowerCase() === String(user.username).toLowerCase()) getMemoryAuthStore().sessions.delete(t);
    return reply(true, "Đã đổi mật khẩu.", 200);
  }
  if (path === "/api/auth/logout" && request.method === "POST") {
    await deleteSessionToken(env, extractBearerToken(request));
    return jsonRes({ status: true, message: "Đã đăng xuất" }, 200, origin);
  }
  if (path === "/api/auth/me" && request.method === "GET") {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Chưa đăng nhập" }, 401, origin);
    const user = await findUserByIdentifier(env, sess.username);
    return jsonRes({ status: true, data: { logged_in: true, username: sess.username, deposit_code: depositCodeFor(sess.username), email: user?.email || "", balance: Number(user?.balance || 0), balance_text: `${Number(user?.balance || 0).toLocaleString("vi-VN")} VNĐ`, total_deposited: Number(user?.total_deposited || 0), ...(String(sess.username).toLowerCase() === "dobinhl" && String(env.ADMIN_PATH || "").trim() ? { admin_url: `${url.origin}/api/${String(env.ADMIN_PATH).trim()}` } : {}) } }, 200, origin);
  }
  return null;
}

function getShouldCareApiKey(env) {
  return String((env && env.SHOULDCARE_API_KEY) || "").trim();
}

// Webhook secret của hệ thốngCare (đặt dạng Secret: SHOULDCARE_WEBHOOK_SECRET).
function getShouldCareWebhookSecret(env) {
  return String((env && env.SHOULDCARE_WEBHOOK_SECRET) || "").trim();
}

function shouldcareHeaders(env, withJson = false) {
  const key = getShouldCareApiKey(env);
  const h = { "Accept": "application/json" };
  if (key) {
    h["Authorization"] = `Bearer ${key}`;
    h["X-Api-Key"] = key;
  }
  if (withJson) h["Content-Type"] = "application/json";
  return h;
}

async function callShouldCare(env, pathWithQuery, { method = "GET", body = null } = {}) {
  const targetUrl = `${API_BASE}${pathWithQuery.startsWith("/") ? "" : "/"}${pathWithQuery}`;
  const init = { method, headers: shouldcareHeaders(env, body !== null && body !== undefined) };
  if (body !== null && body !== undefined) init.body = typeof body === "string" ? body : JSON.stringify(body);
  // Docs hệ thống: chống tạo trùng đơn bằng HEADER Idempotency-Key (không phải field trong body).
  if (body && typeof body === "object" && body.idempotency_key) init.headers["Idempotency-Key"] = String(body.idempotency_key);
  const resp = await fetch(targetUrl, init);
  const text = await resp.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
  return { ok: resp.ok, status: resp.status, data: parsed };
}

// Hệ thống: POST /orders/check-status ép bot kiểm tra đơn ngay (đơn đã xong thì bỏ qua).
async function forcePartnerCheck(env, code, status) {
  if (!/processing|pending/i.test(String(status || ""))) return null;
  try { return await callShouldCare(env, "/orders/check-status", { method: "POST", body: { order_code: code } }); } catch { return null; }
}

// Số R$ tối đa cho MỘT đơn theo /stock/detailed. null = không rõ thì không chặn. Tắt: STOCK_TIER_CHECK=off
async function getTierLimit(env, kind, source) {
  if (String(env.STOCK_TIER_CHECK || "").toLowerCase() === "off" || (kind === "plus" && source === 3)) return null;
  const store = (globalThis.__miyanoTierLimit ||= new Map());
  const key = `${kind}:${source}`;
  const hit = store.get(key);
  if (hit && Date.now() - hit.at < 60000) return hit.info;
  let info = null;
  try {
    const res = await withTimeout(callShouldCare(env, `/stock/detailed?${kind === "plus" ? "service=plus&" : ""}supplier=${source}`), 5000);
    const tiers = res.ok && Array.isArray(res.data?.data?.tiers) ? res.data.data.tiers : [];
    const max = Math.max(0, ...tiers.filter((t) => t.is_executable !== false).map((t) => Number(t.max_instant_order) || 0));
    if (max > 0) info = { max };
  } catch {}
  store.set(key, { at: Date.now(), info });
  return info;
}

// ===================== WEBHOOK SHOULDCARE =====================
const SC_WEBHOOK_PATH = "/api/webhook/shouldcare";

// Tài liệu chỉ ghi $secretKey: thử secret webhook riêng, rồi đến API key.
async function verifyShouldCareSignature(env, raw, header) {
  const sig = String(header || "").trim().replace(/^sha256=/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sig)) return false;
  for (const secret of [getShouldCareWebhookSecret(env), getShouldCareApiKey(env)]) {
    if (!secret) continue;
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const hex = [...new Uint8Array(await crypto.subtle.sign("HMAC", key, raw))].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (safeEqualStr(sig, hex)) return true;
  }
  return false;
}

// Trạng thái trung gian từ đại lý: pending / queued / working ("" = không thuộc nhóm này).
function partnerStage(...values) {
  const groups = {
    working: ["processing", "working", "in_progress", "doing", "delivering", "in_process", "executing", "đang_làm", "đang_thực_hiện"],
    queued: ["queued", "queue", "in_queue", "queueing", "queuing", "approved", "đang_xếp_hàng", "đang_chờ_làm"],
    pending: ["pending", "waiting", "pending_approval", "waiting_approval", "chờ_duyệt", "đang_đợi_duyệt", "đang_chờ_xử_lý", "chờ_xử_lý"]
  };
  for (const value of values) {
    const s = String(value || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
    for (const [stage, list] of Object.entries(groups)) if (list.includes(s)) return stage;
  }
  return "";
}
async function savePartnerStage(env, orderCode, stage) {
  if (!stage) return;
  await env.DB.prepare("UPDATE shop_wallet_orders SET partner_status=?1,updated_at=?2 WHERE order_code=?3 AND lower(status)='processing' AND refunded=0 AND admin_decision IS NULL")
    .bind(stage, new Date().toISOString(), orderCode).run();
}

async function handleShouldCareWebhook(request, env, url, origin) {
  const raw = await request.arrayBuffer();
  if (!(await verifyShouldCareSignature(env, raw, request.headers.get("X-ShouldCare-Signature")))) {
    console.log("SC_WEBHOOK sai chữ ký");
    return jsonRes({ status: false, message: "Chữ ký không hợp lệ" }, 401, origin);
  }
  let body = null;
  try { body = JSON.parse(new TextDecoder().decode(raw)); } catch {}
  if (!body || typeof body !== "object") return jsonRes({ status: false, message: "Body không hợp lệ" }, 400, origin);
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1" }, 503, origin);
  await ensureShopWalletOrdersTable(env);
  const ignore = (why) => { console.log("SC_WEBHOOK bỏ qua", why, body.order_code); return jsonRes({ status: true, ignored: why }, 200, origin); };
  const partnerCode = String(body.order_code || "").trim();
  if (!partnerCode) return ignore("thiếu mã đơn");
  // ref = mã đơn shop gắn trong webhook_url, dùng được cả khi webhook về trước phản hồi tạo đơn.
  const ref = String(url.searchParams.get("ref") || "").trim();
  const row = await env.DB.prepare(`SELECT * FROM shop_wallet_orders WHERE upper(${ref ? "order_code" : "partner_order_code"})=upper(?1) LIMIT 1`).bind(ref || partnerCode).first();
  if (!row) return ignore("không tìm thấy đơn");
  if ((row.partner_order_code && String(row.partner_order_code).toUpperCase() !== partnerCode.toUpperCase()) ||
      (body.username && String(body.username).toLowerCase() !== String(row.roblox_username).toLowerCase()) ||
      (Number(body.robux_amount) && Number(body.robux_amount) !== Number(row.robux_amount))) return ignore("không khớp đơn");
  if (row.admin_decision) return ignore("admin đã chốt");
  await env.DB.prepare("UPDATE shop_wallet_orders SET partner_order_code=COALESCE(NULLIF(partner_order_code,''),?1) WHERE order_code=?2").bind(partnerCode, row.order_code).run();
  const event = String(body.event || request.headers.get("X-ShouldCare-Event") || "").toLowerCase();
  if (event === "order.processing" || /processing/i.test(String(body.status || "")) || partnerStage(body.status)) {
    await savePartnerStage(env, row.order_code, partnerStage(body.raw_status, body.status) || "processing");
    return jsonRes({ status: true, stage: "updated" }, 200, origin);
  }

  // Giao dở: giữ đơn cho Admin hoàn phần chưa giao, tuyệt đối không tự hoàn 100%.
  const delivered = Number(body.delivered_robux) || 0;
  const total = Number(row.robux_amount);
  if (delivered > 0 && delivered < total) {
    if (Number(row.refunded || 0) === 1) return ignore("giao dở nhưng đơn đã hoàn trước đó");
    const hold = `Đơn giao được ${delivered}/${total} R$. Shop đang kiểm tra và ${PARTIAL_HOLD}.`;
    const note = `Đã giao ${delivered}/${total} R$. ${body.cancel_reason || body.message || ""}`.trim();
    await env.DB.prepare("UPDATE shop_wallet_orders SET status='processing',partner_status='processing',partner_note=?1,display_content=?1,supplier_content=?2,done_image=CASE WHEN ?3!='' THEN ?3 ELSE done_image END,raw_response=?4,updated_at=?5 WHERE order_code=?6 AND refunded=0")
      .bind(hold, note.slice(0, 1000), String(body.done_image || ""), JSON.stringify({ ...body, error_code: "PARTIALLY_DELIVERED" }).slice(0, 12000), new Date().toISOString(), row.order_code).run();
    if (shopStatusNeedsRefund(String(body.status || "")))
      await adminPartialRefund(env, row.order_code.toUpperCase(), Math.floor(Number(row.price_vnd) * (total - delivered) / total));
    return jsonRes({ status: true, held: true }, 200, origin);
  }
  const result = await syncSingleOrderFromPartner(env, row.order_code, body);
  return jsonRes({ status: true, updated: Boolean(result?.ok) }, 200, origin);
}

function normalizeOrderPath(pathname) {
  const map = {
    "/api/rates": "/api/shouldcare/rates",
    "/api/stock": "/api/shouldcare/stock",
    "/api/stock/detailed": "/api/shouldcare/stock/detailed",
    "/api/roblox/user": "/api/shouldcare/roblox/user",
    "/api/roblox/gamepasses": "/api/shouldcare/roblox/gamepasses",
    "/api/roblox/check-plus": "/api/shouldcare/roblox/check-plus",
    "/api/orders/robux-120h": "/api/shouldcare/orders/robux-120h",
    "/api/orders/robux-plus": "/api/shouldcare/orders/robux-plus",
    "/api/orders/1s": "/api/shouldcare/orders/robux-plus",
    "/api/orders/status": "/api/shouldcare/orders/status",
    "/api/orders/check-status": "/api/shouldcare/orders/check-status",
    "/api/partner/transactions": "/api/shouldcare/partner/transactions",
    "/api/partner/rates": "/api/shouldcare/partner/rates"
  };
  return map[pathname] || pathname;
}

async function ensureOrdersTable(env) {
  if (!hasDb(env)) return;
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS shouldcare_orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL,
      roblox_username TEXT NOT NULL,
      service_type TEXT NOT NULL,
      robux_amount INTEGER NOT NULL,
      price_vnd INTEGER NOT NULL,
      supplier TEXT NOT NULL DEFAULT '1',
      order_code TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      partner_note TEXT,
      done_image TEXT,
      raw_response TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `).run();
}

function parseTimestampSafe(val) {
  if (!val) return 0;
  const iso = Date.parse(String(val));
  if (!Number.isNaN(iso)) return iso;
  const m = String(val).match(/(\d{1,2}):(\d{2})(?::(\d{2}))?\s+(\d{1,2})[-/](\d{1,2})(?:[-/](\d{2,4}))?/);
  if (m) {
    const year = m[6] ? (m[6].length === 2 ? 2000 + Number(m[6]) : Number(m[6])) : new Date().getUTCFullYear();
    return Date.UTC(year, Number(m[5]) - 1, Number(m[4]), Number(m[1]), Number(m[2]), Number(m[3] || 0));
  }
  return 0;
}

function normalizeOrderRowForAdmin(row) {
  if (!row || typeof row !== "object") return null;
  const orderCode = String(row.order_code || row.partner_order_code || row.code || "").trim();
  const partnerOrderCode = String(row.partner_order_code || orderCode).trim();
  const webUser = String(row.web_username || row.account_username || row.owner_username || row.username || "guest").trim();
  const robloxUser = String(row.roblox_username || row.roblox || row.player || row.username || "-").trim();
  const serviceType = String(row.service_type || row.order_type || row.type || "robux").trim();
  const robuxAmount = Number(row.robux_amount ?? row.robux ?? row.amount ?? 0);
  const priceVnd = Math.round(Number(row.shop_price_vnd ?? row.price_vnd ?? row.total_vnd ?? 0));
  return {
    id: row.id ?? orderCode,
    order_code: orderCode || (row.id ? String(row.id) : ""),
    partner_order_code: partnerOrderCode || "",
    username: robloxUser,
    web_username: webUser,
    account_username: webUser,
    roblox_username: robloxUser,
    service_type: serviceType,
    order_type: serviceType,
    robux_amount: robuxAmount,
    price_vnd: priceVnd,
    shop_price_vnd: priceVnd,
    supplier: String(row.supplier || "1"),
    status: String(row.status || "pending"),
    refunded: Number(row.refunded || 0),
    partner_note: String(row.partner_note || row.note || row.message || (shopStatusIsCompleted(row.status) ? "Đơn của bạn đã hoàn tất!" : "")),
    supplier_content: String(row.supplier_content || row.partner_note || row.note || row.message || ""),
    display_content: String(row.display_content || (shopStatusIsCompleted(row.status) ? "Đơn của bạn đã hoàn tất!" : row.partner_note || row.note || row.message || "")),
    done_image: String(row.done_image || row.proof_image || row.evidence_image || row.image_url || row.image || ""),
    created_at: row.created_at || row.createdAt || new Date().toISOString(),
    updated_at: row.updated_at || row.updatedAt || row.created_at || new Date().toISOString()
  };
}


async function ensureShopWalletOrdersTable(env) {
  if (!hasDb(env)) throw new Error("Cần cấu hình D1 binding DB để xử lý ví an toàn.");
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS shop_wallet_orders (
      order_code TEXT PRIMARY KEY,
      client_request_id TEXT NOT NULL UNIQUE,
      web_username TEXT NOT NULL,
      roblox_username TEXT NOT NULL,
      service_type TEXT NOT NULL,
      robux_amount INTEGER NOT NULL CHECK(robux_amount > 0),
      price_vnd INTEGER NOT NULL CHECK(price_vnd > 0),
      gamepass_id TEXT,
      partner_order_code TEXT,
      status TEXT NOT NULL DEFAULT 'processing',
      partner_status TEXT,
      partner_note TEXT,
      supplier_content TEXT,
      display_content TEXT,
      done_image TEXT,
      refunded INTEGER NOT NULL DEFAULT 0 CHECK(refunded IN (0,1)),
      raw_response TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `).run();
  const migrations = [
    "ALTER TABLE shop_wallet_orders ADD COLUMN supplier_content TEXT",
    "ALTER TABLE shop_wallet_orders ADD COLUMN display_content TEXT",
    "ALTER TABLE shop_wallet_orders ADD COLUMN done_image TEXT",
    "ALTER TABLE shop_wallet_orders ADD COLUMN partner_order_code TEXT",
    "ALTER TABLE shop_wallet_orders ADD COLUMN partner_status TEXT",
    "ALTER TABLE shop_wallet_orders ADD COLUMN refunded INTEGER NOT NULL DEFAULT 0",
    "ALTER TABLE shop_wallet_orders ADD COLUMN unit_cost_vnd REAL",
    "ALTER TABLE shop_wallet_orders ADD COLUMN margin_note TEXT",
    "ALTER TABLE shop_wallet_orders ADD COLUMN supplier_source INTEGER NOT NULL DEFAULT 1"
  ];
  for (const sql of migrations) { try { await env.DB.prepare(sql).run(); } catch {} }
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS shop_order_refunds (
      order_id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      amount INTEGER NOT NULL CHECK(amount > 0),
      idempotency_key TEXT NOT NULL UNIQUE,
      reason TEXT,
      balance_after INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_shop_wallet_orders_user_created ON shop_wallet_orders(web_username, created_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_shop_wallet_orders_status ON shop_wallet_orders(status)").run();
}

function shopStatusIsCompleted(status) {
  // Chấp nhận cả trạng thái hệ thống trả về dạng câu: "Đơn hàng hoàn tất", "Order completed"...
  return orderStatusIsDone(status) || FINAL_NON_REFUND_STATUSES.has(normalizeOrderStatusUpper(status));
}
function shopStatusNeedsRefund(status) {
  const s = normalizeOrderStatusUpper(status);
  // Chỉ các trạng thái kết thúc mang nghĩa hủy/từ chối/hoàn được hệ thống trả về mới được hoàn.
  return ["CANCELLED", "CANCELED", "CANCEL", "REJECTED", "REFUND", "REFUNDED", "OUT_OF_STOCK", "FAILED", "FAIL", "ERROR", "HỦY", "HUỶ", "ĐÃ HỦY", "ĐÃ HUỶ", "HOÀN TIỀN", "THẤT BẠI"].includes(s);
}
function unwrapPartnerOrder(payload) {
  let d = payload && typeof payload === "object" ? payload : {};
  for (let i = 0; i < 5; i++) {
    const next = d.order || d.data;
    if (!next || typeof next !== "object" || next === d) break;
    d = next;
  }
  return d;
}
const PARTNER_ASSET_ORIGIN = (() => { try { return new URL(API_BASE).origin; } catch { return "https://shopshouldcare.com"; } })();

// Chấp nhận chuỗi URL, object {url|src|href|image_url|path} hoặc mảng của chúng; URL tương đối được ghép với domain hệ thống.
function normalizePartnerImageUrl(v) {
  if (Array.isArray(v)) {
    for (const item of v) { const u = normalizePartnerImageUrl(item); if (u) return u; }
    return "";
  }
  let s = v;
  if (s && typeof s === "object") s = s.url || s.src || s.href || s.image_url || s.path || "";
  s = String(s || "").trim();
  if (!s) return "";
  if (/^https?:\/\//i.test(s)) return s;
  if (s.startsWith("//")) return `https:${s}`;
  if (s.startsWith("/")) return `${PARTNER_ASSET_ORIGIN}${s}`;
  return "";
}
function pickPartnerImage(...candidates) {
  for (const c of candidates) { const u = normalizePartnerImageUrl(c); if (u) return u; }
  return "";
}

// "code": 503 / 400... là mã lỗi HTTP, không được lưu làm mã đơn hệ thống.
function orderCodeField(v) {
  return /^[1-5]\d\d$/.test(String(v ?? "")) ? undefined : v;
}

function extractPartnerOrderData(payload) {
  const root = payload && typeof payload === "object" ? payload : {};
  const d = unwrapPartnerOrder(root);
  const first = (...vals) => vals.find(v => v !== undefined && v !== null && String(v).trim() !== "");
  const code = first(d.partner_order_code, d.agency_order_code, d.supplier_order_code, d.shouldcare_order_id, d.external_id, d.order_code, d.order_id, orderCodeField(d.code), d.id, root.partner_order_code, root.agency_order_code, root.supplier_order_code, root.order_code, root.order_id, orderCodeField(root.code), root.id);
  const status = first(d.status, d.state, d.order_status, root.status, root.state, "processing");
  const rawStatus = first(d.raw_status, root.raw_status, "");
  // Hệ thống có thể trả status "failed" + raw_status "cancelled": cả hai đều là đơn bị hủy.
  const failed = shopStatusNeedsRefund(status) || shopStatusNeedsRefund(rawStatus);
  // Lý do hủy do hệ thống trả về (vd cancel_reason: "Tài khoản Roblox nhận đã đạt giới hạn nhận Robux...").
  const cancelReason = first(d.cancel_reason, d.reject_reason, d.refund_reason, d.failure_reason, d.fail_reason, d.error_reason, root.cancel_reason, root.reject_reason, root.refund_reason, root.failure_reason, root.fail_reason, "");
  // Ưu tiên message/content nghiệp vụ của hệ thống; giữ cả message ở root nếu data được bọc.
  const generic = first(d.content, d.partner_content, d.delivery_content, d.result, d.description, d.note, d.partner_note, d.message, d.error_message, d.error_description, d.detail, d.msg, root.content, root.message, root.error_message, root.error, root.detail, root.msg);
  // Đơn đã hủy: lý do hủy của hệ thống đứng đầu (không để thông báo "đã tạo đơn thành công" cũ che mất).
  const content = failed && cancelReason ? cancelReason : first(generic, cancelReason, "");
  const doneImgs = [d.done_image, d.done_images, d.done_files, d.proof_image, d.evidence_image, d.screenshot_url, d.proof_url, d.evidence_url, d.image_url, d.image, d.images, d.proof, root.done_image, root.proof_image, root.evidence_image, root.screenshot_url, root.proof_url, root.image_url, root.image];
  const cancelImgs = [d.cancel_image, d.cancel_images, d.cancel_files, root.cancel_image, root.cancel_images];
  const image = pickPartnerImage(...(failed ? [...cancelImgs, ...doneImgs] : [...doneImgs, ...cancelImgs]));
  return {
    code: String(code || "").trim(),
    status: String(status || "processing").trim(),
    raw_status: String(rawStatus || "").trim(),
    failed,
    cancel_reason: String(cancelReason || "").trim(),
    note: String((failed && cancelReason) ? cancelReason : (first(d.partner_note, d.note, d.message, d.error_message, content, "") || "")).trim(),
    content: String(content || "").trim(),
    image,
    raw: d
  };
}

// Đơn đã hủy/hoàn nhưng nội dung/ảnh lưu trong D1 còn là thông báo cũ ("Đã tạo đơn ... thành công") hoặc thiếu ảnh:
// đọc lại từ raw_response (phản hồi hệ thống đã lưu) để lấy ĐÚNG lý do hủy + ảnh bằng chứng của hệ thống.
function deriveAgentInfoFromStoredRaw(row) {
  if (!row || !row.raw_response) return null;
  let raw = row.raw_response;
  if (typeof raw === "string") { try { raw = JSON.parse(raw); } catch { return null; } }
  if (!raw || typeof raw !== "object") return null;
  const pd = extractPartnerOrderData(raw);
  if (!pd.failed || (!pd.content && !pd.image)) return null;
  return { content: pd.content, image: pd.image, status: pd.raw_status || pd.status };
}
function withStoredAgentInfo(row) {
  try {
    if (!row || !(Number(row.refunded || 0) === 1 || shopStatusNeedsRefund(row.status))) return row;
    const info = deriveAgentInfoFromStoredRaw(row);
    if (!info) return row;
    const out = { ...row };
    if (info.content) {
      out.supplier_content = info.content;
      const shown = getShopDisplayContent("cancelled", info.content, row.service_type) || info.content;
      out.display_content = shown;
      out.partner_note = shown;
    }
    if (info.image && !String(row.done_image || "").trim()) out.done_image = info.image;
    return out;
  } catch { return row; }
}
// Ghi bản đã sửa vào D1 (chỉ nội dung/ảnh; KHÔNG đổi trạng thái, KHÔNG hoàn tiền thêm lần nào).
async function persistStoredAgentInfo(env, row) {
  const next = withStoredAgentInfo(row);
  if (next === row) return null;
  const changed = ["supplier_content", "display_content", "partner_note", "done_image"].some((k) => String(next[k] || "") !== String(row[k] || ""));
  if (!changed) return null;
  await env.DB.prepare("UPDATE shop_wallet_orders SET supplier_content=?1, display_content=?2, partner_note=?3, done_image=?4 WHERE order_code=?5 AND refunded=1")
    .bind(String(next.supplier_content || ""), String(next.display_content || ""), String(next.partner_note || ""), String(next.done_image || ""), row.order_code).run();
  return await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
}
// Thông báo hệ thống trả về khi "Quỹ giao dịch của shop với đối tác (Nguồn 1) đang không đủ, xin hãy chọn nguồn khác hoặc đặt lại sau!"
// => hệ thống KHÔNG nhận đơn. Đơn Robux 120h sẽ hiển thị thông báo hết kho dễ hiểu thay cho nội dung gốc.
const ROBUX_120H_OUT_OF_STOCK_MESSAGE = "Robux 120h đang tạm hết kho vui lòng thử lại sau!";
function isKnownSourceFundShortageMessage(message) {
  const text = String(message || "").normalize("NFC").toLowerCase().replace(/\s+/g, " ").trim();
  if (!text) return false;
  return /quỹ giao dịch.{0,160}(?:đối tác|nguồn).{0,200}không đủ|(?:đối tác|nguồn).{0,160}quỹ.{0,80}không đủ|(?:chọn|chon) nguồn khác|chon nguon khac|quỹ.{0,80}nguồn.{0,80}không đủ/i.test(text);
}

function getShopDisplayContent(status, supplierContent, serviceType = "") {
  if (shopStatusIsCompleted(status)) return "Đơn của bạn đã hoàn tất!";
  const content = String(supplierContent || "").trim();
  if (/120/.test(String(serviceType || "")) && isKnownSourceFundShortageMessage(content)) return ROBUX_120H_OUT_OF_STOCK_MESSAGE;
  // Giữ thông báo Limit dễ hiểu, không để lỗi tra cứu mã đơn của endpoint
  // trạng thái hệ thống ghi đè thông báo nghiệp vụ đã nhận lúc tạo đơn.
  if (/(?:\blimit\b|giới hạn.{0,80}(?:nhận|robux)|robux.{0,80}giới hạn)/i.test(content)) {
    return "Tài khoản Roblox của bạn đã đạt giới hạn lượt nhận Robux. Vui lòng chờ khoảng 7 ngày để tiếp tục hoặc dùng tài khoản khác.";
  }
  return content;
}

// raw_status "queued" = hệ thống mới xếp hàng, CHƯA mua Gamepass: không giữ câu "Bot đang tiến hành mua Gamepass" lúc tạo đơn.
const ROBUX_120H_QUEUED_MESSAGE = "Đơn đang xếp hàng chờ khớp rate, chưa mua Gamepass. Nếu sau 7 ngày chưa khớp, đơn sẽ tự hủy và hoàn tiền.";
function applyQueuedContent(rawStatus, status, serviceType, content) {
  if (!/120/.test(String(serviceType || ""))) return content;
  const stale = content === ROBUX_120H_QUEUED_MESSAGE;
  if (shopStatusNeedsRefund(status)) return stale ? "Hệ thống đã hủy đơn." : content;
  if (shopStatusIsCompleted(status)) return stale ? "" : content;
  if (String(rawStatus || "").trim().toLowerCase() === "queued") return ROBUX_120H_QUEUED_MESSAGE;
  return stale ? "Hệ thống đang xử lý đơn." : content;
}

// Nhận diện phản hồi từ chối rõ ràng của Shouldcare. Không coi timeout/5xx hoặc
// thông báo mơ hồ là từ chối để tránh hoàn tiền cho đơn hệ thống đã nhận.
function isKnownRobuxPlusInsufficientFundMessage(message) {
  const text = String(message || "").toLowerCase().replace(/\s+/g, " ").trim();
  return /quỹ tự động của robux plus.{0,180}không đủ.{0,180}(?:đáp ứng|để đáp ứng).{0,100}đơn hàng|robux plus.{0,180}insufficient funds|insufficient funds.{0,120}robux plus/i.test(text);
}

function isExplicitPartnerRejection(httpStatus, payload, partnerData) {
  // Mã lỗi theo tài liệu hệ thống (partner/docs)
  const errCode = String(payload?.error_code || "").toUpperCase();
  if (errCode === "PARTIALLY_DELIVERED") return false; // đã giao một phần: giữ đơn để đối soát, không hoàn 100%
  if (["SUPPLIER_OUT_OF_FUNDS", "SUPPLIER_DISABLED", "PLUS_AUTO_DISABLED", "SUPPLIER_DISPATCH_FAILED"].includes(errCode)) return true;
  const statusText = normalizeOrderStatusUpper(partnerData?.status || "");
  if (shopStatusNeedsRefund(statusText)) return true;
  const root = payload && typeof payload === "object" ? payload : {};
  const d = unwrapPartnerOrder(root);
  const message = [d.message, d.error, d.error_message, d.note, d.content, d.description, d.detail, root.message, root.error, root.content, root.detail]
    .filter(v => v !== undefined && v !== null).map(v => String(v)).join(" ").toLowerCase();
  if (isKnownRobuxPlusInsufficientFundMessage(message)) return true;
  // Thông báo "Quỹ giao dịch ... (Nguồn 1) đang không đủ ..." có thể nằm ở bất kỳ trường nào của phản hồi.
  let payloadText = "";
  try { payloadText = JSON.stringify(payload || {}); } catch {}
  if (isKnownSourceFundShortageMessage(message) || isKnownSourceFundShortageMessage([partnerData?.content, partnerData?.note].join(" ")) || isKnownSourceFundShortageMessage(payloadText)) return true;
  const rejectionWords = /reject(?:ed|ion)?|declin(?:e|ed)|not accepted|cannot accept|can't accept|unable to accept|order not accepted|invalid (?:username|game ?pass|order)|insufficient(?: balance| funds| stock)?|not enough (?:balance|funds|stock|credit)|out of stock|sold out|\blimit(?:ed)?\b|giới hạn.{0,120}(?:nhận|robux|đơn)|đạt giới hạn|tài khoản.{0,100}giới hạn|không nhận(?: đơn)?|khong nhan(?: don)?|không đủ (?:số dư|tiền|quỹ|hàng)|khong du (?:so du|tien|quy|hang)|hết (?:hàng|quota)|het (?:hang|quota)|từ chối|tu choi|không hợp lệ|khong hop le|hết hàng|het hang|thất bại|that bai|đã hủy|da huy|cancel(?:led|ed)?|failed/i;
  if (rejectionWords.test(message)) return true;
  // 400/422/401/403 là phản hồi HTTP xác định rằng yêu cầu không được chấp nhận.
  // 404 không tự động hoàn vì có thể chỉ là sai endpoint kiểm tra trạng thái.
  if ([400, 401, 403, 422].includes(Number(httpStatus))) return true;
  return false;
}

// Hệ thống giao một phần: KHÔNG tự hoàn 100%, giữ "đang xử lý" để admin hoàn phần chưa giao.
const PARTIAL_HOLD = "sẽ hoàn phần chưa giao";
function partialDeliveryInfo(row, reason = "") {
  const want = Number(row.robux_amount), got = Number(String(row.raw_response || "").match(/"delivered_robux"\s*:\s*"?(\d+)/)?.[1] || 0);
  if (got > 0) return got < want ? { delivered: got, total: want } : { delivered: null };
  const text = [reason, row.supplier_content, row.partner_note, row.display_content, row.raw_response].join(" ").normalize("NFC");
  const m = text.match(/(?:đã giao|giao được)\s*([\d.,]+)\s*\/\s*([\d.,]+)\s*R/i);
  if (!m) return text.includes("PARTIALLY_DELIVERED") ? { delivered: null } : null;
  const [delivered, total] = [m[1], m[2]].map(v => Number(v.replace(/[.,]/g, "")));
  return delivered > 0 ? { delivered, total } : null;
}

async function adminPartialRefund(env, code, amount) {
  const row = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE upper(order_code)=?1 LIMIT 1").bind(code).first();
  if (!row || Number(row.refunded) || row.admin_decision || !String(row.display_content || "").includes(PARTIAL_HOLD))
    return { ok: false, message: "Đơn không ở trạng thái chờ hoàn một phần." };
  if (!Number.isSafeInteger(amount) || amount <= 0 || amount >= Number(row.price_vnd))
    return { ok: false, message: "Số tiền hoàn phải lớn hơn 0 và nhỏ hơn giá đơn." };
  try { await env.DB.prepare("ALTER TABLE shop_wallet_orders ADD COLUMN admin_decision TEXT").run(); } catch {}
  await env.DB.prepare("CREATE TRIGGER IF NOT EXISTS lock_shop_wallet_orders BEFORE UPDATE ON shop_wallet_orders WHEN OLD.admin_decision IS NOT NULL BEGIN SELECT RAISE(IGNORE); END").run();
  const part = partialDeliveryInfo(row) || {};
  const now = new Date().toISOString(), idem = `SHOP_REFUND_${row.order_code}`;
  const msg = `${part.delivered ? `Đơn giao được ${part.delivered}/${part.total} R$` : "Đơn giao được một phần"}. Shop đã hoàn ${amount.toLocaleString("vi-VN")}đ vào ví của bạn.`;
  await env.DB.batch([
    env.DB.prepare(`INSERT INTO shop_order_refunds (order_id, username, amount, idempotency_key, reason, balance_after, created_at)
      SELECT o.order_code, o.web_username, ?1, ?2, ?3, 0, ?4 FROM shop_wallet_orders o JOIN users u ON lower(u.username)=lower(o.web_username)
      WHERE o.order_code=?5 AND o.refunded=0 AND o.admin_decision IS NULL`).bind(amount, idem, msg, now, row.order_code),
    env.DB.prepare(`UPDATE users SET balance=balance+?1,updated_at=?2 WHERE lower(username)=lower(?3)
      AND EXISTS (SELECT 1 FROM shop_order_refunds WHERE idempotency_key=?4)
      AND EXISTS (SELECT 1 FROM shop_wallet_orders WHERE order_code=?5 AND admin_decision IS NULL)`).bind(amount, now, row.web_username, idem, row.order_code),
    env.DB.prepare("UPDATE shop_order_refunds SET balance_after=(SELECT balance FROM users WHERE lower(username)=lower(?1) LIMIT 1) WHERE idempotency_key=?2").bind(row.web_username, idem),
    env.DB.prepare(`INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at)
      SELECT u.username, r.amount, u.balance, 'refund', ?1, ?2, ?3 FROM users u JOIN shop_order_refunds r ON lower(r.username)=lower(u.username)
      WHERE r.idempotency_key=?2 AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE ref_code=?2 AND kind='refund')`)
      .bind(`Hoàn phần chưa giao (#${row.order_code})`, idem, now),
    // Giá và số Robux còn lại = phần thực giao, để lãi/doanh thu tính đúng.
    env.DB.prepare(`UPDATE shop_wallet_orders SET price_vnd=price_vnd-?1,robux_amount=?2,status='completed',partner_note=?3,display_content=?3,admin_decision='approve',updated_at=?4
      WHERE order_code=?5 AND refunded=0 AND admin_decision IS NULL AND EXISTS (SELECT 1 FROM shop_order_refunds WHERE idempotency_key=?6)`)
      .bind(amount, part.delivered || row.robux_amount, msg, now, row.order_code, idem)
  ]);
  return { ok: true, message: msg };
}

async function refundShopWalletOrderAtomic(env, orderCode, reason = "Hệ thống hủy/hoàn đơn", force = false) {
  await ensureShopWalletOrdersTable(env);
  const code = String(orderCode || "").trim().toUpperCase();
  if (!code) return { ok: false, message: "Thiếu mã đơn" };
  const row = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE upper(order_code)=?1 LIMIT 1").bind(code).first();
  if (!row) return { ok: false, message: "Không tìm thấy đơn Shop Miyano cần hoàn" };
  if (Number(row.refunded || 0) === 1) {
    const old = await env.DB.prepare("SELECT amount,balance_after,created_at FROM shop_order_refunds WHERE order_id=?1").bind(row.order_code).first();
    return { ok: true, already_refunded: true, amount: Number(old?.amount || row.price_vnd || 0), balance: Number(old?.balance_after || 0) };
  }
  const part = !row.admin_decision && partialDeliveryInfo(row, reason);
  if (part && (!force || part.delivered)) {
    const hold = `${part.delivered ? `Đơn giao được ${part.delivered}/${part.total} R$` : "Đơn mới giao được một phần"}. Shop đang kiểm tra và ${PARTIAL_HOLD}.`;
    await env.DB.prepare("UPDATE shop_wallet_orders SET status='processing',partner_note=?1,display_content=?1,updated_at=?2 WHERE order_code=?3 AND refunded=0")
      .bind(hold, new Date().toISOString(), row.order_code).run();
    // Hệ thống đã chốt hủy và báo rõ số giao: tự hoàn đúng phần chưa giao.
    if (part.total === Number(row.robux_amount) && (force || shopStatusNeedsRefund(row.status))) {
      const amount = Math.floor(Number(row.price_vnd) * (part.total - part.delivered) / part.total);
      const r = await adminPartialRefund(env, row.order_code.toUpperCase(), amount);
      const done = await env.DB.prepare("SELECT amount,balance_after FROM shop_order_refunds WHERE order_id=?1").bind(row.order_code).first();
      if (done) return { ok: true, partial: true, amount: Number(done.amount), balance: Number(done.balance_after || 0), message: r.message };
    }
    return { ok: false, held: true, message: hold };
  }
  if (shopStatusIsCompleted(row.status) || !shopStatusNeedsRefund(row.status)) {
    return { ok: false, message: "Chỉ hoàn tiền khi hệ thống đã xác nhận đơn bị hủy/từ chối/hoàn." };
  }
  const amount = Number(row.price_vnd);
  if (!Number.isSafeInteger(amount) || amount <= 0 || !row.web_username) return { ok: false, message: "Dữ liệu giá hoặc chủ đơn không hợp lệ; từ chối hoàn tiền." };
  const now = new Date().toISOString();
  const idem = `SHOP_REFUND_${row.order_code}`;
  const rawReason = String(reason || "Hệ thống hủy đơn").slice(0,500);
  // Nội dung gốc của hệ thống lưu ở sổ hoàn tiền; nội dung hiển thị cho khách là bản dễ hiểu (vd 120h hết kho).
  const shownReason = String(getShopDisplayContent("cancelled", rawReason, row.service_type) || rawReason).slice(0,500);
  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO shop_order_refunds (order_id, username, amount, idempotency_key, reason, balance_after, created_at)
        SELECT o.order_code, o.web_username, o.price_vnd, ?1, ?2, 0, ?3
        FROM shop_wallet_orders o JOIN users u ON lower(u.username)=lower(o.web_username)
        WHERE o.order_code=?4 AND o.refunded=0
          AND upper(o.status) NOT IN ('COMPLETED','COMPLETE','SUCCESS','DONE','DELIVERED','PAID_DONE','HOÀN THÀNH','HOÀN TẤT','THÀNH CÔNG')
          AND upper(o.status) IN ('CANCELLED','CANCELED','CANCEL','REJECTED','REFUND','REFUNDED','OUT_OF_STOCK','FAILED','FAIL','ERROR','HỦY','HUỶ','ĐÃ HỦY','ĐÃ HUỶ','HOÀN TIỀN','THẤT BẠI')
      `).bind(idem, rawReason, now, row.order_code),
      // Số tiền cộng vào ví lấy đúng từ bản ghi hoàn (= price_vnd của đơn): không dư, không thiếu.
      env.DB.prepare(`
        UPDATE users SET balance=balance+(SELECT amount FROM shop_order_refunds WHERE order_id=?3 AND idempotency_key=?4),updated_at=?1
        WHERE lower(username)=lower(?2)
          AND EXISTS (SELECT 1 FROM shop_order_refunds WHERE order_id=?3 AND idempotency_key=?4)
          AND EXISTS (SELECT 1 FROM shop_wallet_orders WHERE order_code=?3 AND refunded=0)
      `).bind(now, row.web_username, row.order_code, idem),
      env.DB.prepare(`
        UPDATE shop_order_refunds SET balance_after=(SELECT balance FROM users WHERE lower(username)=lower(?1) LIMIT 1)
        WHERE order_id=?2 AND idempotency_key=?3
      `).bind(row.web_username, row.order_code, idem),
      env.DB.prepare(`
        INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at)
        SELECT u.username, r.amount, u.balance, 'refund', ?1, ?2, ?3
        FROM users u JOIN shop_order_refunds r ON lower(r.username)=lower(u.username)
        WHERE r.order_id=?4 AND r.idempotency_key=?2
          AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE ref_code=?2 AND kind='refund')
      `).bind(`Hoàn tiền đơn bị hệ thống hủy (#${row.order_code})`, idem, now, row.order_code),
      env.DB.prepare(`
        UPDATE shop_wallet_orders SET refunded=1,status='refunded',partner_note=?1,display_content=?1,updated_at=?2
        WHERE order_code=?3 AND refunded=0
          AND EXISTS (SELECT 1 FROM shop_order_refunds WHERE order_id=?3 AND idempotency_key=?4)
      `).bind(shownReason, now, row.order_code, idem)
    ]);
  } catch (err) {
    const existing = await env.DB.prepare("SELECT amount,balance_after FROM shop_order_refunds WHERE order_id=?1").bind(row.order_code).first();
    if (existing) return { ok: true, already_refunded: true, amount: Number(existing.amount || 0), balance: Number(existing.balance_after || 0) };
    return { ok: false, message: `Không thể hoàn tiền an toàn: ${err?.message || "lỗi D1"}` };
  }
  const refund = await env.DB.prepare("SELECT amount,balance_after FROM shop_order_refunds WHERE order_id=?1").bind(row.order_code).first();
  if (!refund) return { ok: false, message: "Hệ thống chưa xác nhận hủy hoặc không thể xác minh tài khoản nhận hoàn." };
  // Admin tự hoàn (force) thì không phạt khách. Lỗi ở bước phạt không được làm hỏng việc hoàn tiền.
  if (!force) await penalizeFailedShopOrder(env, row, rawReason).catch((e) => console.log("anti-spam", e?.message));
  return { ok: true, already_refunded: false, amount: Number(refund.amount), balance: Number(refund.balance_after || 0) };
}

// Đơn đang kẹt "Đang xử lý" nhưng hệ thống đã báo không nhận đơn (vd quỹ Nguồn 1 không đủ), hoặc đã ở trạng thái hủy
// nhưng chưa được hoàn: chốt Hủy và hoàn đúng giá đơn ngay, không cần chờ thêm phản hồi từ hệ thống.
async function resolveStoredShopOrderRejection(env, row) {
  if (!row || Number(row.refunded || 0) === 1 || shopStatusIsCompleted(row.status)) return null;
  const partnerCode = String(row.partner_order_code || "").trim();
  const stored = String(row.supplier_content || row.partner_note || row.display_content || "").trim();
  const alreadyCancelled = shopStatusNeedsRefund(row.status);
  if (!alreadyCancelled && String(row.raw_response || "").includes("PARTIALLY_DELIVERED")) return null;
  const rejected = alreadyCancelled ||
    isKnownSourceFundShortageMessage(stored) || isKnownSourceFundShortageMessage(row.raw_response) ||
    (!partnerCode && (isKnownRobuxPlusInsufficientFundMessage(stored) || /(?:\blimit(?:ed)?\b|giới hạn.{0,100}(?:nhận|robux)|đạt giới hạn|tài khoản.{0,80}giới hạn)/i.test(stored)));
  if (!rejected) return null;
  const reason = stored || "Hệ thống xác nhận không nhận đơn";
  if (!alreadyCancelled) {
    const friendly = getShopDisplayContent("cancelled", reason, row.service_type) || reason;
    await env.DB.prepare("UPDATE shop_wallet_orders SET status='cancelled',partner_status='cancelled',partner_note=?1,display_content=?1,updated_at=?2 WHERE order_code=?3 AND refunded=0")
      .bind(friendly, new Date().toISOString(), row.order_code).run();
  }
  const refund = await refundShopWalletOrderAtomic(env, row.order_code, reason);
  const fresh = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
  return { refund, fresh };
}


// ===================== GIÁ ĐỘNG THEO GIÁ VỐN HỆ THỐNG (NGUỒN 1 / NGUỒN 2) =====================
// Giá bán = giá vốn của NGUỒN KHÁCH CHỌN (lấy từ /rates?supplier=N&plus_supplier=N) x (1 + lãi%), làm tròn LÊN tổng đơn.
// Cấu hình (biến môi trường, đều tùy chọn): PRICE_MARGIN_PCT_PLUS (mặc định 25),
// PRICE_MARGIN_PCT_120H (mặc định 27.32 → 70 R$ Robux 120h ≈ 10.000đ), PRICE_DRIFT_PCT (mặc định 2),
// REQUIRE_QUOTED_PRICE=1 (bắt buộc giao diện gửi quoted_price_vnd),
// COST_OVERRIDE_PLUS / COST_OVERRIDE_120H (giá vốn đ/R$ Nguồn 1 nhập tay), thêm hậu tố _S2 cho Nguồn 2.
const RATES_FRESH_MS = 15 * 1000;
const RATES_STALE_MAX_MS = 10 * 60 * 1000;
const RATES_FETCH_TIMEOUT_MS = 6000;
const RATES_KV_KEY = "pricing:rates:v2";
const SOURCE_IDS = [1, 2];
const PLUS_SOURCE_IDS = [1, 2, 3]; // Nguồn 3 chỉ có ở Robux 1s
const sourceIds = (kind) => kind === "plus" ? PLUS_SOURCE_IDS : SOURCE_IDS;

// Lãi % riêng cho từng gói (đã tăng tỷ giá): Robux 1s và Robux 120h.
const DEFAULT_MARGIN_PLUS_PCT = 25;
const DEFAULT_MARGIN_120H_PCT = 27.32;

// Đơn NHỎ: số Robux < ngưỡng thì đơn giá (đ/R$) cao hơn thêm % bên dưới; từ ngưỡng trở lên giữ NGUYÊN giá cũ.
// Chỉnh bằng biến môi trường: PRICE_SMALL_ORDER_THRESHOLD (mặc định 1000 R$), PRICE_SMALL_ORDER_EXTRA_PCT (mặc định 8 = +8%; đặt 0 để tắt).
const DEFAULT_SMALL_ORDER_THRESHOLD = 1000;
const DEFAULT_SMALL_ORDER_EXTRA_PCT = 8;

// Robux 1s (gói "plus") - đơn NHỎ (< ngưỡng) dùng GIÁ CỐ ĐỊNH theo từng nguồn, tính trên mỗi 50 R$:
//   - Nguồn có giá vốn RẺ NHẤT trong 2 nguồn: 13.000đ / 50 R$ (260đ/R$)
//   - Nguồn còn lại (giá vốn cao hơn):         14.000đ / 50 R$ (280đ/R$)
// Đơn từ ngưỡng trở lên (>= 1.000 R$) giữ NGUYÊN giá cũ (giá vốn + lãi%). Gói 120h không bị ảnh hưởng.
// Chỉnh bằng biến môi trường: PRICE_SMALL_PLUS_CHEAP_PER_50 (mặc định 13000), PRICE_SMALL_PLUS_HIGH_PER_50 (mặc định 14000).
const DEFAULT_SMALL_PLUS_CHEAP_PER_50 = 13000;
const DEFAULT_SMALL_PLUS_HIGH_PER_50 = 14000;
const SMALL_PLUS_UNIT_ROBUX = 50;

function getPricingConfig(env) {
  const num = (v, d, lo, hi) => {
    if (v === undefined || v === null || String(v).trim() === "") return d;
    const n = Number(v);
    return Number.isFinite(n) && n >= lo && n <= hi ? n : d;
  };
  return {
    marginPlusPct: num(env && env.PRICE_MARGIN_PCT_PLUS, DEFAULT_MARGIN_PLUS_PCT, 0, 500),
    margin120hPct: num(env && env.PRICE_MARGIN_PCT_120H, DEFAULT_MARGIN_120H_PCT, 0, 500),
    driftPct: num(env && env.PRICE_DRIFT_PCT, 2, 0, 50),
    requireQuoted: String((env && env.REQUIRE_QUOTED_PRICE) || "") === "1",
    smallOrderThreshold: Math.floor(num(env && env.PRICE_SMALL_ORDER_THRESHOLD, DEFAULT_SMALL_ORDER_THRESHOLD, 1, 1000000)),
    smallOrderExtraPct: num(env && env.PRICE_SMALL_ORDER_EXTRA_PCT, DEFAULT_SMALL_ORDER_EXTRA_PCT, 0, 100),
    smallPlusCheapPer50: num(env && env.PRICE_SMALL_PLUS_CHEAP_PER_50, DEFAULT_SMALL_PLUS_CHEAP_PER_50, 1, 10000000),
    smallPlusHighPer50: num(env && env.PRICE_SMALL_PLUS_HIGH_PER_50, DEFAULT_SMALL_PLUS_HIGH_PER_50, 1, 10000000)
  };
}

function marginForService(cfg, serviceKey) {
  return serviceKey === "plus" ? cfg.marginPlusPct : cfg.margin120hPct;
}

// Đơn giá đ/R$ hiển thị cho khách (làm tròn 4 số lẻ). Tổng đơn và giá /1k đều tính từ đúng số này
// để giao diện và Worker luôn ra cùng một con số.
function unitPriceVnd(cost, marginPct) {
  return Math.round(cost * (1 + marginPct / 100) * 10000) / 10000;
}

// Đơn giá áp dụng cho MỘT đơn cụ thể: đơn < ngưỡng thì cộng thêm % đơn nhỏ, đơn >= ngưỡng giữ đơn giá gốc.
// fixedSmallUnit (tùy chọn, đ/R$): nếu có và đơn < ngưỡng thì dùng giá cố định này (Robux 1s), bỏ qua +% đơn nhỏ.
// Giá Admin đặt là giá cho một gói gồm "số Robux bán" (mặc định 50 R$), vd 13.000đ = 55 R$.
// Chỉ đổi số Robux mà để trống giá thì số tiền tự động (đ / 50) được áp cho số Robux mới.
const PRICE_PACK_ROBUX = 50;
// Tự set giá: lời từ 2.000đ mỗi 50 R$, giá gói làm tròn lên 500đ.
const followPackPrice = (cost50, qty) => Math.ceil((cost50 + 2000) * qty / 50 / 500 - 1e-9) * 500;
function unitPriceForOrder(cost, marginPct, robux, cfg, fixedSmallUnit = null, admin = null) {
  const base = unitPriceVnd(cost, marginPct);
  const r = Math.floor(Number(robux) || 0);
  const small = Boolean(cfg) && r > 0 && r < cfg.smallOrderThreshold;
  // Giá Admin đặt được ưu tiên hơn giá tự động
  const set = admin && r > 0 ? (small ? admin.s : admin.b) : null;
  const qty = admin && r > 0 ? (small ? admin.sq : admin.bq) : null;
  if (admin?.follow && r > 0) {
    const q = qty > 0 ? qty : PRICE_PACK_ROBUX;
    return followPackPrice(Math.ceil(cost * 50 - 1e-6), q) / q;
  }
  if (set > 0) return set / (qty > 0 ? qty : PRICE_PACK_ROBUX);
  let auto = base;
  if (small && fixedSmallUnit > 0) auto = Math.round(fixedSmallUnit * 10000) / 10000;
  else if (small && cfg.smallOrderExtraPct > 0) auto = Math.round(base * (1 + cfg.smallOrderExtraPct / 100) * 10000) / 10000;
  return qty > 0 ? Math.ceil(auto * PRICE_PACK_ROBUX - 1e-6) / qty : auto;
}

function pkgToServiceKey(pkgOrService) {
  return /plus/i.test(String(pkgOrService || "")) ? "plus" : "120h";
}

function parseSourceId(raw, fallback = 1) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const m = String(raw).trim().match(/^(?:ngu[oồ]n|source|supplier|n|s)?[\s_-]*([123])$/i);
  return m ? Number(m[1]) : null;
}

// Giá vốn hợp lý khoảng 50–2000 đ/R$. Nếu hệ thống ghi theo 1000 R$ (50.000–2.000.000) thì tự quy đổi.
function normalizeUnitCost(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return null;
  if (n >= 50 && n <= 2000) return n;
  if (n >= 50000 && n <= 2000000) return n / 1000;
  return null;
}

function normKeyToken(k) {
  return String(k).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/gi, "d").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

function collectNumericLeaves(node, path, out, depth = 0) {
  if (depth > 8 || node === null || node === undefined) return;
  if (typeof node === "number" || (typeof node === "string" && node.trim() !== "" && Number.isFinite(Number(node)))) {
    out.push({ path, value: Number(node) });
    return;
  }
  if (Array.isArray(node)) {
    node.forEach((item, i) => {
      const label = item && typeof item === "object" ? (item.source ?? item.nguon ?? item.id ?? item.key ?? item.name ?? i) : i;
      collectNumericLeaves(item, `${path}_${normKeyToken(label)}`, out, depth + 1);
    });
    return;
  }
  if (typeof node === "object") {
    for (const [k, v] of Object.entries(node)) collectNumericLeaves(v, `${path}_${normKeyToken(k)}`, out, depth + 1);
  }
}

const SERVICE_PATH_RE = { plus: /(?:^|_)(?:robux_)?plus(?:_|$)|(?:^|_)1s(?:_|$)/, "120h": /120h|(?:^|_)120(?:_|$)|h120/ };

// Phản hồi /rates của MỘT nguồn (đã gọi với supplier=N): lấy giá vốn mỗi gói, không cần dấu hiệu nguồn trong khóa.
function parseSingleSupplierRates(payload) {
  const leaves = [];
  collectNumericLeaves(payload, "", leaves);
  const nameOk = /rate|price|gia|cost|von|per_robux|per_1k|1k|vnd/;
  const nameBad = /usd|min|max|stock|fund|balance|quota|limit|count|time|date/;
  const out = { plus: null, "120h": null };
  for (const svc of ["plus", "120h"]) {
    const cands = leaves.filter(l => SERVICE_PATH_RE[svc].test(l.path) && nameOk.test(l.path) && !nameBad.test(l.path) && normalizeUnitCost(l.value));
    const best = cands.find(l => /vnd|1k/.test(l.path)) || cands[0];
    if (best) out[svc] = normalizeUnitCost(best.value);
  }
  return out;
}

// Phản hồi /rates chứa CẢ HAI nguồn trong cùng một JSON (khóa có "source/nguon/supplier 1|2").
function parseMultiSourceRates(payload) {
  const leaves = [];
  collectNumericLeaves(payload, "", leaves);
  const srcRe = { 1: /(?:source|nguon|src|supplier)s?_?1(?:_|$)|(?:^|_)[sn]1(?:_|$)/, 2: /(?:source|nguon|src|supplier)s?_?2(?:_|$)|(?:^|_)[sn]2(?:_|$)/ };
  const nameOk = /rate|price|gia|cost|von|per_robux|per_1k|1k|vnd/;
  const nameBad = /usd|min|max|stock|fund|balance|quota|limit|count|time|date/;
  const out = { 1: { plus: null, "120h": null }, 2: { plus: null, "120h": null } };
  for (const svc of ["plus", "120h"]) {
    for (const src of SOURCE_IDS) {
      const hit = leaves.find(l => SERVICE_PATH_RE[svc].test(l.path) && srcRe[src].test(l.path) && (nameOk.test(l.path) || srcRe[src].test(l.path.split("_").slice(-2).join("_"))) && !nameBad.test(l.path) && normalizeUnitCost(l.value));
      if (hit) out[src][svc] = normalizeUnitCost(hit.value);
    }
  }
  return out;
}

// Đọc ĐÚNG cấu trúc /rates trong tài liệu hệ thống (shopshouldcare.com/partner/docs):
//  - Robux Plus: data.robux_plus.suppliers[n]  (cost_vnd_per_1000 = giá vốn thật trừ ví; không có thì rate_vnd_per_1000)
//  - Robux 120H: data.suppliers[n] (hoặc data.robux_120h khi data.supplier == n)
// Trước đây parser tự đoán theo tên khóa nên gói 1s của Nguồn 2 bị lấy nhầm giá Nguồn 1.
function pickUnitCost(obj) {
  if (!obj || typeof obj !== "object") return null;
  return normalizeUnitCost(obj.cost_vnd_per_1000) || normalizeUnitCost(obj.rate_vnd_per_1000) || normalizeUnitCost(obj.rate_vnd_per_unit) || null;
}

function parseDocumentedRates(payload, n) {
  const out = { plus: null, "120h": null };
  const d = payload && typeof payload === "object" ? (payload.data && typeof payload.data === "object" ? payload.data : payload) : null;
  if (!d) return out;
  const key = String(n);
  out.plus = pickUnitCost(d.robux_plus && d.robux_plus.suppliers ? d.robux_plus.suppliers[key] : null);
  const selected = String(d.supplier || (d.robux_120h && d.robux_120h.supplier) || "") === key;
  out["120h"] = pickUnitCost(d.suppliers ? d.suppliers[key] : null) || (selected ? pickUnitCost(d.robux_120h) : null);
  return out;
}

function source3Stock(row) {
  if (!row) return null;
  const st = String(row.status || "").toLowerCase();
  if (row.available === false || /hết|out|unavail|off|bảo trì|maint/.test(st)) return 0;
  const v = Number(row.total_stock);
  if (v > 0) return Math.floor(v);
  return v === 0 && !(row.available === true || /sẵn|ready|active|ok|on/.test(st)) ? 0 : null;
}

function parsePlusStock(payload, n) {
  const d = payload && typeof payload === "object" ? (payload.data && typeof payload.data === "object" ? payload.data : payload) : null;
  const row = d && d.robux_plus && d.robux_plus.suppliers ? d.robux_plus.suppliers[String(n)] : null;
  if (row && (row.available === false || row.enabled === false)) return 0; // hệ thống tắt nguồn
  if (n === 3) return source3Stock(row);
  const v = row ? Number(row.total_stock) : NaN;
  return Number.isFinite(v) && v >= 0 ? Math.floor(v) : parseStockPayload(payload);
}

// Tồn kho (R$): lấy số có khóa giống "stock/available/remaining", bỏ các khóa min/max/giá.
function parseStockPayload(payload) {
  const leaves = [];
  collectNumericLeaves(payload, "", leaves);
  const bad = /min|max|price|rate|fund|order|count|time|date|id$/;
  const cands = leaves.filter(l => /stock|available|remaining|con_lai|quantity|so_luong/.test(l.path) && !bad.test(l.path) && l.value >= 0 && Number.isFinite(l.value));
  const best = cands.find(l => /stock/.test(l.path)) || cands[0];
  return best ? Math.floor(best.value) : null;
}

function withTimeout(promise, ms) {
  return Promise.race([promise, new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), ms))]);
}

async function fetchSupplierRaw(env, n) {
  const q = `supplier=${n}&plus_supplier=${n}`;
  const [rates, stockPlus, stock120] = await Promise.allSettled([
    withTimeout(callShouldCare(env, `/rates?${q}`, { method: "GET" }), RATES_FETCH_TIMEOUT_MS),
    withTimeout(callShouldCare(env, `/stock?service=plus&supplier=${n}`, { method: "GET" }), RATES_FETCH_TIMEOUT_MS),
    withTimeout(callShouldCare(env, `/stock?supplier=${n}`, { method: "GET" }), RATES_FETCH_TIMEOUT_MS)
  ]);
  const val = (r) => (r.status === "fulfilled" && r.value && r.value.ok && !(r.value.data && r.value.data.status === false)) ? r.value.data : null;
  return { rates: val(rates), stockPlus: val(stockPlus), stock120: val(stock120) };
}

function buildSnapshot(raw1, raw2, raw3) {
  const raws = { 1: raw1, 2: raw2 };
  const costs = { 1: { plus: null, "120h": null }, 2: { plus: null, "120h": null } };
  const sameBody = raw1.rates && raw2.rates && JSON.stringify(raw1.rates) === JSON.stringify(raw2.rates);
  if (sameBody) {
    // Máy chủ bỏ qua tham số supplier: giá của cả hai nguồn phải nằm chung trong một phản hồi.
    const multi = parseMultiSourceRates(raw1.rates);
    costs[1] = multi[1]; costs[2] = multi[2];
  } else {
    for (const n of SOURCE_IDS) if (raws[n].rates) costs[n] = parseSingleSupplierRates(raws[n].rates);
  }
  // Ưu tiên đúng cấu trúc trong tài liệu; chỉ khi thiếu mới dùng giá do parser đoán ở trên.
  for (const n of SOURCE_IDS) {
    const doc = raws[n].rates ? parseDocumentedRates(raws[n].rates, n) : null;
    if (doc) {
      if (doc.plus) costs[n].plus = doc.plus;
      if (doc["120h"]) costs[n]["120h"] = doc["120h"];
    }
  }
  const sources = {};
  for (const n of SOURCE_IDS) {
    sources[n] = {
      plus: { cost: costs[n].plus, stock: raws[n].stockPlus ? parsePlusStock(raws[n].stockPlus, n) : null },
      "120h": { cost: costs[n]["120h"], stock: raws[n].stock120 ? parseStockPayload(raws[n].stock120) : null }
    };
  }
  // Nguồn 3 (chỉ Robux 1s): lấy đúng giá và tình trạng hệ thống công bố
  const cost3 = [raw3.rates, raw1.rates].map(r => r && parseDocumentedRates(r, 3)?.plus).find(Boolean) || null;
  const stock3 = raw3.stockPlus || raw1.stockPlus;
  sources[3] = { plus: { cost: cost3, stock: stock3 ? parsePlusStock(stock3, 3) : null }, "120h": { cost: null, stock: null } };
  return sources;
}

function snapshotHasAnyCost(sources) {
  return SOURCE_IDS.some(n => sources[n].plus.cost || sources[n]["120h"].cost);
}

async function fetchRatesFromAgent(env) {
  const [raw1, raw2, raw3] = await Promise.all(PLUS_SOURCE_IDS.map(n => fetchSupplierRaw(env, n)));
  const sources = buildSnapshot(raw1, raw2, raw3);
  // Ghi log phản hồi kho gốc của hệ thống khi shop đọc ra 0/không rõ, để đối chiếu
  for (const n of SOURCE_IDS) if (!(sources[n].plus.stock > 0)) console.log("STOCK_RAW", n, JSON.stringify([raw1, raw2][n - 1].stockPlus).slice(0, 1500));
  if (!snapshotHasAnyCost(sources)) throw new Error("rates_unparseable");
  return sources;
}

// Trả { sources, stale, ageMs } hoặc null nếu không có giá nào dùng được (kể cả giá lưu gần nhất ≤ 10 phút).
async function getLiveRates(env) {
  const now = Date.now();
  const mem = globalThis.__miyanoRatesV2;
  if (mem && now - mem.at < RATES_FRESH_MS) return { sources: mem.sources, stale: false, ageMs: now - mem.at };
  try {
    const sources = await fetchRatesFromAgent(env);
    const entry = { at: now, sources };
    globalThis.__miyanoRatesV2 = entry;
    if (now - (globalThis.__miyanoRatesKvAt || 0) > 5 * 60 * 1000) { // tiết kiệm lượt ghi KV
      globalThis.__miyanoRatesKvAt = now;
      await safeKvPut(env, RATES_KV_KEY, JSON.stringify(entry), { expirationTtl: 3600 });
    }
    return { sources, stale: false, ageMs: 0 };
  } catch {}
  let last = mem && now - mem.at <= RATES_STALE_MAX_MS ? mem : null;
  if (!last) {
    const kv = await safeKvGet(env, RATES_KV_KEY, "json");
    if (kv && kv.sources && Number.isFinite(kv.at) && now - kv.at <= RATES_STALE_MAX_MS) last = kv;
  }
  return last ? { sources: last.sources, stale: true, ageMs: now - last.at } : null;
}

// Thông tin một nguồn cho một gói: { cost, stock, available }. Giá nhập tay (nếu có) thay cho /rates.
function getSourceInfo(env, rates, serviceKey, source) {
  const base = serviceKey === "plus" ? "COST_OVERRIDE_PLUS" : "COST_OVERRIDE_120H";
  const ov = normalizeUnitCost(env && env[base + (source > 1 ? "_S" + source : "")]);
  const row = rates && rates.sources && rates.sources[source] ? rates.sources[source][serviceKey] : null;
  const cost = ov || (row ? row.cost : null) || null;
  const stock = row && Number.isFinite(row.stock) ? row.stock : null;
  let available = Boolean(cost);
  if (available && stock !== null) available = serviceKey === "plus" ? stock >= MIN_PLUS_ROBUX : stock > 0;
  return { cost, stock, available };
}

function priceForOrder(unitCost, robux, marginPct, cfg, fixedSmallUnit = null, admin = null) {
  return Math.ceil(unitPriceForOrder(unitCost, marginPct, robux, cfg, fixedSmallUnit, admin) * robux - 1e-6);
}
async function getAdminPrices(env) {
  if (!hasDb(env)) return {};
  try {
    const r = await env.DB.prepare("SELECT k, v FROM shop_prices").all();
    return Object.fromEntries((r.results || []).map((x) => [x.k, Number(x.v)]));
  } catch (e) {
    if (/no such table/i.test(String(e?.message))) return {};
    throw e; // lỗi D1 thì dừng, không tự bán sai giá
  }
}
const adminPrice = (set, key, n) => ({ s: set[`${key}:${n}:s`], b: set[`${key}:${n}:b`], sq: set[`${key}:${n}:sq`], bq: set[`${key}:${n}:bq`], follow: set["robux:follow"] === 1 });
// Số Robux mua tối thiểu theo từng nguồn: Admin chỉ nâng lên được, không hạ dưới mức gốc của gói.
const minFloor = (key) => key === "plus" ? MIN_PLUS_ROBUX : MIN_120H_ROBUX;
const minRobuxFor = (set, key, n) => Math.max(minFloor(key), set[`${key}:${n}:min`] || 0);

// Đơn giá cố định (đ/R$) cho đơn nhỏ của Robux 1s theo NGUỒN: nguồn rẻ nhất (giá vốn thấp nhất) -> 13k/50 R$, nguồn còn lại -> 14k/50 R$.
// Chỉ so sánh giữa các nguồn đang có giá vốn; nguồn duy nhất có giá được coi là rẻ nhất. Hai nguồn bằng giá thì cùng 13k.
function plusSmallFixedUnit(env, rates, source, cfg) {
  const costs = {};
  for (const n of PLUS_SOURCE_IDS) {
    const c = getSourceInfo(env, rates, "plus", n).cost;
    if (c) costs[n] = c;
  }
  const mine = costs[source];
  if (!mine) return null;
  const cheapest = Math.min(...SOURCE_IDS.map(n => costs[n]).filter(Boolean)); // giữ nguyên giá Nguồn 1, 2
  const per50 = mine <= cheapest + 1e-9 ? cfg.smallPlusCheapPer50 : cfg.smallPlusHighPer50;
  return per50 / SMALL_PLUS_UNIT_ROBUX;
}

async function handleShopQuoteRoute(request, env, url, origin) {
  const path = url.pathname.replace(/\/+$/, "");
  if (path !== "/api/shop/quote" || request.method !== "GET") return null;
  const cfg = getPricingConfig(env);
  const rates = await getLiveRates(env);
  const set = await getAdminPrices(env);
  const out = {};
  for (const key of ["plus", "120h"]) {
    const srcs = {};
    let defaultSource = null;
    for (const n of sourceIds(key)) {
      const info = getSourceInfo(env, rates, key, n);
      const adm = adminPrice(set, key, n);
      const minRobux = minRobuxFor(set, key, n);
      // Nguồn 1s còn ít hơn mức mua tối thiểu thì coi như hết hàng
      if (key === "plus" && info.stock !== null && info.stock < minRobux) info.available = false;
      const u = info.cost ? unitPriceForOrder(info.cost, marginForService(cfg, key), cfg.smallOrderThreshold, cfg, null, adm) : null;
      // Giá cho đơn nhỏ (< ngưỡng): cao hơn u thêm smallOrderExtraPct%. u vẫn là giá cho đơn từ ngưỡng trở lên.
      const fixedSmall = key === "plus" ? plusSmallFixedUnit(env, rates, n, cfg) : null;
      const us = info.cost ? unitPriceForOrder(info.cost, marginForService(cfg, key), 1, cfg, fixedSmall, adm) : null;
      srcs[n] = { small_price_per_50_vnd: us ? Math.ceil(us * 50 - 1e-6) : null, available: info.available, unit_price_vnd: u, price_per_1k_vnd: u ? Math.ceil(u * 1000 - 1e-6) : null, small_unit_price_vnd: us, small_price_per_1k_vnd: us ? Math.ceil(us * 1000 - 1e-6) : null, stock_robux: info.stock };
      const packS = adm.sq || PRICE_PACK_ROBUX, packB = adm.bq || PRICE_PACK_ROBUX;
      Object.assign(srcs[n], { min_robux: minRobux, small_pack_robux: packS, small_pack_price_vnd: us ? Math.ceil(us * packS - 1e-6) : null, pack_robux: packB, pack_price_vnd: u ? Math.ceil(u * packB - 1e-6) : null });
      if (info.available && defaultSource === null) defaultSource = n;
    }
    out[key] = { available: defaultSource !== null, default_source: defaultSource || 1, unit_price_vnd: srcs[defaultSource || 1].unit_price_vnd, min_robux: srcs[defaultSource || 1].min_robux, sources: srcs };
  }
  const pkg = String(url.searchParams.get("package") || url.searchParams.get("pkg") || "").toLowerCase();
  const robux = Math.floor(Number(url.searchParams.get("robux") || 0));
  const body = { status: true, closed: closedMap(set), quoted_at: new Date().toISOString(), valid_for_seconds: Math.round(RATES_FRESH_MS / 1000), stale: Boolean(rates && rates.stale), small_order: { threshold: cfg.smallOrderThreshold, extra_pct: cfg.smallOrderExtraPct }, prices: out,
    vsphone: Object.fromEntries(Object.entries(VSPHONE_PLANS).map(([id, p]) => [id, { label: p.label, price_vnd: vsphoneUnitPrice(set, id) }])) };
  if ((pkg === "plus" || pkg === "120h") && Number.isSafeInteger(robux) && robux > 0) {
    const source = parseSourceId(url.searchParams.get("source") ?? url.searchParams.get("supplier"), out[pkg].default_source);
    const info = source ? getSourceInfo(env, rates, pkg, source) : { cost: null };
    if (!info.cost) return jsonRes({ status: false, code: "PRICING_UNAVAILABLE", message: "Tạm thời chưa lấy được giá. Vui lòng thử lại sau ít phút.", prices: out }, 503, origin);
    body.package = pkg;
    body.robux = robux;
    body.source = source;
    body.min_robux = minRobuxFor(set, pkg, source);
    body.price_vnd = priceForOrder(info.cost, robux, marginForService(cfg, pkg), cfg, pkg === "plus" ? plusSmallFixedUnit(env, rates, source, cfg) : null, adminPrice(set, pkg, source));
  }
  return jsonRes(body, 200, origin);
}

// ===== Chống spam đơn Robux =====
const SHOP_COOLDOWN_SEC = 10;       // giãn cách giữa 2 đơn (chặn bấm liên tục, nhiều tab)
const SHOP_AFTER_FAIL_SEC = 180;    // đơn vừa bị hoàn: chờ 3 phút
const SHOP_FAIL_LIMIT = 3;          // lỗi 3 lần...
const SHOP_FAIL_WINDOW_SEC = 3600;  // ...trong 1 giờ
const SHOP_BAN_SEC = 3600;          // thì khóa mua 1 giờ
const SHOP_OOS_LOCK_SEC = 900;      // hết quỹ/hết hàng: khóa nguồn 15 phút

async function getShopLock(env, key) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS rate_limits (k TEXT PRIMARY KEY, n INTEGER, reset_at INTEGER)").run();
  const now = Math.floor(Date.now() / 1000);
  const r = await env.DB.prepare("SELECT n, reset_at FROM rate_limits WHERE k=?1 AND reset_at>?2").bind(key, now).first();
  return r ? { value: Number(r.n), left: Number(r.reset_at) - now } : null;
}

// Đặt/gia hạn khóa; nếu khóa còn hiệu lực thì giữ giá trị nhỏ nhất (mức R$ thấp nhất đã bị từ chối).
async function setShopLock(env, key, value, sec) {
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS rate_limits (k TEXT PRIMARY KEY, n INTEGER, reset_at INTEGER)").run();
  await env.DB.prepare("INSERT INTO rate_limits VALUES (?1, ?2, ?3) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN reset_at <= ?4 THEN ?2 ELSE MIN(n, ?2) END, reset_at = ?3")
    .bind(key, value, now + sec, now).run();
}

// Chạy một lần sau mỗi đơn được hoàn tiền (lúc tạo đơn, đồng bộ hoặc tự quét).
async function penalizeFailedShopOrder(env, row, reason) {
  const user = String(row.web_username).toLowerCase();
  await setShopLock(env, `shopwait:${user}`, 1, SHOP_AFTER_FAIL_SEC);
  const fails = await env.DB.prepare("SELECT COUNT(*) AS n FROM shop_order_refunds WHERE lower(username)=?1 AND created_at>=?2")
    .bind(user, new Date(Date.now() - SHOP_FAIL_WINDOW_SEC * 1000).toISOString()).first();
  if (Number(fails?.n || 0) >= SHOP_FAIL_LIMIT && !(await getShopLock(env, `shopban:${user}`))) {
    await setShopLock(env, `shopban:${user}`, 1, SHOP_BAN_SEC);
  }
  // Đơn cũ mới được đồng bộ không phản ánh tình trạng kho hiện tại nên không khóa nguồn.
  if (Date.now() - Date.parse(row.created_at) > SHOP_OOS_LOCK_SEC * 1000) return;
  const text = `${reason || ""} ${row.supplier_content || ""} ${row.raw_response || ""}`.normalize("NFC");
  if (!/tạm hết|hết hàng|hết kho|quỹ[\s\S]{0,250}không đủ|out[ _]of[ _](stock|funds)/i.test(text)) return;
  const pkg = row.service_type === "robux-plus" ? "plus" : "120h";
  await setShopLock(env, `oos:${pkg}:${Number(row.supplier_source || 1)}`, Number(row.robux_amount), SHOP_OOS_LOCK_SEC);
}

async function handleShopWalletOrderRoutes(request, env, url, origin) {
  const path = url.pathname.replace(/\/+$/, "");
  if (path !== "/api/shop/orders/create" && path !== "/api/shop/orders/sync") return null;
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1 DB; đã khóa mua hàng để bảo vệ số dư." }, 503, origin);
  await ensureAuthTables(env);
  await ensureShopWalletOrdersTable(env);
  const token = extractBearerToken(request);
  const sess = await getSessionFromToken(env, token);
  if (!sess) return jsonRes({ status: false, message: "Bạn phải đăng ký hoặc đăng nhập mới được mua hàng." }, 401, origin);
  const account = await findUserByIdentifier(env, sess.username);
  if (!account) return jsonRes({ status: false, message: "Không tìm thấy tài khoản ví hợp lệ." }, 401, origin);

  if (path === "/api/shop/orders/create" && request.method === "POST") {
    if (!getShouldCareApiKey(env)) return jsonRes({ status: false, message: "Shop chưa cấu hình SHOULDCARE_API_KEY; không nhận đơn để tránh trừ tiền khi không thể gửi hệ thống." }, 503, origin);
    const body = await readJsonBody(request);
    if (!body || typeof body !== "object") return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    const requestId = String(body.client_request_id || request.headers.get("Idempotency-Key") || request.headers.get("X-Idempotency-Key") || "").trim();
    if (!/^[A-Za-z0-9_-]{12,100}$/.test(requestId)) return jsonRes({ status: false, message: "Thiếu mã yêu cầu mua hàng hợp lệ." }, 400, origin);

    const robloxUsername = String(body.roblox_username || body.username || "").trim();
    const pkg = String(body.package || body.pkg || "").toLowerCase();
    const robuxRaw = Number(body.robux_amount ?? body.robux);
    const robux = Math.floor(robuxRaw);
    const min = pkg === "plus" ? MIN_PLUS_ROBUX : (pkg === "120h" ? MIN_120H_ROBUX : 0);
    const gamepassId = String(body.gamepass_id || "").trim();
    if (!robloxUsername || robloxUsername.length > 32 || !/^[A-Za-z0-9_]{3,32}$/.test(robloxUsername) || !min || !Number.isSafeInteger(robuxRaw) || robuxRaw !== robux || robux < min || robux > 1000000) {
      return jsonRes({ status: false, message: "Username Roblox, gói hoặc số Robux không hợp lệ." }, 400, origin);
    }
    if (pkg === "120h" && (!/^\d{1,20}$/.test(gamepassId) || !Number.isSafeInteger(Number(gamepassId)) || Number(gamepassId) <= 0)) {
      return jsonRes({ status: false, message: "Game Pass ID không hợp lệ." }, 400, origin);
    }
    const source = parseSourceId(body.supplier ?? body.source, 1);
    if (!source || !sourceIds(pkgToServiceKey(pkg)).includes(source)) return jsonRes({ status: false, message: "Nguồn không hợp lệ cho gói này." }, 400, origin);
    if (pkg === "plus" && source === 3 && robux % 10 !== 0) return jsonRes({ status: false, code: "INVALID_STEP", message: "Nguồn 3 chỉ nhận số Robux chia hết cho 10 (ví dụ 500, 510). Số dư của bạn chưa bị trừ." }, 400, origin);

    // Gửi lại cùng mã yêu cầu: trả đơn cũ, không tính lại giá (giá có thể đã đổi từ lúc đặt).
    const previous = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE client_request_id=?1 LIMIT 1").bind(requestId).first();
    if (previous) {
      if (String(previous.web_username).toLowerCase() !== String(sess.username).toLowerCase() || previous.roblox_username.toLowerCase() !== robloxUsername.toLowerCase() || Number(previous.robux_amount) !== robux || Number(previous.supplier_source || 1) !== source || previous.service_type !== (pkg === "plus" ? "robux-plus" : "robux-120h")) {
        return jsonRes({ status: false, message: "Mã yêu cầu đã được sử dụng cho một đơn khác." }, 409, origin);
      }
      const current = await findUserByIdentifier(env, sess.username);
      return jsonRes({ status: true, duplicate: true, order: previous, balance: Number(current?.balance || 0) }, 200, origin);
    }

    // Chống spam đơn (kiểm tra trước khi trừ ví, không tạo đơn).
    const buyer = String(sess.username).toLowerCase();
    const ban = await getShopLock(env, `shopban:${buyer}`);
    if (ban) {
      return jsonRes({ status: false, code: "TOO_MANY_FAILED_ORDERS", retry_after: ban.left, message: `Bạn có ${SHOP_FAIL_LIMIT} đơn lỗi trong 1 giờ nên tạm khóa mua. Thử lại sau ${Math.ceil(ban.left / 60)} phút. Số dư của bạn chưa bị trừ.` }, 429, origin);
    }
    const wait = await getShopLock(env, `shopwait:${buyer}`);
    if (wait) {
      return jsonRes({ status: false, code: "WAIT_AFTER_REFUND", retry_after: wait.left, message: `Đơn trước vừa bị hoàn, vui lòng đợi ${wait.left} giây rồi mua lại. Số dư của bạn chưa bị trừ.` }, 429, origin);
    }
    const oos = await getShopLock(env, `oos:${pkg}:${source}`);
    if (oos && robux >= oos.value) {
      return jsonRes({ status: false, code: "SOURCE_OUT_OF_STOCK", source, locked_from_robux: oos.value, retry_after: oos.left, message: `Nguồn ${source} đang tạm hết hàng cho đơn từ ${oos.value.toLocaleString("vi-VN")} R$. Thử lại sau ${Math.ceil(oos.left / 60)} phút, giảm số lượng hoặc chọn nguồn khác. Số dư của bạn chưa bị trừ.` }, 409, origin);
    }

    const priceSet = await getAdminPrices(env);
    const minRobux = minRobuxFor(priceSet, pkgToServiceKey(pkg), source);
    if (priceSet[`closed:${pkgToServiceKey(pkg)}`] === 1) return jsonRes({ status: false, code: "SERVICE_CLOSED", message: "Dịch vụ đang tạm đóng để bảo trì. Vui lòng quay lại sau." }, 503, origin);
    if (robux < minRobux) {
      return jsonRes({ status: false, code: "BELOW_MIN_ROBUX", source, min_robux: minRobux, message: `Nguồn ${source} yêu cầu mua tối thiểu ${minRobux.toLocaleString("vi-VN")} R$. Số dư của bạn chưa bị trừ.` }, 400, origin);
    }

    // Giá là nguồn sự thật duy nhất ở Worker: giá vốn Nguồn 1 hiện tại + lãi%. Bỏ qua mọi giá từ trình duyệt;
    // quoted_price_vnd chỉ dùng để phát hiện giá đã đổi so với lúc khách xem, không dùng để tính tiền.
    const pricingCfg = getPricingConfig(env);
    const liveRates = await getLiveRates(env);
    const srcInfo = getSourceInfo(env, liveRates, pkgToServiceKey(pkg), source);
    const unitCost = srcInfo.cost;
    if (!unitCost) {
      return jsonRes({ status: false, code: "PRICING_UNAVAILABLE", message: "Tạm thời chưa lấy được giá từ hệ thống nên chưa nhận đơn. Số dư của bạn chưa bị trừ, vui lòng thử lại sau ít phút." }, 503, origin);
    }
    if (pkg === "plus" && srcInfo.stock !== null && robux > srcInfo.stock) {
      return jsonRes({ status: false, code: "SOURCE_OUT_OF_STOCK", source, stock_robux: srcInfo.stock, message: `Nguồn ${source} hiện chỉ còn ${srcInfo.stock.toLocaleString("vi-VN")} R$. Vui lòng giảm số lượng hoặc chọn nguồn khác. Số dư của bạn chưa bị trừ.` }, 409, origin);
    }
    const tierLimit = await getTierLimit(env, pkg, source);
    if (tierLimit && robux > tierLimit.max) {
      return jsonRes({ status: false, code: "ABOVE_MAX_PER_ORDER", source, max_robux: tierLimit.max, message: `Nguồn ${source} hiện chỉ nhận tối đa ${tierLimit.max.toLocaleString("vi-VN")} R$ một đơn. Vui lòng giảm số lượng hoặc chọn nguồn khác. Số dư của bạn chưa bị trừ.` }, 400, origin);
    }
    const adm = adminPrice(priceSet, pkgToServiceKey(pkg), source);
    const fixedByAdmin = adm.follow || (robux < pricingCfg.smallOrderThreshold ? adm.s : adm.b) > 0;
    const price = priceForOrder(unitCost, robux, marginForService(pricingCfg, pkgToServiceKey(pkg)), pricingCfg, pkgToServiceKey(pkg) === "plus" ? plusSmallFixedUnit(env, liveRates, source, pricingCfg) : null, adm);
    if (!Number.isSafeInteger(price) || price <= 0) return jsonRes({ status: false, message: "Không tính được giá đơn hợp lệ." }, 400, origin);
    const quotedRaw = body.quoted_price_vnd ?? body.quoted_price;
    if (quotedRaw === undefined || quotedRaw === null || quotedRaw === "") {
      if (pricingCfg.requireQuoted) return jsonRes({ status: false, code: "QUOTE_REQUIRED", message: "Vui lòng tải lại trang để xem giá mới nhất trước khi mua.", new_price_vnd: price }, 409, origin);
    } else {
      const quoted = Number(quotedRaw);
      if (!Number.isSafeInteger(quoted) || quoted <= 0) return jsonRes({ status: false, message: "Giá đã báo không hợp lệ." }, 400, origin);
      if (Math.abs(price - quoted) / quoted * 100 > (fixedByAdmin ? 0 : pricingCfg.driftPct)) {
        return jsonRes({ status: false, code: "PRICE_CHANGED", message: "Giá đã thay đổi so với lúc bạn xem. Vui lòng xác nhận lại giá mới. Số dư của bạn chưa bị trừ.", old_price_vnd: quoted, new_price_vnd: price }, 409, origin);
      }
    }

    // Robux 120H: tự dò place_id của Gamepass qua /roblox/gamepasses (Nguồn 2 bắt buộc, nếu thiếu hệ thống trả MISSING_PLACE_OR_OWNER).
    // Dò TRƯỚC khi trừ ví để đơn không dò được sẽ không bao giờ bị trừ tiền.
    let placeId = null;
    if (pkg === "120h") {
      const bodyPlace = Number(body.place_id);
      if (Number.isSafeInteger(bodyPlace) && bodyPlace > 0) placeId = bodyPlace;
      try {
        const gp = await withTimeout(callShouldCare(env, `/roblox/gamepasses?username=${encodeURIComponent(robloxUsername)}`, { method: "GET" }), 8000);
        const list = Array.isArray(gp.data?.data?.gamepasses) ? gp.data.data.gamepasses : [];
        const found = list.find((g) => String(g.id) === gamepassId);
        if (found && Number(found.place_id) > 0) placeId = Number(found.place_id);
      } catch (_) { /* giữ placeId từ body nếu có */ }
      if (!placeId && source === 2) {
        return jsonRes({ status: false, code: "MISSING_PLACE_ID", message: `Không tìm thấy Gamepass ${gamepassId} đang bán công khai của @${robloxUsername} nên chưa tạo đơn Nguồn 2. Số dư của bạn chưa bị trừ.` }, 400, origin);
      }
    }

    // Mỗi tài khoản chỉ được tạo 1 đơn trong SHOP_COOLDOWN_SEC giây (chặn cả bấm liên tục và nhiều tab).
    if (await countLimit(env, `shop:${String(sess.username).toLowerCase()}`, SHOP_COOLDOWN_SEC, true) > 1) {
      return jsonRes({ status: false, code: "COOLDOWN", message: `Vui lòng đợi ${SHOP_COOLDOWN_SEC} giây rồi đặt đơn tiếp. Số dư của bạn chưa bị trừ.` }, 429, origin);
    }

    const orderCode = await shopCode(env, "RBX_");
    const now = new Date().toISOString();
    try {
      // Một batch D1: chỉ khi trừ ví thành công mới tạo order + ledger.
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET balance=balance-?1,updated_at=?2 WHERE lower(username)=lower(?3) AND balance>=?1 AND balance>=0")
          .bind(price, now, sess.username),
        env.DB.prepare(`
          INSERT INTO shop_wallet_orders
          (order_code,client_request_id,web_username,roblox_username,service_type,robux_amount,price_vnd,gamepass_id,status,created_at,updated_at,unit_cost_vnd,supplier_source)
          SELECT ?1,?2,?3,?4,?5,?6,?7,?8,'processing',?9,?9,?10,?11 WHERE changes()>0
        `).bind(orderCode, requestId, sess.username, robloxUsername, pkg === "plus" ? "robux-plus" : "robux-120h", robux, price, gamepassId || null, now, unitCost, source),
        env.DB.prepare(`
          INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at)
          SELECT username,?1,balance,'shop_order',?2,?3,?4 FROM users
          WHERE lower(username)=lower(?5) AND EXISTS (SELECT 1 FROM shop_wallet_orders WHERE order_code=?3)
        `).bind(-price, `Thanh toán đơn ${orderCode}`, orderCode, now, sess.username)
      ]);
    } catch (err) {
      const duplicate = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE client_request_id=?1 LIMIT 1").bind(requestId).first();
      if (duplicate && String(duplicate.web_username).toLowerCase() === String(sess.username).toLowerCase()) {
        const current = await findUserByIdentifier(env, sess.username);
        return jsonRes({ status: true, duplicate: true, order: duplicate, balance: Number(current?.balance || 0) }, 200, origin);
      }
      return jsonRes({ status: false, message: "Không thể ghi nhận thanh toán an toàn; vui lòng tải lại số dư trước khi thử lại." }, 500, origin);
    }
    const reservedOrder = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1 LIMIT 1").bind(orderCode).first();
    if (!reservedOrder) return jsonRes({ status: false, code: "INSUFFICIENT_BALANCE", message: "Số dư ví không đủ." }, 409, origin);
    const balanceAfterDebit = Number((await findUserByIdentifier(env, sess.username))?.balance || 0);

    const partnerPath = pkg === "plus" ? "/orders/robux-plus" : "/orders/robux-120h";
    const partnerPayload = {
      agency: "SHOULD", supplier: String(source), plus_supplier: String(source), username: robloxUsername,
      robux_amount: robux, robux, package: pkg, mode: pkg === "plus" ? "auto" : "120h",
      gamepass_id: pkg === "120h" ? Number(gamepassId) : null,
      ...(pkg === "120h" && placeId ? { place_id: placeId } : {}),
      client_order_id: orderCode, idempotency_key: orderCode,
      webhook_url: `${String(env.PUBLIC_WORKER_URL || "").trim().replace(/\/+$/, "") || new URL(request.url).origin}${SC_WEBHOOK_PATH}?ref=${orderCode}`
    };
    try {
      let partner = await callShouldCare(env, partnerPath, { method: "POST", body: partnerPayload });
      let pd = extractPartnerOrderData(partner.data);
      const explicitReject = isExplicitPartnerRejection(partner.status, partner.data, pd) ||
        (partner.ok && (partner.data?.status === false || partner.data?.success === false)) ||
        (Number(partner.status) >= 400 && Number(partner.status) < 500);
      // Có mã hệ thống vẫn có thể là đơn bị từ chối/hủy; không dùng việc có mã để bỏ qua hoàn tiền.
      if (explicitReject) {
        const rawMsg = String(pd.content || pd.note || partner.data?.error || partner.data?.message || "Hệ thống xác nhận không nhận đơn").slice(0,500);
        const displayMsg = getShopDisplayContent("cancelled", rawMsg, pkg === "plus" ? "robux-plus" : "robux-120h");
        const msg = displayMsg || rawMsg;
        await env.DB.prepare("UPDATE shop_wallet_orders SET partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status='cancelled',partner_status='cancelled',partner_note=?2,supplier_content=?2,display_content=?3,done_image=CASE WHEN ?4!='' THEN ?4 ELSE done_image END,raw_response=?5,updated_at=?6 WHERE order_code=?7 AND refunded=0")
          .bind(pd.code, msg, displayMsg, pd.image, JSON.stringify(partner.data || {}).slice(0,12000), new Date().toISOString(), orderCode).run();
        const refund = await refundShopWalletOrderAtomic(env, orderCode, msg);
        const saved = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(orderCode).first();
        const current = await findUserByIdentifier(env, sess.username);
        return jsonRes({ status: true, order: saved, refunded: refund.ok, refund, balance: Number(current?.balance ?? balanceAfterDebit), message: refund.ok ? "Hệ thống không nhận đơn; đơn đã chuyển sang Hủy/Hoàn tiền và số dư đã được cập nhật." : "Hệ thống không nhận đơn; đang xử lý hoàn tiền, vui lòng đồng bộ lại." }, 200, origin);
      }
      if (!partner.ok || partner.data?.status === false || partner.data?.success === false) {
        // 5xx, timeout hoặc phản hồi mâu thuẫn: giữ tiền/đơn ở processing để đối soát, không hoàn nhầm.
        const agencyMessage = String(pd.content || pd.note || partner.data?.message || partner.data?.error || "Đang chờ hệ thống xác minh kết quả; Shop chưa tự hoàn tiền.").slice(0,1000);
        const displayMessage = getShopDisplayContent("processing", agencyMessage, pkg === "plus" ? "robux-plus" : "robux-120h");
        await env.DB.prepare("UPDATE shop_wallet_orders SET partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),partner_note=?2,supplier_content=?2,display_content=?3,done_image=CASE WHEN ?4!='' THEN ?4 ELSE done_image END,raw_response=?5,updated_at=?6 WHERE order_code=?7")
          .bind(pd.code, agencyMessage, displayMessage, pd.image, JSON.stringify(partner.data || {}).slice(0,12000), new Date().toISOString(), orderCode).run();
      } else {
        let status = pd.status || "processing";
        const stage = shopStatusIsCompleted(status) || shopStatusNeedsRefund(status) ? "" : partnerStage(pd.raw_status, status);
        if (stage) status = "processing";
        const supplierContent = applyQueuedContent(pd.raw_status, status, pkg === "plus" ? "robux-plus" : "robux-120h", pd.content || pd.note || "");
        const displayContent = getShopDisplayContent(status, supplierContent, pkg === "plus" ? "robux-plus" : "robux-120h");
        await env.DB.prepare(`
          UPDATE shop_wallet_orders SET
            partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),
            status=?2,partner_status=?2,
            partner_note=?3,
            supplier_content=?4,
            display_content=?5,
            done_image=CASE WHEN ?6!='' THEN ?6 ELSE done_image END,
            raw_response=?7,updated_at=?8
          WHERE order_code=?9 AND refunded=0 AND upper(status)='PROCESSING' AND instr(COALESCE(display_content,''),?10)=0
        `).bind(pd.code, status, displayContent || supplierContent, supplierContent, displayContent, pd.image, JSON.stringify(partner.data || {}).slice(0,12000), new Date().toISOString(), orderCode, PARTIAL_HOLD).run();
        await savePartnerStage(env, orderCode, stage);
        if (shopStatusNeedsRefund(status)) await refundShopWalletOrderAtomic(env, orderCode, supplierContent || "Hệ thống xác nhận hủy đơn");

      }
      const saved = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(orderCode).first();
      const current = await findUserByIdentifier(env, sess.username);
      return jsonRes({ status: true, order: saved, balance: Number(current?.balance ?? balanceAfterDebit) }, 200, origin);
    } catch (err) {
      await env.DB.prepare("UPDATE shop_wallet_orders SET status='processing',partner_status='processing',partner_note=?1,supplier_content=?1,display_content=?1,updated_at=?2 WHERE order_code=?3 AND refunded=0")
        .bind("Đang chờ hệ thống xác minh kết quả. Không đặt lại đơn để tránh trùng và không tự hoàn tiền khi chưa có xác nhận.", new Date().toISOString(), orderCode).run();
      const saved = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(orderCode).first();
      return jsonRes({ status: true, uncertain: true, order: saved, balance: balanceAfterDebit, message: "Đơn đã ghi nhận và đang chờ xác minh từ hệ thống." }, 200, origin);
    }
  }

  if (path === "/api/shop/orders/sync" && request.method === "POST") {
    const body = await readJsonBody(request) || {};
    const code = String(body.order_code || "").trim().toUpperCase();
    if (!code) return jsonRes({ status: false, message: "Thiếu mã đơn" }, 400, origin);
    const row = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE upper(order_code)=?1 AND lower(web_username)=lower(?2) LIMIT 1").bind(code, sess.username).first();
    if (!row) return jsonRes({ status: false, message: "Không tìm thấy đơn thuộc tài khoản của bạn." }, 404, origin);
    if (row.service_type === "bf_gamepass") {
      const synced = await syncGamepassOrder(env, row);
      return jsonRes({ status: true, order: synced.order || row, balance: Number((await findUserByIdentifier(env, sess.username))?.balance || 0) }, 200, origin);
    }
    if (row.admin_decision || String(row.display_content || "").includes(PARTIAL_HOLD)) return jsonRes({ status: true, order: row, balance: Number((await findUserByIdentifier(env, sess.username))?.balance || 0) }, 200, origin);
    if (Number(row.refunded || 0) === 1) {
      const fixedRow = (await persistStoredAgentInfo(env, row)) || row;
      return jsonRes({ status: true, order: fixedRow, balance: Number((await findUserByIdentifier(env,sess.username))?.balance || 0) }, 200, origin);
    }
    // Hệ thống đã báo không nhận đơn (hoặc đơn đã hủy mà chưa hoàn): chốt Hủy + hoàn đúng giá đơn ngay.
    const stuck = await resolveStoredShopOrderRejection(env, row);
    if (stuck) {
      const userNow = await findUserByIdentifier(env, sess.username);
      return jsonRes({ status: true, order: stuck.fresh, refunded: stuck.refund.ok, refund: stuck.refund, balance: Number(userNow?.balance || 0) }, 200, origin);
    }
    if (!getShouldCareApiKey(env)) return jsonRes({ status: true, pending: true, order: row, message: "Chưa cấu hình kết nối hệ thống." }, 200, origin);
    // Chỉ tra cứu bằng mã đơn thật do hệ thống cấp. Dùng mã nội bộ MYN-...
    // thường khiến API hệ thống trả 404 "không tìm thấy đơn" và làm mất nội dung Limit.
    const partnerCode = String(row.partner_order_code || "").trim();
    if (!partnerCode) {
      return jsonRes({ status: true, pending: true, order: row, message: "Đơn chưa có mã hệ thống để tra cứu; giữ nguyên phản hồi khi đặt đơn." }, 200, origin);
    }
    let partner = null;
    const forced = await forcePartnerCheck(env, partnerCode, row.status);
    for (const endpoint of [
      `/orders/status?order_code=${encodeURIComponent(partnerCode)}`,
      null,
      `/orders/status?order_id=${encodeURIComponent(partnerCode)}`
    ]) {
      try {
        const result = endpoint ? await callShouldCare(env, endpoint, { method: "GET" }) : forced;
        if (!result) continue;
        // 4xx/404 hoặc thông báo "không tìm thấy đơn" từ endpoint tra cứu
        // không phải xác nhận đơn bị từ chối. Không ghi đè nội dung đang lưu.
        const lookupText = JSON.stringify(result.data || {}).toLowerCase();
        if (result.status >= 400 || /không tìm thấy đơn|khong tim thay don|order not found|not found/.test(lookupText)) continue;
        if (result.data && isExplicitPartnerRejection(result.status, result.data, extractPartnerOrderData(result.data))) {
          partner = result;
          break;
        }
        if (result.ok && result.data && result.data.status !== false) {
          partner = result;
          break;
        }
      } catch {}
    }
    if (!partner) return jsonRes({ status: true, pending: true, order: row, message: "Hệ thống chưa trả kết quả mới." }, 200, origin);
    const pd = extractPartnerOrderData(partner.data);
    const rejected = isExplicitPartnerRejection(partner.status, partner.data, pd);
    let status = rejected ? "cancelled" : (pd.status || row.status);
    const stage = shopStatusIsCompleted(status) || shopStatusNeedsRefund(status) ? "" : partnerStage(pd.raw_status, status);
    if (stage) status = "processing";
    const supplierContent = applyQueuedContent(pd.raw_status, status, row.service_type, pd.content || pd.note ||
      String(partner.data?.error || partner.data?.message || partner.data?.raw || "").trim() ||
      row.supplier_content || (rejected ? "Hệ thống xác nhận không nhận đơn" : ""));
    const displayContent = getShopDisplayContent(status, supplierContent, row.service_type);
    const now = new Date().toISOString();
    await env.DB.prepare(`
      UPDATE shop_wallet_orders SET
        partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status=?2,partner_status=?2,
        partner_note=?3,supplier_content=?4,display_content=?5,
        done_image=CASE WHEN ?6!='' THEN ?6 ELSE done_image END,
        raw_response=?7,updated_at=?8 WHERE order_code=?9
    `).bind(pd.code, status, displayContent || supplierContent, supplierContent, displayContent, pd.image, JSON.stringify(partner.data || {}).slice(0,12000), now, row.order_code).run();
    await savePartnerStage(env, row.order_code, stage);
    let refund = null;
    if (shopStatusNeedsRefund(status)) refund = await refundShopWalletOrderAtomic(env, code, supplierContent || "Hệ thống xác nhận hủy đơn");

    const fresh = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    const userNow = await findUserByIdentifier(env, sess.username);
    return jsonRes({ status: true, order: fresh, refund, balance: Number(userNow?.balance || 0) }, 200, origin);
  }
  return null;
}

async function deleteOrderKvEntriesForUser(env, username, orderCodes = []) {
  const kv = getKvBinding(env);
  if (!kv || typeof kv.list !== "function" || typeof kv.delete !== "function") {
    return { deleted: 0, scanned: 0, available: false };
  }
  const owner = String(username || "").replace(/^@+/, "").trim().toLowerCase();
  const exactCodes = new Set((orderCodes || []).map(x => String(x || "").trim().toLowerCase()).filter(Boolean));
  const prefixes = ["order:", "orders:", "shop:order:", "shop:orders:", "shop_order:", "shop_orders:", "miyano:order:", "miyano:orders:", "miyano_order:", "miyano_orders:", "order_", "orders_"];
  let deleted = 0;
  let scanned = 0;
  const seen = new Set();
  for (const prefix of prefixes) {
    let cursor;
    for (let page = 0; page < 20; page++) {
      let batch;
      try { batch = await kv.list({ prefix, cursor, limit: 1000 }); } catch { break; }
      for (const item of (batch?.keys || [])) {
        const key = String(item?.name || "");
        if (!key || seen.has(key)) continue;
        seen.add(key); scanned++;
        let value = null;
        try { value = await kv.get(key, "json"); } catch {}
        if (value == null) continue;
        const records = Array.isArray(value) ? value : (Array.isArray(value.orders) ? value.orders : null);
        if (records) {
          const belongs = records.some(o => String(o?.web_username || o?.account_username || o?.owner_username || o?.owner || o?.username || "").replace(/^@+/, "").toLowerCase() === owner);
          if (!belongs) continue;
          const remaining = records.filter(o => String(o?.web_username || o?.account_username || o?.owner_username || o?.owner || o?.username || "").replace(/^@+/, "").toLowerCase() !== owner);
          if (Array.isArray(value)) {
            if (remaining.length) await kv.put(key, JSON.stringify(remaining)); else { await kv.delete(key); deleted++; }
          } else {
            const next = { ...value, orders: remaining };
            await kv.put(key, JSON.stringify(next));
          }
          continue;
        }
        if (typeof value === "object") {
          const recordOwner = String(value.web_username || value.account_username || value.owner_username || value.owner || value.username || "").replace(/^@+/, "").toLowerCase();
          const recordCode = String(value.order_code || value.partner_order_code || value.id || "").toLowerCase();
          if (recordOwner === owner || exactCodes.has(recordCode)) {
            await kv.delete(key); deleted++;
          }
        }
      }
      if (batch?.list_complete || !batch?.cursor) break;
      cursor = batch.cursor;
    }
  }
  // Exact per-order keys are also checked in case their key prefix differs.
  for (const code of exactCodes) {
    for (const key of [`order:${code}`, `miyano:order:${code}`, `miyano_order:${code}`]) {
      if (seen.has(key)) continue;
      try { await kv.delete(key); deleted++; } catch {}
    }
  }
  return { deleted, scanned, available: true };
}

async function handleAdminDeleteAllOrders(request, env, origin) {
  if (request.method !== "POST") return jsonRes({ status: false, message: "Method không được hỗ trợ." }, 405, origin);
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1 DB; không thể xóa đơn thật." }, 503, origin);
  await ensureAuthTables(env);
  await ensureShopWalletOrdersTable(env);
  await ensureOrdersTable(env);
  await ensureVsphoneWalletOrdersTable(env);
  await ensureBlox(env);
  await ensureOrderDiscordLogTable(env);
  const sess = await getSessionFromToken(env, extractBearerToken(request));
  if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
  if (String(sess.username || "").replace(/^@+/, "").trim().toLowerCase() !== "dobinhl") {
    return jsonRes({ status: false, message: "Chỉ tài khoản dobinhl được phép xóa toàn bộ đơn." }, 403, origin);
  }
  const confirmBody = await readJsonBody(request) || {};
  if (String(confirmBody.confirm_username || "").trim().toLowerCase() !== "dobinhl") {
    return jsonRes({ status: false, message: "Thiếu xác nhận xóa thật. Hãy nhập chính xác dobinhl." }, 400, origin);
  }
  const rows = await env.DB.prepare("SELECT order_code FROM shop_wallet_orders WHERE lower(web_username)='dobinhl' UNION SELECT order_code FROM vsphone_wallet_orders WHERE lower(web_username)='dobinhl'").all();
  const codes = (rows?.results || []).map(r => r.order_code).filter(Boolean);
  // Xóa đơn thật khỏi mọi bảng lịch sử; giữ nguyên tài khoản, số dư và sổ giao dịch ví để đối soát.
  const d1Shop = await env.DB.prepare("DELETE FROM shop_wallet_orders WHERE lower(web_username)='dobinhl'").run();
  const d1Vsphone = await env.DB.prepare("DELETE FROM vsphone_wallet_orders WHERE lower(web_username)='dobinhl'").run();
  const d1Legacy = await env.DB.prepare("DELETE FROM shouldcare_orders WHERE lower(username)='dobinhl'").run();
  const d1Blox = await env.DB.prepare("DELETE FROM blox_accounts WHERE lower(buyer)='dobinhl'").run();
  if (codes.length) {
    const marks = codes.map(() => '?').join(',');
    await env.DB.prepare(`DELETE FROM order_discord_log WHERE upper(order_code) IN (${marks})`).bind(...codes.map(c => String(c).toUpperCase())).run();
  }
  const kvResult = await deleteOrderKvEntriesForUser(env, "dobinhl", codes);
  const memory = getMemoryAuthStore();
  const before = memory.orders.length;
  const remainingMemoryOrders = memory.orders.filter(o => String(o?.web_username || o?.account_username || o?.owner_username || o?.username || "").replace(/^@+/, "").toLowerCase() !== "dobinhl");
  memory.orders.splice(0, memory.orders.length, ...remainingMemoryOrders);
  return jsonRes({
    status: true,
    message: kvResult.available
      ? "Đã xóa dữ liệu đơn hàng thật của tài khoản dobinhl khỏi D1 và đã quét KV."
      : "Đã xóa đơn trong D1; Worker chưa có KV binding nên chưa thể xác nhận dọn KV.",
    deleted: {
      d1_shop_wallet_orders: Number(d1Shop?.meta?.changes || 0),
      d1_vsphone_wallet_orders: Number(d1Vsphone?.meta?.changes || 0),
      d1_legacy_orders: Number(d1Legacy?.meta?.changes || 0),
      d1_blox_accounts: Number(d1Blox?.meta?.changes || 0),
      kv_keys: kvResult.deleted,
      memory_orders: before - memory.orders.length
    },
    kv_available: kvResult.available
  }, 200, origin);
}

async function listOrdersFromD1AndKv(env, { limit = 500, username = "" } = {}) {
  if (!hasDb(env)) return [];
  await ensureShopWalletOrdersTable(env);
  const safeLimit = Math.min(1000, Math.max(1, Number(limit) || 500));
  const cleanUser = String(username || "").replace(/^@+/, "").trim().toLowerCase();
  const q = cleanUser
    ? env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE lower(web_username)=?1 ORDER BY created_at DESC LIMIT ?2").bind(cleanUser, safeLimit)
    : env.DB.prepare("SELECT * FROM shop_wallet_orders ORDER BY created_at DESC LIMIT ?1").bind(safeLimit);
  const res = await q.all();
  const rows = Array.isArray(res?.results) ? res.results : [];
  const gp = rows.some((x) => x.service_type === "bf_gamepass") ? await withTimeout(bfItems(env), 4000).catch(() => []) : [];
  return rows.map(r0 => { const r = withStoredAgentInfo(r0); return ({
    ...r,
    id: r.order_code,
    username: r.roblox_username,
    account_username: r.web_username,
    owner_username: r.web_username,
    order_type: r.service_type,
    shop_price_vnd: Number(r.price_vnd || 0),
    ...(r.service_type === "bf_gamepass" ? { supplier: "Shop", supplier_name: "Shop", item_name: gp.find((x) => String(x.id) === String(r.gamepass_id))?.name || "" } : { supplier: "Shouldcare" }),
    display_content: r.display_content || (shopStatusIsCompleted(r.status) ? "Đơn của bạn đã hoàn tất!" : (r.supplier_content || r.partner_note || ""))
  }); });
}

// Đơn VSPhone nằm ở bảng riêng (vsphone_wallet_orders) -> quy về cùng dạng đơn mà trang Admin đã hiển thị.
function adminVsphoneRow(r0) {
  const pub = publicVsphoneOrder(r0, { admin: true }) || {};
  const codes = (Array.isArray(pub.codes) ? pub.codes : []).map((c) =>
    typeof c === "string" ? c : String((c && (c.code || c.key || c.value || c.serial)) || JSON.stringify(c)));
  return {
    ...pub,
    id: pub.order_code,
    username: "",
    account_username: pub.web_username,
    owner_username: pub.web_username,
    order_type: "vsphone",
    service_type: "vsphone",
    shop_price_vnd: Number(pub.price_vnd || 0),
    robux_amount: 0,
    supplier: "Tạp Hóa Cloud",
    supplier_name: "Tạp Hóa Cloud",
    supplier_product_name: pub.plan_label || "VSPhone",
    supplier_plan_name: pub.plan_label || "VSPhone",
    supplier_trans_id: pub.partner_order_code || "",
    supplier_content: pub.delivery_content || pub.partner_note || "",
    partner_status: pub.status,
    vsphone_codes: codes,
    display_content: pub.delivery_content || pub.partner_note || ""
  };
}

// Đơn acc Blox Fruit cho Admin: gộp theo mã đơn; KHÔNG trả mật khẩu.
async function listAdminBloxOrders(env, { limit = 500, username = "" } = {}) {
  await ensureBlox(env);
  const user = String(username || "").replace(/^@+/, "").trim().toLowerCase();
  const res = await env.DB.prepare(`
    SELECT a.order_code, a.buyer, MAX(a.sold_at) AS sold_at, COUNT(*) AS qty,
      json_group_array(json_object('username', a.username, 'info', a.info)) AS accounts,
      (SELECT -w.delta FROM wallet_transactions w WHERE w.ref_code = a.order_code AND w.delta < 0 LIMIT 1) AS paid
    FROM blox_accounts a
    WHERE a.order_code IS NOT NULL AND (?1 = '' OR lower(a.buyer) = ?1)
    GROUP BY a.order_code, a.buyer ORDER BY sold_at DESC LIMIT ?2`).bind(user, limit).all();
  return (res?.results || []).map((r) => {
    const price = Number(r.paid || 0) || Number(r.qty) * BLOX_PRICE;
    return {
      id: r.order_code, order_code: r.order_code,
      web_username: r.buyer, account_username: r.buyer, owner_username: r.buyer, username: "",
      order_type: "blox", service_type: "blox", quantity: Number(r.qty), robux_amount: 0,
      price_vnd: price, shop_price_vnd: price, status: "completed", refunded: 0,
      accounts: JSON.parse(r.accounts || "[]"), created_at: r.sold_at, updated_at: r.sold_at
    };
  });
}

// Danh sách đơn cho Admin: Robux 120H + Robux 1s (shop_wallet_orders) GỘP với VSPhone (vsphone_wallet_orders), mới nhất trước.
// Xoá 1 đơn theo mã. Không hoàn tiền, giữ sổ ví; giữ order_discord_log để không gửi Discord trùng.
async function adminDeleteOrder(env, code) {
  await ensureShopWalletOrdersTable(env);
  await ensureVsphoneWalletOrdersTable(env);
  await ensureOrdersTable(env);
  await ensureBlox(env);
  let n = 0;
  for (const table of ["shop_wallet_orders", "vsphone_wallet_orders", "shouldcare_orders", "blox_accounts"]) {
    const r = await env.DB.prepare(`DELETE FROM ${table} WHERE upper(order_code)=upper(?1)`).bind(code).run();
    n += Number(r?.meta?.changes || 0);
  }
  const kv = getKvBinding(env);
  if (kv && typeof kv.delete === "function") {
    for (const p of ["order:", "miyano:order:", "miyano_order:"]) {
      for (const c of new Set([code, code.toLowerCase()])) { try { await kv.delete(p + c); } catch {} }
    }
  }
  return n;
}

// VSPhone: đơn hệ thống chưa xác nhận đã nhận thì chưa tính (giống vsphoneAwaitingAgent).
// Thẻ "Đã chi" của 1 khách: chỉ đơn ĐÃ GỬI hệ thống (kèm acc Blox đã giao) và CHƯA hoàn tiền.
// SUM thẳng trong D1 (1 truy vấn) nên spam nhiều đơn vẫn đúng, không bị giới hạn 200 dòng lịch sử.
async function getUserSpendSummary(env, username) {
  const user = String(username || "").replace(/^@+/, "").trim().toLowerCase();
  if (!user || !hasDb(env)) return null;
  const cancelled = new Set([...VSPHONE_REFUND_STATUSES, "HOÀN TIỀN", "Đã hủy", "Đã huỷ", "Hủy", "Huỷ", "Thất bại", "Hoàn tiền"]);
  const row = await env.DB.prepare(`
    SELECT COUNT(*) AS sent_count, COALESCE(SUM(v), 0) AS spent_total,
      (SELECT COALESCE(SUM(delta), 0) FROM wallet_transactions WHERE lower(username) = ?1 AND kind = 'sepay') AS sepay_total
    FROM (
      SELECT price_vnd AS v FROM shop_wallet_orders
        WHERE lower(web_username) = ?1 AND refunded = 0 AND NOT ${sqlStatusInSet("status", cancelled)}
      UNION ALL
      SELECT price_vnd FROM vsphone_wallet_orders
        WHERE lower(web_username) = ?1 AND refunded = 0 AND NOT ${sqlStatusInSet("status", cancelled)}
          AND NOT (COALESCE(trim(partner_order_code), '') = ''
            AND (upper(trim(status)) IN (${sqlLit([...VSPHONE_UNCONFIRMED_STATUSES])})
              OR (upper(trim(status)) = 'PROCESSING' AND COALESCE(trim(raw_response), '') = '')))
      UNION ALL
      SELECT -delta FROM wallet_transactions WHERE lower(username) = ?1 AND kind = 'blox_order'
    )`).bind(user).first();
  return {
    sent_count: Number(row?.sent_count || 0),
    spent_total: Number(row?.spent_total || 0),
    sepay_total: Number(row?.sepay_total || 0)
  };
}

async function listAdminOrders(env, { limit = 500, username = "" } = {}) {
  if (!hasDb(env)) return [];
  const safeLimit = Math.min(1000, Math.max(1, Number(limit) || 500));
  const robux = await listOrdersFromD1AndKv(env, { limit: safeLimit, username });
  let vsp = [];
  try {
    await ensureVsphoneWalletOrdersTable(env);
    const cleanUser = String(username || "").replace(/^@+/, "").trim().toLowerCase();
    const q = cleanUser
      ? env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE lower(web_username)=?1 ORDER BY created_at DESC LIMIT ?2").bind(cleanUser, safeLimit)
      : env.DB.prepare("SELECT * FROM vsphone_wallet_orders ORDER BY created_at DESC LIMIT ?1").bind(safeLimit);
    const res = await q.all();
    vsp = (Array.isArray(res?.results) ? res.results : []).map(adminVsphoneRow);
  } catch (_) { vsp = []; /* lỗi VSPhone không được làm mất danh sách đơn Robux */ }
  let blox = [];
  try { blox = await listAdminBloxOrders(env, { limit: safeLimit, username }); }
  catch (err) { console.error("admin blox orders", err); }
  try { // chỉ trang admin: tên và mã đơn đại lý của gamepass
    await srcTable(env); await shTable(env);
    const refs = new Map();
    for (const [t, name] of [["bf_sh", "Should"], ["bf_src", "Atlantis"]]) for (const x of (await env.DB.prepare(`SELECT * FROM ${t}`).all()).results || []) refs.set(x.code, { name, ref: x.ref });
    for (const o of robux) if (o.service_type === "bf_gamepass") { const r = refs.get(o.order_code); o.supplier_name = r?.name || "Should"; if (r?.ref && !/^(FAIL|SENDING)$/.test(r.ref)) o.partner_order_code = r.ref; }
  } catch (err) { console.error("admin gamepass refs", err); }
  return [...robux, ...vsp, ...blox]
    .sort((a, b) => parseTimestampSafe(b.created_at) - parseTimestampSafe(a.created_at))
    .slice(0, safeLimit);
}

async function listCardsFromD1AndKv(env, limit = 500) {
  const safeLimit = Math.min(1000, Math.max(1, Number(limit) || 500));
  const merged = new Map();
  const addCard = (c) => {
    if (!c || !c.id) return;
    if (!merged.has(String(c.id))) merged.set(String(c.id), c);
  };

  if (hasDb(env)) {
    try {
      await ensureCardsTable(env);
      const res = await env.DB.prepare("SELECT * FROM shouldcare_cards ORDER BY created_at DESC LIMIT ?1").bind(safeLimit).all();
      if (Array.isArray(res?.results)) res.results.forEach(addCard);
    } catch {}
  }

  if (hasKv(env)) {
    for (const k of ["cards:all", "shouldcare:cards", "cards"]) {
      const kvVal = await safeKvGet(env, k, "json");
      if (Array.isArray(kvVal)) kvVal.forEach(addCard);
    }
  }

  getMemoryAuthStore().cards.forEach(addCard);
  const out = Array.from(merged.values());
  out.sort((a, b) => parseTimestampSafe(b.created_at) - parseTimestampSafe(a.created_at));
  return out.slice(0, safeLimit);
}

// =====================================================================
// NẠP TIỀN / VÍ — cộng ĐÚNG số tiền, ĐÚNG 1 lần (không dư, không thiếu)
// =====================================================================
const DEPOSIT_KINDS = new Set(["card_approve", "deposit", "topup", "sepay"]);

function safeEqualStr(a, b) {
  const x = new TextEncoder().encode(String(a ?? ""));
  const y = new TextEncoder().encode(String(b ?? ""));
  let diff = x.length ^ y.length;
  const len = Math.max(x.length, y.length);
  for (let i = 0; i < len; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}

// Đọc số tiền VNĐ nguyên. Trả NaN khi không chắc chắn: KHÔNG làm tròn, KHÔNG đoán.
// Ví dụ hợp lệ: 100000 | "100000" | "100.000" | "1,000,000" | "100000.00" | "-50.000"
// Number("100.000") = 100 (cộng thiếu!) nên tuyệt đối không dùng Number() trực tiếp cho chuỗi.
function parseVndInteger(value) {
  if (typeof value === "number") return Number.isSafeInteger(value) ? value : NaN;
  let s = String(value ?? "").trim().replace(/\s+/g, "").replace(/(?:vnd|vnđ|đ|d)$/i, "");
  if (!s) return NaN;
  let sign = 1;
  if (s[0] === "-") { sign = -1; s = s.slice(1); }
  else if (s[0] === "+") { s = s.slice(1); }
  let n;
  if (/^\d+$/.test(s)) n = Number(s);
  else if (/^\d{1,3}(?:[.,]\d{3})+$/.test(s)) n = Number(s.replace(/[.,]/g, ""));
  else if (/^\d+[.,]0{1,2}$/.test(s)) n = Number(s.split(/[.,]/)[0]);
  else return NaN;
  return Number.isSafeInteger(n) ? sign * n : NaN;
}

async function shortHashHex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
}

// Cộng/trừ ví nguyên tử (1 batch): cập nhật số dư + ghi sổ cùng lúc, số dư sau (balance_after) luôn đúng.
// opts.dedupeRefs: nếu sổ ví đã có (kind, ref_code) thuộc danh sách này => coi là TRÙNG, không cộng lại.
async function adjustUserBalanceAtomic(env, username, delta, kind, note, refCode = "", opts = {}) {
  const deltaInt = Number(delta);
  if (!Number.isSafeInteger(deltaInt) || deltaInt === 0) {
    return { ok: false, error: "Số tiền phải là số nguyên khác 0" };
  }
  const lowerU = String(username || "").trim().toLowerCase();
  if (!lowerU) return { ok: false, error: "Thiếu tài khoản" };
  const now = new Date().toISOString();
  const noteStr = String(note || "").slice(0, 500);
  const ref = String(refCode || "");

  if (hasDb(env)) {
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);
    const dedupe = (Array.isArray(opts.dedupeRefs) ? opts.dedupeRefs : []).map(String).filter(Boolean).slice(0, 4);
    const dupSql = dedupe.length
      ? ` AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE kind=? AND ref_code IN (${dedupe.map(() => "?").join(",")}))`
      : "";
    const need = Math.abs(deltaInt);
    let updSql;
    let updBinds;
    if (deltaInt > 0) {
      const addDep = DEPOSIT_KINDS.has(kind) ? deltaInt : 0;
      updSql = `UPDATE users SET balance = balance + ?, total_deposited = COALESCE(total_deposited, 0) + ?, updated_at = ? WHERE lower(username) = ?${dupSql}`;
      updBinds = [deltaInt, addDep, now, lowerU];
    } else {
      updSql = `UPDATE users SET balance = balance - ?, updated_at = ? WHERE lower(username) = ? AND balance >= ?${dupSql}`;
      updBinds = [need, now, lowerU, need];
    }
    if (dedupe.length) updBinds.push(kind, ...dedupe);

    const results = await env.DB.batch([
      env.DB.prepare(updSql).bind(...updBinds),
      env.DB.prepare(
        "INSERT INTO wallet_transactions (username, delta, balance_after, kind, note, ref_code, created_at) SELECT username, ?, balance, ?, ?, ?, ? FROM users WHERE lower(username) = ? AND changes() > 0"
      ).bind(deltaInt, kind, noteStr, ref, now, lowerU)
    ]);

    if (Number(results?.[0]?.meta?.changes || 0) === 0) {
      const u = await env.DB.prepare("SELECT username, balance FROM users WHERE lower(username) = ?1 LIMIT 1").bind(lowerU).first();
      if (!u) return { ok: false, error: "Không tìm thấy tài khoản" };
      if (dedupe.length) {
        const d = await env.DB.prepare(
          `SELECT id, balance_after FROM wallet_transactions WHERE kind = ? AND ref_code IN (${dedupe.map(() => "?").join(",")}) ORDER BY id DESC LIMIT 1`
        ).bind(kind, ...dedupe).first();
        if (d) return { ok: true, duplicate: true, balance_after: Number(d.balance_after ?? u.balance ?? 0), transaction_id: d.id };
      }
      if (deltaInt < 0) return { ok: false, error: "Số dư không đủ để trừ số tiền này", balance: Number(u.balance || 0) };
      return { ok: false, error: "Không thể cập nhật số dư, vui lòng thử lại" };
    }

    const ledgerId = Number(results?.[1]?.meta?.last_row_id || 0);
    let balanceAfter = NaN;
    if (ledgerId) {
      const led = await env.DB.prepare("SELECT balance_after FROM wallet_transactions WHERE id = ?1").bind(ledgerId).first();
      balanceAfter = Number(led?.balance_after);
    }
    if (!Number.isFinite(balanceAfter)) {
      const row = await env.DB.prepare("SELECT balance FROM users WHERE lower(username) = ?1 LIMIT 1").bind(lowerU).first();
      balanceAfter = Number(row?.balance || 0);
    }
    return { ok: true, duplicate: false, balance_after: balanceAfter, transaction_id: ledgerId || null };
  }

  const user = await findUserByIdentifier(env, username);
  if (!user) return { ok: false, error: "Không tìm thấy tài khoản" };
  const current = Number(user.balance || 0);
  if (deltaInt < 0 && current < Math.abs(deltaInt)) return { ok: false, error: "Số dư không đủ" };
  const nextBal = current + deltaInt;
  await saveUserRecord(env, { ...user, balance: nextBal, updated_at: now }, true);
  return { ok: true, duplicate: false, balance_after: nextBal };
}

// ---------------------------------------------------------------------
// SePay / VietQR: nhận diện tài khoản từ nội dung chuyển khoản
// ---------------------------------------------------------------------
function stripDiacritics(s) {
  return String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").replace(/Đ/g, "D");
}

// Bỏ mọi ký tự _ . - để so khớp khi ngân hàng làm rơi ký tự đặc biệt trong nội dung.
function squashName(s) {
  return String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
}

const SEPAY_KEYWORDS = "NAPTIEN(?![A-Za-z0-9])|NAP|TOPUP";
const SEPAY_KEYWORD_RE = new RegExp(
  `(?:^|[^A-Za-z0-9])(?:${SEPAY_KEYWORDS})(?:[^A-Za-z0-9]+(?:TIEN|VAO|TK|ACC)(?![A-Za-z0-9]))*[^A-Za-z0-9]*@?([A-Za-z0-9][A-Za-z0-9_.-]{2,63})`,
  "gi"
);

// Token đứng ngay sau từ khóa NAP/TOPUP/MIYANO/... (hoặc @username).
function extractSepayKeywordTokens(text) {
  const raw = stripDiacritics(text);
  if (!raw) return [];
  const out = [];
  for (const m of raw.matchAll(SEPAY_KEYWORD_RE)) out.push(m[1]);
  for (const m of raw.matchAll(/@([A-Za-z0-9][A-Za-z0-9_.-]{2,63})/g)) out.push(m[1]);
  return out;
}

// Mọi "từ" trong nội dung (dùng khi khách chỉ ghi mỗi username, không ghi NAP).
function extractSepayLooseTokens(text) {
  return stripDiacritics(text)
    .split(/[^A-Za-z0-9_.-]+/)
    .map((t) => t.replace(/^[._-]+|[._-]+$/g, ""))
    .filter((t) => t.length >= 4 && t.length <= 64);
}

// "nguyenvana.CT.tu" -> ["nguyenvana.ct.tu", "nguyenvana.ct", "nguyenvana"]
// Ngân hàng hay nối thêm ".CT tu ..." / "-FT26..." sau nội dung nên phải thử cắt dần.
function usernameVariants(token) {
  const out = [];
  const add = (v) => {
    const c = String(v || "").replace(/^[._-]+|[._-]+$/g, "");
    if (c.length >= 3 && !out.includes(c)) out.push(c);
  };
  let cur = String(token || "").toLowerCase();
  add(cur);
  for (;;) {
    const i = Math.max(cur.lastIndexOf("."), cur.lastIndexOf("-"));
    if (i <= 0) break;
    cur = cur.slice(0, i);
    add(cur);
  }
  return out;
}

// Mã nạp RIÊNG của mỗi tài khoản = "NAP" + tên tài khoản (chỉ giữ A-Z, 0-9). Ví dụ: dobinh -> NAPDOBINH.
function depositCodeFor(username) {
  return "NAP" + squashName(username).toUpperCase();
}

// Nhận diện bằng mã nạp riêng: tìm "NAP<tên tk>" ở BẤT KỲ đâu trong nội dung (kể cả khi ngân hàng thêm tiền tố/hậu tố
// như "O5CH7LE4EUVT-NAPDOBINH" hoặc "NAPDOBINH.CT tu ..."). Chỉ trả về khi khớp DUY NHẤT một tài khoản.
// Trả null nếu không có mã nạp nào khớp tài khoản (để chạy các quy tắc cũ).
const DEPOSIT_CODE_RE = /(?:^|[^A-Za-z0-9])NAP([A-Za-z0-9][A-Za-z0-9_.-]{2,63})/gi;
async function resolveSepayByDepositCode(env, texts) {
  const tokens = [];
  for (const t of texts) {
    const raw = stripDiacritics(t);
    if (!raw) continue;
    for (const m of raw.matchAll(DEPOSIT_CODE_RE)) tokens.push(m[1]);
  }
  const cands = Array.from(new Set(tokens.flatMap(usernameVariants))).slice(0, 24);
  if (!cands.length) return null;
  const squashed = Array.from(new Set(cands.map(squashName).filter((x) => x.length >= 3))).slice(0, 24);
  const ph = (arr, off) => arr.map((_, i) => `?${off + i + 1}`).join(",");
  const clauses = [`lower(username) IN (${ph(cands, 0)})`];
  if (squashed.length) clauses.push(`replace(replace(replace(lower(username),'_',''),'.',''),'-','') IN (${ph(squashed, cands.length)})`);
  const res = await env.DB.prepare(`SELECT username FROM users WHERE ${clauses.join(" OR ")} LIMIT 200`)
    .bind(...cands, ...squashed).all();
  const rows = Array.isArray(res?.results) ? res.results : [];
  for (const v of cands) {
    const exact = new Set(rows.filter((r) => String(r.username || "").toLowerCase() === v).map((r) => r.username));
    if (exact.size === 1) return { username: [...exact][0], how: "", guess: v, ambiguous: false };
    if (exact.size > 1) return { username: null, how: "", guess: v, ambiguous: true, reason: "ambiguous" };
    const sq = squashName(v);
    const loose = new Set(rows.filter((r) => squashName(r.username) === sq).map((r) => r.username));
    if (loose.size === 1) return { username: [...loose][0], how: "tự khớp: mã nạp bỏ ký tự đặc biệt", guess: v, ambiguous: false };
    if (loose.size > 1) return { username: null, how: "", guess: v, ambiguous: true, reason: "ambiguous" };
  }
  return null;
}

// Quy tắc an toàn: chỉ trả về tài khoản khi khớp DUY NHẤT một người. Mơ hồ => để admin xử lý, không đoán.
//  1) khớp đúng username sau từ khóa (NAP abc)
//  2) khớp sau khi bỏ . _ - (ngân hàng làm rơi ký tự đặc biệt), phải duy nhất
//  3) chỉ khi nội dung KHÔNG có từ khóa nào: khớp đúng một từ trong nội dung với username (≥4 ký tự), phải duy nhất
async function resolveSepayUser(env, src) {
  const uniq = (arr) => Array.from(new Set(arr));
  const content = String(src?.content || "");
  const description = String(src?.description || "");
  const code = String(src?.code || "");

  // Bước 0: mã nạp riêng của tài khoản (NAP + tên tk) - luôn ưu tiên trước các quy tắc cũ.
  const byCode = await resolveSepayByDepositCode(env, [content, code, description]);
  if (byCode) return byCode;

  const primary = uniq(
    [content, code, description].flatMap((t) => extractSepayKeywordTokens(t)).flatMap(usernameVariants)
  ).slice(0, 24);
  const loose = []; // không đoán theo từ bất kỳ, tránh cộng nhầm người
  const guess = primary[0] || "";
  if (!primary.length && !loose.length) return { username: null, how: "", guess, ambiguous: false, reason: "no_candidate" };

  const exact = uniq([...primary, ...loose]).slice(0, 40);
  const squashed = uniq(primary.map(squashName).filter((s) => s.length >= 3)).slice(0, 30);
  const ph = (arr, off) => arr.map((_, i) => `?${off + i + 1}`).join(",");
  const clauses = [];
  if (exact.length) clauses.push(`lower(username) IN (${ph(exact, 0)})`);
  if (squashed.length) clauses.push(`replace(replace(replace(lower(username),'_',''),'.',''),'-','') IN (${ph(squashed, exact.length)})`);
  const res = await env.DB.prepare(`SELECT username FROM users WHERE ${clauses.join(" OR ")} LIMIT 200`)
    .bind(...exact, ...squashed).all();
  const rows = Array.isArray(res?.results) ? res.results : [];

  const byLower = new Map();
  const bySquash = new Map();
  for (const r of rows) {
    const name = String(r.username || "");
    const lo = name.toLowerCase();
    const sq = squashName(name);
    if (!byLower.has(lo)) byLower.set(lo, new Set());
    byLower.get(lo).add(name);
    if (!bySquash.has(sq)) bySquash.set(sq, new Set());
    bySquash.get(sq).add(name);
  }

  for (const v of primary) {
    const hit = byLower.get(v);
    if (hit) return hit.size === 1 ? { username: [...hit][0], how: "", guess, ambiguous: false } : { username: null, how: "", guess, ambiguous: true, reason: "ambiguous" };
  }
  for (const v of primary) {
    const hit = bySquash.get(squashName(v));
    if (hit) return hit.size === 1
      ? { username: [...hit][0], how: "tự khớp: bỏ ký tự đặc biệt", guess, ambiguous: false }
      : { username: null, how: "", guess, ambiguous: true, reason: "ambiguous" };
  }
  if (loose.length) {
    const hits = new Set();
    for (const v of loose) for (const n of (byLower.get(v) || [])) hits.add(n);
    if (hits.size === 1) return { username: [...hits][0], how: "tự khớp: tên trong nội dung", guess: [...hits][0].toLowerCase(), ambiguous: false };
    if (hits.size > 1) return { username: null, how: "", guess, ambiguous: true, reason: "ambiguous" };
  }
  return { username: null, how: "", guess, ambiguous: false, reason: "no_user" };
}

function verifySepayAuth(request, env) {
  const expectedKey = getSepayApiKey(env);
  if (!expectedKey) return false;
  const authHeader = (request.headers.get("Authorization") || "").trim();
  const apiKeyHeader = (request.headers.get("X-Sepay-Api-Key") || request.headers.get("X-Api-Key") || "").trim();
  const bearerMatch = authHeader.match(/^(?:Apikey|Bearer)\s+(.+)$/i);
  const provided = (bearerMatch ? bearerMatch[1] : apiKeyHeader || "").trim();
  return Boolean(provided) && safeEqualStr(provided, expectedKey);
}

// ===================== THÔNG BÁO DISCORD KHI KHÁCH NẠP TIỀN SEPAY =====================
// Secret chỉ tồn tại trong Cloudflare Worker: SEPAY_DEPOSIT_WEBHOOK_URL.
// DISCORD_WEBHOOK_URL được giữ làm fallback để cấu hình cũ không bị ngắt.
function getDiscordWebhookUrl(env) {
  const url = String((env && (env.SEPAY_DEPOSIT_WEBHOOK_URL || env.DISCORD_WEBHOOK_URL)) || "").trim();
  return /^https:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\//i.test(url) ? url : "";
}

function fmtVndText(n) {
  const v = Math.round(Number(n) || 0);
  return `${String(Math.abs(v)).replace(/\B(?=(\d{3})+(?!\d))/g, ".")}đ`.replace(/^/, v < 0 ? "-" : "");
}

function discordField(name, value, inline = true) {
  const text = String(value === undefined || value === null || value === "" ? "—" : value).slice(0, 1000);
  return { name: String(name).slice(0, 250), value: text, inline };
}

// Không bao giờ ném lỗi: Discord lỗi/chậm không được làm hỏng việc cộng tiền hay phản hồi cho SePay.
async function sendDiscordEmbed(env, embed) {
  const url = getDiscordWebhookUrl(env);
  if (!url) return false;
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 4000);
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "Shop Miyano • Nạp tiền", allowed_mentions: { parse: [] }, embeds: [embed] }),
      signal: ctl.signal
    });
    clearTimeout(timer);
    return res.ok;
  } catch {
    return false;
  }
}

function parseRawPayload(raw) {
  try { return raw ? JSON.parse(raw) : {}; } catch { return {}; }
}

// Gửi thông tin chi tiết một giao dịch SePay lên Discord.
// credited = true: đã cộng ví cho khách (kèm số dư cũ/mới); false: tiền vào nhưng chưa khớp được tài khoản.
async function notifySepayDiscord(env, info) {
  try {
    if (!getDiscordWebhookUrl(env)) return false;
    const row = info.row || {};
    const raw = parseRawPayload(row.raw_payload);
    const credited = Boolean(info.credited);
    const amount = Number(info.amount || row.transfer_amount || 0);
    const fields = [];
    let acc = null;
    let orderStat = null;
    let depositStat = null;
    if (credited && info.username) {
      acc = await env.DB.prepare("SELECT id, username, email, balance, total_deposited, created_at FROM users WHERE username = ?1 LIMIT 1").bind(info.username).first();
      try {
        depositStat = await env.DB.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(delta),0) AS s FROM wallet_transactions WHERE username = ?1 AND kind = 'sepay'").bind(info.username).first();
      } catch {}
      try {
        orderStat = await env.DB.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(price_vnd),0) AS s FROM shop_wallet_orders WHERE lower(web_username) = lower(?1)").bind(info.username).first();
      } catch {}
    }
    if (credited) {
      const newBal = Number(info.balance_after ?? acc?.balance ?? 0);
      const oldBal = newBal - amount;
      fields.push(
        discordField("👤 Tài khoản", `**@${info.username}**${acc?.id ? ` (ID ${acc.id})` : ""}`),
        discordField("📧 Email", acc?.email || "Chưa có email"),
        discordField("💵 Số tiền nạp", `**+${fmtVndText(amount)}**`),
        discordField("📉 Số dư cũ", fmtVndText(oldBal)),
        discordField("📈 Số dư mới", `**${fmtVndText(newBal)}**`),
        discordField("🧮 Tổng đã nạp (tính cả lần này)", fmtVndText(acc?.total_deposited || 0))
      );
      if (depositStat) fields.push(discordField("🔁 Số lần nạp SePay", `${Number(depositStat.n || 0)} lần • ${fmtVndText(depositStat.s || 0)}`));
      if (orderStat) fields.push(discordField("🛒 Đơn đã mua", `${Number(orderStat.n || 0)} đơn • ${fmtVndText(orderStat.s || 0)}`));
      if (acc?.created_at) fields.push(discordField("🗓️ Ngày đăng ký", String(acc.created_at).replace("T", " ").slice(0, 19)));
      if (info.how) fields.push(discordField("🔗 Cách khớp tài khoản", info.how, false));
    } else {
      fields.push(
        discordField("💵 Số tiền nhận", `**+${fmtVndText(amount)}**`),
        discordField("⚠️ Trạng thái", "Chưa khớp được tài khoản - cần gán tay trong Admin"),
        discordField("🔎 Đoán tài khoản", info.guess ? `@${info.guess}` : "Không có")
      );
    }
    fields.push(
      discordField("🏦 Ngân hàng", row.gateway || raw.gateway),
      discordField("🔢 Số TK nhận", raw.accountNumber || raw.account_number),
      discordField("🧾 Mã tham chiếu", row.reference_code || raw.referenceCode),
      discordField("🆔 Mã GD SePay", row.sepay_tx_id || info.txId),
      discordField("⏰ Thời gian GD", raw.transactionDate || raw.transaction_date),
      discordField("💳 Lũy kế TK ngân hàng", raw.accumulated !== undefined && raw.accumulated !== null && raw.accumulated !== "" ? fmtVndText(raw.accumulated) : ""),
      discordField("📝 Nội dung chuyển khoản", row.content || raw.content || raw.description, false)
    );
    return await sendDiscordEmbed(env, {
      title: credited ? "✅ Khách vừa nạp tiền qua SePay" : "⚠️ Có tiền vào SePay nhưng chưa khớp tài khoản",
      color: credited ? 0x22c55e : 0xf59e0b,
      fields: fields.slice(0, 25),
      footer: { text: "Shop Miyano • SePay" },
      timestamp: new Date().toISOString()
    });
  } catch {
    return false;
  }
}

function sepayLedgerNote(row, extra) {
  const gateway = String(row?.gateway || "SePay");
  const content = String(row?.content || "");
  return `SePay QR (${gateway})${content ? ` • ${content}` : ""}${extra ? ` • ${extra}` : ""}`.slice(0, 500);
}

// Cộng tiền cho 1 giao dịch SePay. Số tiền LẤY TỪ CHÍNH DÒNG GIAO DỊCH đã lưu (transfer_amount),
// không lấy từ request => không thể cộng dư/thiếu. Chạy trong 1 batch nên chỉ có đúng 1 request "giành" được giao dịch.
const MIN_SEPAY_VND = 10000;
const markSepayBelowMin = (env, txId) => env.DB.prepare("UPDATE sepay_transactions SET status = 'below_min' WHERE sepay_tx_id = ?1 AND credited_amount = 0").bind(txId).run();
const closedMap = (s) => ({ plus: s["closed:plus"] === 1, "120h": s["closed:120h"] === 1, vsp: s["closed:vsp"] === 1 });

async function creditSepayTransaction(env, txId, username, how = "") {
  const row = await env.DB.prepare(
    "SELECT sepay_tx_id, reference_code, gateway, content, transfer_amount, credited_amount, matched_username, status, raw_payload FROM sepay_transactions WHERE sepay_tx_id = ?1 LIMIT 1"
  ).bind(txId).first();
  if (!row) return { ok: false, code: "tx_not_found", message: "Không tìm thấy giao dịch SePay này." };
  if (row.status === "credited" || Number(row.credited_amount || 0) > 0) {
    return { ok: true, duplicate: true, username: row.matched_username || "", amount: Number(row.credited_amount || 0) };
  }
  const amount = Number(row.transfer_amount || 0);
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return { ok: false, code: "bad_amount", message: "Số tiền giao dịch không hợp lệ." };
  }
  const user = await env.DB.prepare("SELECT username FROM users WHERE lower(username) = lower(?1) LIMIT 1").bind(String(username || "")).first();
  if (!user) return { ok: false, code: "user_not_found", message: `Không tìm thấy tài khoản @${String(username || "")}.` };

  if (amount < MIN_SEPAY_VND) {
    await markSepayBelowMin(env, txId);
    return { ok: false, code: "below_min", message: "Giao dịch dưới 10.000đ không được cộng vào ví." };
  }

  const now = new Date().toISOString();
  const refCode = String(row.reference_code || txId);
  const results = await env.DB.batch([
    env.DB.prepare(`UPDATE sepay_transactions SET status = 'credited', credited_amount = transfer_amount, matched_username = ?2
      WHERE sepay_tx_id = ?1 AND status IN ('pending','unmatched') AND credited_amount = 0 AND transfer_amount > 0
        AND EXISTS (SELECT 1 FROM users WHERE username = ?2)`).bind(txId, user.username),
    env.DB.prepare(`UPDATE users SET
        balance = balance + (SELECT credited_amount FROM sepay_transactions WHERE sepay_tx_id = ?1),
        total_deposited = COALESCE(total_deposited, 0) + (SELECT credited_amount FROM sepay_transactions WHERE sepay_tx_id = ?1),
        updated_at = ?3
      WHERE username = ?2 AND changes() > 0`).bind(txId, user.username, now),
    env.DB.prepare(`INSERT INTO wallet_transactions (username, delta, balance_after, kind, note, ref_code, created_at)
      SELECT username, (SELECT credited_amount FROM sepay_transactions WHERE sepay_tx_id = ?1), balance, 'sepay', ?3, ?4, ?5
      FROM users WHERE username = ?2 AND changes() > 0`).bind(txId, user.username, sepayLedgerNote(row, how), refCode, now)
  ]);
  const claimed = Number(results?.[0]?.meta?.changes || 0) === 1;
  const after = await env.DB.prepare("SELECT status, matched_username, credited_amount FROM sepay_transactions WHERE sepay_tx_id = ?1 LIMIT 1").bind(txId).first();
  if (!claimed) {
    return { ok: true, duplicate: true, username: after?.matched_username || "", amount: Number(after?.credited_amount || 0) };
  }
  // Số dư ngay sau lần cộng này (lấy từ sổ ví) để "số dư cũ = số dư mới - tiền nạp" luôn chính xác kể cả khi khách vừa mua hàng.
  let ledger = null;
  try {
    ledger = await env.DB.prepare("SELECT balance_after FROM wallet_transactions WHERE kind = 'sepay' AND ref_code = ?1 AND username = ?2 ORDER BY id DESC LIMIT 1").bind(refCode, user.username).first();
  } catch {}
  const bal = await env.DB.prepare("SELECT balance FROM users WHERE username = ?1 LIMIT 1").bind(user.username).first();
  const balanceAfter = Number(ledger?.balance_after ?? bal?.balance ?? 0);
  await notifySepayDiscord(env, { credited: true, username: user.username, amount, balance_after: balanceAfter, how, row, txId });
  return { ok: true, duplicate: false, username: user.username, amount, balance_after: balanceAfter };
}

async function processSepayWebhookPayload(env, body) {
  // SePay chỉ coi là thành công khi nhận HTTP 200/201 + JSON {"success": true}.
  const reply = (http, data) => ({ http, success: http >= 200 && http < 300, status: http >= 200 && http < 300, ...data });
  const obj = body && typeof body === "object" ? body : {};
  if (!hasDb(env)) return reply(500, { message: "Thiếu D1; từ chối cộng tiền để tránh ghi nhận không bền vững." });

  const transferType = String(obj.transferType || obj.type || "").trim().toLowerCase();
  if (!["in", "credit", "incoming"].includes(transferType)) {
    return reply(200, { ignored: true, message: "Bỏ qua: không phải giao dịch tiền vào." });
  }
  const amount = parseVndInteger(obj.transferAmount ?? obj.amount ?? obj.transfer_amount);
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return reply(400, { message: "Số tiền giao dịch không hợp lệ; không cộng tiền." });
  }

  const rawId = obj.id ?? obj.transaction_id ?? obj.sepay_tx_id;
  let txId = rawId !== undefined && rawId !== null ? String(rawId).trim() : "";
  const refCode = String(obj.referenceCode || obj.reference_code || "").trim();
  if (!txId && refCode) {
    txId = `ref:${refCode}|${transferType}|${amount}|${String(obj.transactionDate || "").trim()}`;
  }
  if (!txId || txId.length > 160) return reply(400, { message: "Thiếu mã giao dịch ngân hàng duy nhất; không cộng tiền." });

  const gateway = String(obj.gateway || obj.bank_brand_name || obj.bankName || "SePay").trim();
  const description = String(obj.description || "").trim();
  const code = String(obj.code || "").trim();
  const content = String(obj.content || obj.transferContent || obj.note || description || "").trim();

  try {
    await ensureSepayTable(env);
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);

    // Giao dịch đã được cộng trước đó (SePay gửi lại / admin đã gán tay) => trả thành công ngay, KHÔNG xử lý lại.
    const prior = await env.DB.prepare(
      "SELECT status, matched_username, credited_amount, transfer_amount FROM sepay_transactions WHERE sepay_tx_id = ?1 LIMIT 1"
    ).bind(txId).first();
    if (prior && (prior.status === "credited" || Number(prior.credited_amount || 0) > 0)) {
      return reply(200, {
        duplicate: true,
        sepay_tx_id: txId,
        reference_code: refCode,
        gateway,
        content,
        transfer_amount: Number(prior.transfer_amount ?? amount),
        credited_amount: Number(prior.credited_amount || 0),
        matched_username: prior.matched_username || "",
        tx_status: "credited"
      });
    }

    const match = await resolveSepayUser(env, { content, description, code });
    const now = new Date().toISOString();
    // INSERT OR IGNORE: SePay gửi lại cùng 1 giao dịch (retry) thì không tạo dòng mới.
    await env.DB.prepare(`INSERT OR IGNORE INTO sepay_transactions (
        sepay_tx_id, reference_code, gateway, content, transfer_amount, credited_amount, matched_username, status, raw_payload, created_at
      ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 'pending', ?7, ?8)`)
      .bind(txId, refCode || txId, gateway, content, amount, match.username || match.guess || "", JSON.stringify(obj).slice(0, 8000), now).run();

    // Dưới 10.000đ: chỉ lưu lại để đối chiếu, không cộng ví.
    if (amount < MIN_SEPAY_VND) {
      await markSepayBelowMin(env, txId);
      return reply(200, { sepay_tx_id: txId, transfer_amount: amount, credited_amount: 0, tx_status: "below_min", message: "Dưới 10.000đ: không cộng tiền." });
    }

    let credit = null;
    if (match.username) {
      credit = await creditSepayTransaction(env, txId, match.username, match.how);
      if (!credit.ok && credit.code !== "user_not_found") {
        return reply(500, { sepay_tx_id: txId, message: credit.message || "Không thể cộng tiền lúc này." });
      }
    }
    // Chưa khớp được tài khoản: đánh dấu 'unmatched' (giữ nguyên tiền, chờ admin gán / SePay gửi lại).
    await env.DB.prepare("UPDATE sepay_transactions SET status = 'unmatched', matched_username = ?2 WHERE sepay_tx_id = ?1 AND status = 'pending'")
      .bind(txId, match.username || match.guess || "").run();

    const finalRow = await env.DB.prepare(
      "SELECT status, matched_username, credited_amount, transfer_amount FROM sepay_transactions WHERE sepay_tx_id = ?1 LIMIT 1"
    ).bind(txId).first();
    // Tiền đã vào nhưng chưa khớp được tài khoản nào: báo Discord để admin gán tay (chỉ báo 1 lần, SePay gửi lại sẽ không báo lại).
    if (!prior && finalRow?.status === "unmatched") {
      await notifySepayDiscord(env, {
        credited: false, amount, guess: match.guess || "", txId,
        row: { sepay_tx_id: txId, reference_code: refCode || txId, gateway, content, transfer_amount: amount, raw_payload: JSON.stringify(obj).slice(0, 8000) }
      });
    }
    return reply(200, {
      duplicate: Boolean(credit && credit.duplicate),
      sepay_tx_id: txId,
      reference_code: refCode,
      gateway,
      content,
      transfer_amount: Number(finalRow?.transfer_amount ?? amount),
      credited_amount: Number(finalRow?.credited_amount || 0),
      matched_username: finalRow?.matched_username || "",
      tx_status: finalRow?.status || "unmatched"
    });
  } catch (err) {
    // Lỗi tạm thời (D1...): trả 500 để SePay gửi lại; xử lý idempotent nên gửi lại không bao giờ cộng trùng.
    return reply(500, { sepay_tx_id: txId, message: `Không thể ghi nhận giao dịch ngân hàng an toàn: ${err?.message || "D1 error"}` });
  }
}

async function listSepayTransactions(env, limit = 50, status = "") {
  if (!hasDb(env)) return [];
  await ensureSepayTable(env);
  const safeLimit = Math.min(200, Math.max(1, Number(limit) || 50));
  const st = String(status || "").trim().toLowerCase();
  const cols = "id, sepay_tx_id, reference_code, gateway, content, transfer_amount, credited_amount, matched_username, status, created_at";
  const stmt = ["credited", "unmatched", "pending"].includes(st)
    ? env.DB.prepare(`SELECT ${cols} FROM sepay_transactions WHERE status = ?1 ORDER BY id DESC LIMIT ?2`).bind(st, safeLimit)
    : env.DB.prepare(`SELECT ${cols} FROM sepay_transactions ORDER BY id DESC LIMIT ?1`).bind(safeLimit);
  const res = await stmt.all();
  return Array.isArray(res?.results) ? res.results : [];
}

// Dành riêng cho Admin: mỗi giao dịch SePay kèm thông tin tài khoản web đã nhận tiền (email, số dư, tổng đã nạp, số đơn...).
// KHÔNG dùng chung với listSepayTransactions vì route công khai /api/sepay/transactions đang gọi hàm đó.
async function listSepayDepositsDetailed(env, limit = 100, status = "") {
  if (!hasDb(env)) return [];
  await ensureSepayTable(env);
  await ensureAuthTables(env);
  await ensureUsersTotalDepositedColumn(env);
  await ensureShopWalletOrdersTable(env);
  await ensureVsphoneWalletOrdersTable(env);
  const safeLimit = Math.min(300, Math.max(1, Number(limit) || 100));
  const st = String(status || "").trim().toLowerCase();
  const filtered = ["credited", "unmatched", "pending"].includes(st);
  const sql = `
    SELECT
      s.id, s.sepay_tx_id, s.reference_code, s.gateway, s.content, s.transfer_amount, s.credited_amount,
      s.matched_username, s.status, s.created_at,
      u.id AS user_id, u.username AS user_username, u.email AS user_email, u.balance AS user_balance,
      COALESCE(u.total_deposited, 0) AS user_total_deposited, u.created_at AS user_created_at,
      (SELECT wt.balance_after FROM wallet_transactions wt
         WHERE wt.kind = 'sepay' AND wt.ref_code = COALESCE(NULLIF(s.reference_code, ''), s.sepay_tx_id)
         ORDER BY wt.id DESC LIMIT 1) AS balance_after,
      ((SELECT COUNT(*) FROM shop_wallet_orders o WHERE lower(o.web_username) = lower(s.matched_username))
        + (SELECT COUNT(*) FROM vsphone_wallet_orders v WHERE lower(v.web_username) = lower(s.matched_username))) AS user_orders,
      ((SELECT COALESCE(SUM(o.price_vnd), 0) FROM shop_wallet_orders o
          WHERE lower(o.web_username) = lower(s.matched_username) AND o.refunded = 0
            AND lower(COALESCE(o.status, '')) NOT IN ('cancelled', 'canceled', 'failed', 'refunded'))
        + (SELECT COALESCE(SUM(v.price_vnd), 0) FROM vsphone_wallet_orders v
          WHERE lower(v.web_username) = lower(s.matched_username) AND v.refunded = 0
            AND lower(COALESCE(v.status, '')) NOT IN ('cancelled', 'canceled', 'failed', 'refunded'))) AS user_spent
    FROM sepay_transactions s
    LEFT JOIN users u ON COALESCE(s.matched_username, '') <> '' AND lower(u.username) = lower(s.matched_username)
    ${filtered ? "WHERE s.status = ?2" : ""}
    ORDER BY s.id DESC LIMIT ?1`;
  const stmt = filtered ? env.DB.prepare(sql).bind(safeLimit, st) : env.DB.prepare(sql).bind(safeLimit);
  const res = await stmt.all();
  const rows = Array.isArray(res?.results) ? res.results : [];
  return rows.map((r) => ({
    id: r.id,
    sepay_tx_id: r.sepay_tx_id,
    reference_code: r.reference_code || "",
    gateway: r.gateway || "",
    content: r.content || "",
    transfer_amount: Number(r.transfer_amount || 0),
    credited_amount: Number(r.credited_amount || 0),
    matched_username: r.matched_username || "",
    status: r.status || "pending",
    created_at: r.created_at,
    balance_after: r.balance_after === null || r.balance_after === undefined ? null : Number(r.balance_after),
    account: r.user_id ? {
      id: r.user_id,
      username: r.user_username || r.matched_username || "",
      email: r.user_email || "",
      balance: Number(r.user_balance || 0),
      total_deposited: Number(r.user_total_deposited || 0),
      created_at: r.user_created_at || "",
      orders_count: Number(r.user_orders || 0),
      spent_vnd: Number(r.user_spent || 0)
    } : null
  }));
}

// Bảng top chỉ đọc số tiền đã được ghi nhận thực tế vào total_deposited.
// Không suy ra từ biến động số dư, đơn mua hàng hoặc giao dịch đang chờ.
async function handleReview(request, env, origin) {
  const say = (status, message, http = 200) => jsonRes({ status, message }, http, origin);
  const sess = await getSessionFromToken(env, extractBearerToken(request));
  if (!sess) return say(false, "Vui lòng đăng nhập để đánh giá.", 401);
  const b = await request.json().catch(() => ({}));
  const code = String(b.order_code || "").trim(), stars = Math.round(Number(b.stars)), content = String(b.content || "").trim().slice(0, 500);
  if (!code || !(stars >= 1 && stars <= 5)) return say(false, "Hãy chọn số sao.", 400);
  const user = String(sess.username).toLowerCase();
  const one = (sql) => env.DB.prepare(sql).bind(code, user).first().catch(() => null);
  let pack = "";
  let o = await one("SELECT status st, robux_amount n, service_type s FROM shop_wallet_orders WHERE order_code=?1 AND lower(web_username)=?2 AND refunded=0");
  if (o && shopStatusIsCompleted(o.st)) pack = `${o.n} R$ • Robux ${/120/.test(String(o.s)) ? "120h" : "1s"}`;
  if (!o) {
    o = await one("SELECT status st, quantity n, plan_label s FROM vsphone_wallet_orders WHERE order_code=?1 AND lower(web_username)=?2 AND refunded=0");
    if (o && shopStatusIsCompleted(o.st)) pack = `${o.n} mã VSPhone ${o.s || ""}`;
  }
  if (!o) {
    o = await one("SELECT COUNT(*) n FROM blox_accounts WHERE order_code=?1 AND lower(buyer)=?2");
    if (o && o.n) pack = `${o.n} acc Blox Fruit`;
  }
  if (!pack) return say(false, "Chỉ đánh giá được đơn đã hoàn tất của bạn.", 403);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_reviews (order_code TEXT PRIMARY KEY, username TEXT, stars INTEGER, content TEXT, created_at TEXT)").run();
  const saved = await env.DB.prepare("INSERT OR IGNORE INTO shop_reviews VALUES (?1,?2,?3,?4,?5)").bind(code, user, stars, content, new Date().toISOString()).run();
  if (!saved.meta.changes) return say(false, "Đơn này đã được đánh giá rồi.", 409);
  const hook = String(env.DISCORD_REVIEW_WEBHOOK_URL || "").trim();
  if (hook) {
    const embed = {
      author: { name: "Đánh giá mới • Shop Miyano" },
      title: `${"⭐".repeat(stars)}  ${["Rất tệ", "Chưa hài lòng", "Bình thường", "Hài lòng", "Tuyệt vời"][stars - 1]} (${stars}/5)`,
      description: content ? `> ${content.replace(/\n/g, "\n> ")}` : "*Khách chỉ chấm sao.*",
      color: stars >= 4 ? 0xfbbf24 : stars === 3 ? 0x60a5fa : 0xef4444,
      fields: [
        { name: "👤 Khách hàng", value: `@${user.slice(0, 2)}*****${user.slice(-1)}`, inline: true },
        { name: "📦 Sản phẩm", value: pack, inline: true },
        { name: "🧾 Mã đơn", value: `\`${code}\``, inline: false }
      ],
      footer: { text: "✅ Đã xác minh mua hàng" },
      timestamp: new Date().toISOString()
    };
    await fetch(hook, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "Shop Miyano • Đánh giá", allowed_mentions: { parse: [] }, embeds: [embed] }) }).catch(() => {});
  }
  return say(true, "Đã gửi đánh giá, cảm ơn bạn!");
}

let shopCodesReady = false;
async function shopCode(env, prefix, src = crypto.randomUUID()) {
  if (!shopCodesReady) { await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_codes (code TEXT PRIMARY KEY, src TEXT UNIQUE)").run(); shopCodesReady = true; }
  for (let i = 0; i < 20; i++) {
    const n = 10000 + crypto.getRandomValues(new Uint32Array(1))[0] % 90000;
    await env.DB.prepare("INSERT OR IGNORE INTO shop_codes (code, src) VALUES (?1, ?2)").bind(prefix + n, src).run();
    const got = await env.DB.prepare("SELECT code FROM shop_codes WHERE src=?1").bind(src).first();
    if (got) return got.code;
  }
  throw new Error("Không tạo được mã đơn, vui lòng thử lại.");
}

let recentOrdersMemo = { t: 0, rows: [] };
async function listRecentOrders(env) {
  if (!hasDb(env)) return [];
  if (Date.now() - recentOrdersMemo.t < 20000) return recentOrdersMemo.rows;
  const q = (sql) => env.DB.prepare(sql).all().then(r => r.results || []).catch(() => []);
  const [robux, vsp, blox] = await Promise.all([
    q("SELECT web_username u, service_type s, robux_amount n, status st, done_image img, created_at t, updated_at up, gamepass_id g FROM shop_wallet_orders WHERE refunded=0 ORDER BY updated_at DESC LIMIT 60"),
    q(`SELECT web_username u, plan_label s, quantity n, created_at t FROM vsphone_wallet_orders WHERE refunded=0 AND ${sqlStatusInSet("status", VSPHONE_COMPLETED_STATUSES)} ORDER BY created_at DESC LIMIT 3`),
    q("SELECT buyer u, COUNT(*) n, sold_at t FROM blox_accounts WHERE order_code IS NOT NULL GROUP BY order_code ORDER BY sold_at DESC LIMIT 3")
  ]);
  const mask = (v) => { const s = String(v || ""); return s.length < 4 ? s.slice(0, 1) + "***" : s.slice(0, 2) + "*****" + s.slice(-1); };
  const item = (r, title) => ({ user: mask(r.u), title, image: normalizePartnerImageUrl(r.img) || "", at: r.t });
  const bf = await bfItems(env).catch(() => []);
  const bfRow = (r) => { const it = bf.find((x) => String(x.id) === String(r.g)); return { ...item({ ...r, t: r.up }, `${it && bfType(it.name) === "fruit" ? "Trái vĩnh viễn" : "Gamepass"} ${it?.name || "Blox Fruit"}`), image: it?.icon || "", icon: true }; };
  const rows = [
    ...robux.filter(r => shopStatusIsCompleted(r.st)).map(r => r.s === "bf_gamepass" ? bfRow(r) : item(r, `${r.n} R$ • Robux ${/120/.test(String(r.s)) ? "120h" : "1s"}`)),
    ...vsp.map(r => item(r, `${r.n} mã VSPhone ${r.s || ""}`)),
    ...blox.map(r => item(r, `${r.n} acc Blox Fruit`))
  ].sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, 5);
  recentOrdersMemo = { t: Date.now(), rows };
  return rows;
}

async function listTopDepositors(env, limit = 10) {
  if (!hasDb(env)) return [];
  await ensureAuthTables(env);
  await ensureUsersTotalDepositedColumn(env);
  const safeLimit = Math.min(100, Math.max(1, Number(limit) || 10));
  const res = await env.DB.prepare(`
    SELECT
      u.username,
      COALESCE(u.total_deposited, 0) AS total_amount,
      (SELECT COUNT(*) FROM wallet_transactions wt
        WHERE lower(wt.username)=lower(u.username)
          AND wt.delta > 0
          AND wt.kind IN ('sepay','card_approve','deposit','topup')) AS tx_count
    FROM users u
    WHERE COALESCE(u.total_deposited, 0) > 0
    ORDER BY COALESCE(u.total_deposited, 0) DESC, lower(u.username) ASC
    LIMIT ?1
  `).bind(safeLimit).all();
  return Array.isArray(res?.results) ? res.results.map(r => ({
    username: String(r.username || ''),
    total_amount: Number(r.total_amount || 0),
    total_deposited: Number(r.total_amount || 0),
    tx_count: Number(r.tx_count || 0)
  })) : [];
}

async function listWalletHistoryAdmin(env, username = "") {
  if (!hasDb(env)) return [];
  await ensureAuthTables(env);
  const clean = String(username || "").replace(/^@+/, "").trim().toLowerCase();
  if (clean) {
    const res = await env.DB.prepare(
      "SELECT id, username, delta, balance_after, kind, note, ref_code, created_at FROM wallet_transactions WHERE lower(username) = ?1 ORDER BY id DESC LIMIT 200"
    ).bind(clean).all();
    return Array.isArray(res?.results) ? res.results : [];
  }
  const res = await env.DB.prepare(
    "SELECT id, username, delta, balance_after, kind, note, ref_code, created_at FROM wallet_transactions ORDER BY id DESC LIMIT 200"
  ).all();
  return Array.isArray(res?.results) ? res.results : [];
}

function extractOrdersArrayFromPartnerResponse(raw) {
  if (Array.isArray(raw)) return raw;
  if (!raw || typeof raw !== "object") return [];
  const candidates = [
    raw.orders,
    raw.items,
    raw.list,
    raw.transactions,
    raw.data?.orders,
    raw.data?.items,
    raw.data?.list,
    raw.data?.transactions,
    Array.isArray(raw.data) ? raw.data : null
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) return c;
  }
  return [];
}


async function syncSingleOrderFromPartner(env, orderCode, pushed = null) {
  if (!hasDb(env) || !getShouldCareApiKey(env)) return { ok: false, message: "Thiếu D1 hoặc SHOULDCARE_API_KEY" };
  await ensureShopWalletOrdersTable(env);
  const code = String(orderCode || "").trim().toUpperCase();
  const row = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE upper(order_code)=?1 LIMIT 1").bind(code).first();
  if (!row) return { ok: false, message: "Không tìm thấy đơn Shop Miyano" };
  if (row.service_type === "bf_gamepass") return syncGamepassOrder(env, row);
  if (row.admin_decision) return { ok: true, order: row, unchanged: true };
  if (String(row.display_content || "").includes(PARTIAL_HOLD)) return { ok: true, order: row, unchanged: true };
  const alreadyRefunded = Number(row.refunded || 0) === 1;
  if (alreadyRefunded) {
    // Đã hoàn tiền: không đổi trạng thái/không hoàn lại; chỉ sửa nội dung + ảnh bằng chứng theo phản hồi hệ thống.
    const fixed = await persistStoredAgentInfo(env, row);
    if (fixed) return { ok: true, order: fixed, refreshed: true };
    if (String(row.done_image || "").trim() || !String(row.partner_order_code || "").trim()) return { ok: true, order: row, unchanged: true };
  }
  const partnerCode = String(row.partner_order_code || "").trim();
  const stuck = pushed ? null : await resolveStoredShopOrderRejection(env, row);
  if (stuck) return { ok: stuck.refund.ok, order: stuck.fresh, refund: stuck.refund };
  if (!partnerCode) {
    return { ok: false, unchanged: true, message: "Chưa có mã hệ thống; giữ nguyên trạng thái và nội dung gốc." };
  }
  const forced = pushed ? null : await forcePartnerCheck(env, partnerCode, row.status);
  for (const ep of pushed ? ["webhook"] : [
    `/orders/status?order_code=${encodeURIComponent(partnerCode)}`,
    null,
    `/orders/status?order_id=${encodeURIComponent(partnerCode)}`
  ]) {
    try {
      const res = pushed ? { ok: true, status: 200, data: pushed } : (ep ? await callShouldCare(env, ep, { method: "GET" }) : forced);
      if (!res?.data) continue;
      const lookupText = JSON.stringify(res.data || {}).toLowerCase();
      // Endpoint kiểm tra có thể trả 404/not-found dù đơn đã được nhận; tuyệt đối
      // không xem lỗi tra cứu là lệnh hủy/hoàn tiền.
      if (!pushed && (Number(res.status) >= 400 || /không tìm thấy đơn|khong tim thay don|order not found|not found|does not exist/.test(lookupText))) continue;
      const pd = extractPartnerOrderData(res.data);
      const rejected = !(pushed && shopStatusIsCompleted(pd.status)) && isExplicitPartnerRejection(res.status, res.data, pd);
      if ((!res.ok || res.data.status === false) && !rejected) continue;
      if (alreadyRefunded) {
        if (!rejected || (!pd.content && !pd.image)) continue;
        const shown = getShopDisplayContent("cancelled", pd.content, row.service_type) || pd.content || row.display_content || "";
        await env.DB.prepare("UPDATE shop_wallet_orders SET partner_status='cancelled',partner_note=?1,supplier_content=?2,display_content=?1,done_image=CASE WHEN ?3!='' THEN ?3 ELSE done_image END,raw_response=?4 WHERE order_code=?5 AND refunded=1")
          .bind(shown, pd.content || row.supplier_content || "", pd.image, JSON.stringify(res.data).slice(0,12000), row.order_code).run();
        const freshRefunded = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
        return { ok: true, endpoint: ep, order: freshRefunded, refreshed: true };
      }
      let status = rejected ? "cancelled" : (pd.status || row.status);
      const stage = shopStatusIsCompleted(status) || shopStatusNeedsRefund(status) ? "" : partnerStage(pd.raw_status, status);
      if (stage) status = "processing";
      const supplierContent = applyQueuedContent(pd.raw_status, status, row.service_type, pd.content || pd.note || row.supplier_content || (rejected ? "Hệ thống xác nhận không nhận đơn" : ""));
      const displayContent = getShopDisplayContent(status, supplierContent, row.service_type);
      const now = new Date().toISOString();
      await env.DB.prepare(`UPDATE shop_wallet_orders SET partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status=?2,partner_status=?2,partner_note=?3,supplier_content=?4,display_content=?5,done_image=CASE WHEN ?6!='' THEN ?6 ELSE done_image END,raw_response=?7,updated_at=?8 WHERE order_code=?9`)
        .bind(pd.code, status, displayContent || supplierContent, supplierContent, displayContent, pd.image, JSON.stringify(res.data).slice(0,12000), now, row.order_code).run();
      await savePartnerStage(env, row.order_code, stage);
      let refund = null;
      if (shopStatusNeedsRefund(status)) refund = await refundShopWalletOrderAtomic(env, code, supplierContent || "Hệ thống xác nhận hủy đơn");
      const fresh = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
      return { ok: true, endpoint: ep, order: fresh, refund };
    } catch {}
  }
  if (alreadyRefunded) return { ok: true, order: row, unchanged: true };
  return { ok: false, message: "Hệ thống chưa trả trạng thái mới" };
}

async function syncShopWalletOrders(env, limit = 100) {
  if (!hasDb(env) || !getShouldCareApiKey(env)) return { ok: false, synced: 0, message: "Thiếu D1 hoặc SHOULDCARE_API_KEY" };
  await ensureShopWalletOrdersTable(env);
  const safeLimit = Math.min(20, Math.max(1, Number(limit) || 20));
  const result = await env.DB.prepare(`
    SELECT order_code FROM shop_wallet_orders
    WHERE created_at >= ?2 AND refunded=0 AND (upper(status) NOT IN ('COMPLETED','COMPLETE','SUCCESS','DONE','DELIVERED','PAID_DONE','HOÀN THÀNH','HOÀN TẤT','THÀNH CÔNG') OR (COALESCE(done_image,'')='' AND created_at >= ?3))
    ORDER BY RANDOM() LIMIT ?1
  `).bind(safeLimit, new Date(Date.now() - 10 * 86400000).toISOString(), new Date(Date.now() - 1 * 86400000).toISOString()).all();
  let synced = 0, failed = 0;
  for (const row of (result?.results || [])) {
    const r = await syncSingleOrderFromPartner(env, row.order_code);
    if (r.ok) synced++; else failed++;
  }
  return { ok: failed === 0, synced, failed, checked: (result?.results || []).length };
}

// ===== Bán acc Blox Fruit (D1) =====
const BLOX_PRICE = 5000; // giá mặc định; Admin đổi được, lưu ở blox_config
async function bloxPrice(env) {
  const r = await env.DB.prepare("SELECT v FROM blox_config WHERE k='price'").first();
  return Number(r?.v) > 0 ? Number(r.v) : BLOX_PRICE;
}
async function ensureBlox(env) {
  await ensureAuthTables(env);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS blox_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL COLLATE NOCASE, password TEXT NOT NULL, info TEXT, order_code TEXT, buyer TEXT, sold_at TEXT, created_at TEXT)").run();
  try { await env.DB.prepare("ALTER TABLE blox_accounts ADD COLUMN held INTEGER NOT NULL DEFAULT 0").run(); } catch {}
  // Bảng cũ cấm trùng tài khoản: dựng lại bảng một lần, giữ nguyên toàn bộ dữ liệu (batch = transaction)
  const table = await env.DB.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='blox_accounts'").first();
  if (/UNIQUE/i.test(table?.sql || "")) {
    const cols = "id,username,password,info,order_code,buyer,sold_at,created_at,held";
    await env.DB.batch([
      env.DB.prepare("CREATE TABLE blox_accounts_new (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL COLLATE NOCASE, password TEXT NOT NULL, info TEXT, order_code TEXT, buyer TEXT, sold_at TEXT, created_at TEXT, held INTEGER NOT NULL DEFAULT 0)"),
      env.DB.prepare(`INSERT INTO blox_accounts_new (${cols}) SELECT ${cols} FROM blox_accounts`),
      env.DB.prepare("DROP TABLE blox_accounts"),
      env.DB.prepare("ALTER TABLE blox_accounts_new RENAME TO blox_accounts")
    ]);
  }
  if (!/\bcookie\b/i.test(table?.sql || "")) { try { await env.DB.prepare("ALTER TABLE blox_accounts ADD COLUMN cookie TEXT").run(); } catch {} }
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS blox_config (k TEXT PRIMARY KEY, v INTEGER)").run();
}
async function bloxReal(env) {
  const r = await env.DB.prepare("SELECT COALESCE(SUM(order_code IS NULL AND held=0),0) AS stock, COALESCE(SUM(order_code IS NULL AND held=1),0) AS held, COUNT(order_code) AS sold FROM blox_accounts").first();
  const o = await env.DB.prepare("SELECT v FROM blox_config WHERE k='sold_offset'").first();
  return { stock: Number(r.stock), held: Number(r.held), sold: Number(r.sold), offset: Number(o?.v || 0) };
}
async function bloxCounts(env) {
  const c = await bloxReal(env);
  return { stock: c.stock, sold: Math.max(0, c.sold + c.offset), price: await bloxPrice(env) };
}
// Discord: tuyệt đối không đưa tài khoản/mật khẩu/thông tin acc vào đây
async function sendBloxDiscord(env, o) {
  const hook = String(env.DISCORD_BLOX_WEBHOOK_URL || "").trim() || getOrderLogWebhookUrl(env);
  if (!/^https:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\//i.test(hook)) return;
  const u = String(o.user), masked = u.length > 4 ? `${u.slice(0, 2)}***${u.slice(-2)}` : `${u.slice(0, 1)}***`;
  const site = String(env.SITE_URL || "").trim().replace(/\/+$/, "");
  const embed = {
    title: "🍈 Đơn mới • Acc Blox Fruit Level 1500", color: 0x10b981,
    description: "✅ **Giao acc thành công.** Khách xem acc tại mục Đơn hàng.",
    fields: [discordField("🧾 Mã đơn", `\`${o.code}\``, false), discordField("👤 Khách", masked), discordField("🔢 Số lượng", `${o.qty} acc`), discordField("💰 Thanh toán", fmtVndText(o.total)), discordField("📦 Kho còn", `${o.stock} acc`), discordField("🛒 Đã bán", `${o.sold} acc`)],
    footer: { text: "Shop Miyano" }, timestamp: new Date().toISOString(),
    ...(site ? { thumbnail: { url: `${site}/Blox-Fruit.png` } } : {})
  };
  try { await fetch(hook, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "Shop Miyano • Blox Fruit", allowed_mentions: { parse: [] }, embeds: [embed] }) }); } catch {}
}
// ===== Gamepass Blox Fruit (duyệt tay) =====
let bfCache = null;
async function bfItems(env) {
  if (!bfCache || Date.now() - bfCache.at > 60000) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS bf_catalog (k INTEGER PRIMARY KEY, v TEXT)").run();
    const saved = await env.DB.prepare("SELECT v FROM bf_catalog WHERE k=1").first();
    bfCache = { at: Date.now(), items: saved ? JSON.parse(saved.v) : [] };
  }
  return bfCache.items;
}
// Giá bán do admin đặt: D1 shop_prices, khóa bf:<item_id>
async function bfPrices(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_prices (k TEXT PRIMARY KEY, v INTEGER NOT NULL)").run();
  const r = await env.DB.prepare("SELECT k,v FROM shop_prices WHERE k LIKE 'bf:%'").all();
  return new Map((r.results || []).map((x) => [x.k.slice(3), Number(x.v)]));
}
const BF_FRUITS = new Set("rocket spin blade chop spring bomb smoke spike flame ice sand dark eagle falcon diamond light rubber ghost magma quake buddha love creation spider sound phoenix portal lightning rumble pain paw blizzard gravity mammoth trex dough shadow venom gas spirit tiger leopard yeti kitsune control dragon magnet barrier".split(" "));
const bfType = (name) => BF_FRUITS.has(String(name).toLowerCase().replace(/[^a-z0-9]/g, "").replace(/fruit$/, "")) ? "fruit" : "pass";
async function bfDoneEmbed(env, row) {
  const it = (await bfItems(env).catch(() => [])).find((x) => String(x.id) === String(row.gamepass_id));
  const fruit = it && bfType(it.name) === "fruit";
  return { title: `${fruit ? "🍎 TRÁI VĨNH VIỄN" : "🎮 GAMEPASS"} BLOX FRUIT • HOÀN TẤT`, description: `**${it?.name || "Gamepass"}** đã gift cho **@${row.roblox_username}** ✅`, color: fruit ? 0xf97316 : 0x7c3aed, thumbnail: it?.icon ? { url: it.icon } : undefined, fields: [discordField("🧾 Mã đơn", row.order_code), discordField("💎 Giá trị", `${row.robux_amount} R$`), discordField("💰 Thanh toán", fmtVndText(row.price_vnd)), discordField("🌐 Tài khoản web", `@${row.web_username}`)], timestamp: new Date().toISOString(), footer: { text: "Shop Miyano • Blox Fruit" } };
}
// ===== Atlantis SuperPass (key: Secret ATLANTIS_API_KEY) =====
const ATL = "https://atlantiscmnt.com/api/robux/v1", BF_PLACE = 2753915549;
let atlCache;
async function atlList() {
  if (atlCache && Date.now() - atlCache.at < 60000) return atlCache.items;
  try {
    const j = await (await fetch(`${ATL}/superpass/games/${BF_PLACE}?limit=60`, { signal: AbortSignal.timeout(8000) })).json();
    if (!Array.isArray(j.items)) return [];
    atlCache = { at: Date.now(), items: j.items };
    return j.items;
  } catch { return []; }
}
const atlNorm = (n) => String(n).toLowerCase().replace(/[^a-z0-9]/g, "");
const atlOf = (live, x) => live.find((a) => String(a.item_id) === String(x.id)) || live.find((a) => atlNorm(a.name) === atlNorm(x.name));
async function atl(env, path, body) {
  try {
    const res = await fetch(ATL + path, { method: body ? "POST" : "GET", headers: { Accept: "application/json", "Content-Type": "application/json", Authorization: `Bearer ${String(env.ATLANTIS_API_KEY || "").trim()}` }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    const j = await res.json().catch(() => null);
    return { d: j?.order || j?.data?.order || j?.data || j || {}, no: (res.status >= 400 && res.status < 500) || j?.success === false, msg: String(j?.message || j?.error || res.status) };
  } catch { return { d: {}, no: false }; }
}
const srcTable = (env) => env.DB.prepare("CREATE TABLE IF NOT EXISTS bf_src (code TEXT PRIMARY KEY, ref TEXT)").run(); // có dòng = đơn Atlantis
const srcRef = (env, code, ref) => env.DB.prepare("UPDATE bf_src SET ref=?2 WHERE code=?1").bind(code, ref).run();
const bfSet = (env, code, status, step, text) => env.DB.prepare("UPDATE shop_wallet_orders SET status=?1,partner_status=?2,partner_note=?3,display_content=?3,updated_at=?4 WHERE order_code=?5 AND status='processing' AND refunded=0").bind(status, step, text, new Date().toISOString(), code).run();
async function atlSend(env, row) {
  if (!env.ATLANTIS_API_KEY) return [false, "Chưa thêm Secret ATLANTIS_API_KEY.", 500];
  const it = (await bfItems(env)).find((x) => String(x.id) === String(row.gamepass_id));
  const a = it && atlOf(await atlList(), it);
  if (!a) return [false, "Không lấy được gói này từ Atlantis.", 502];
  const lock = await env.DB.prepare("UPDATE bf_src SET ref='SENDING' WHERE code=?1 AND ref IN ('','FAIL')").bind(row.order_code).run();
  if (!lock.meta.changes) return [false, "Đơn đã gửi, không gửi lại.", 409];
  const r = await atl(env, "/superpass/orders", { place_id: BF_PLACE, item_id: a.item_id, roblox_username: row.roblox_username, max_price_vnd: Number(row.price_vnd) });
  const id = r.d.orderId || r.d.order_id || r.d.id;
  if (id && !r.no) {
    await srcRef(env, row.order_code, String(id));
    await bfSet(env, row.order_code, "processing", "approved", "Đang xử lý đơn");
    return [true, "Đã gửi Atlantis: " + id];
  }
  if (r.no) { await srcRef(env, row.order_code, "FAIL"); return [false, "Atlantis từ chối: " + r.msg, 502]; }
  return [false, "Không rõ kết quả. Kiểm tra trên Atlantis trước khi làm tiếp.", 502];
}
const shTable = (env) => env.DB.batch(["bf_sh (code TEXT PRIMARY KEY, ref TEXT)", "bf_info (code TEXT PRIMARY KEY, status TEXT, note TEXT, img TEXT)"].map((t) => env.DB.prepare("CREATE TABLE IF NOT EXISTS " + t)));
const shCostSave = (env, code, price) => Number(price) > 0 && env.DB.prepare("UPDATE shop_wallet_orders SET unit_cost_vnd=?1*1.0/robux_amount WHERE order_code=?2 AND robux_amount>0").bind(Number(price), code).run().catch(() => null);
// Đồng bộ trạng thái, nội dung, ảnh từ đại lý (nội dung gốc chỉ admin xem)
async function dlApply(env, row, d, base) {
  const st = String(d.status || "").toLowerCase(), t = `${st} ${d.status_label || d.status_text || ""}`.toLowerCase();
  const step = /^(completed|success|done)$/.test(st) || t.includes("hoàn thành") ? "completed" : /^(failed|cancell?ed|refunded|error)$/.test(st) || /huỷ|hủy/.test(t) ? "failed" : /queue|xếp hàng/.test(t) || (d.is_preorder && /processing|pending/.test(st)) ? "queued" : /working|doing|progress|đang làm/.test(t) ? "working" : "";
  let img = "";
  for (const o of [d, d.items?.[0] || {}]) for (const [k, v] of Object.entries(o)) {
    const u = String((Array.isArray(v) ? v[0] : v) || "");
    if (!img && /proof|screenshot|(complet|result|deliver)\w*(image|img|photo)/i.test(k) && /^(https?:\/\/|\/)/.test(u)) img = u[0] === "/" ? base + u : u;
  }
  await env.DB.prepare("INSERT INTO bf_info VALUES (?1,?2,?3,?4) ON CONFLICT(code) DO UPDATE SET status=?2,note=?3,img=CASE WHEN ?4='' THEN img ELSE ?4 END").bind(row.c, String(d.status_label || d.status || ""), String(d.status_note || d.admin_note || d.note || d.message || "").slice(0, 500), img).run();
  if (step && step !== "failed" && step !== row.ps) await bfSet(env, row.c, step === "completed" ? "completed" : "processing", step, BF_STEPS[step]);
  return step;
}
const shRef = (env, code, ref) => env.DB.prepare("INSERT OR REPLACE INTO bf_sh VALUES (?1,?2)").bind(code, ref).run();
async function shSend(env, row, hook) {
  if (row.partner_status !== "waiting") return [false, "Đơn vừa đổi trạng thái, hãy tải lại.", 409];
  const it = (await bfItems(env)).find((x) => String(x.id) === String(row.gamepass_id));
  const a = it && shOf(await shList(env, true), it);
  if (!a?.vnd) return [false, "Không tìm được đúng gói hoặc giá bên Should, chưa gửi.", 502];
  if (a.vnd > Number(row.price_vnd)) return [false, `Giá Should ${a.vnd}đ cao hơn tiền khách trả, chưa gửi.`, 409];
  await shTable(env);
  await env.DB.prepare("INSERT OR IGNORE INTO bf_sh VALUES (?1,'FAIL')").bind(row.order_code).run();
  const lock = await env.DB.prepare("UPDATE bf_sh SET ref='SENDING' WHERE code=?1 AND ref='FAIL'").bind(row.order_code).run();
  if (!lock.meta.changes) return [false, "Đơn đã gửi, không gửi lại.", 409];
  const r = await callShouldCare(env, "/orders/gift-ingame", { method: "POST", body: { place_id: BF_PLACE, username: row.roblox_username, item_ids: [a.id], webhook_url: hook, idempotency_key: `${row.order_code}:${row.updated_at}` } }).catch(() => null);
  const id = r?.data?.data?.order_code;
  if (r?.ok && id) {
    await shRef(env, row.order_code, id);
    await bfSet(env, row.order_code, "processing", "approved", "Đang xử lý đơn");
    await shCostSave(env, row.order_code, r.data.data.price);
    return [true, "Đã gửi Should: " + id];
  }
  if (r && r.status >= 400 && r.status < 500) { await shRef(env, row.order_code, "FAIL"); return [false, "Should từ chối: " + (r.data?.message || r.status), 502]; }
  return [false, "Không rõ kết quả. Kiểm tra trên Should trước khi làm tiếp.", 502];
}
async function shSync(env) {
  await shTable(env);
  const rows = (await env.DB.prepare("SELECT s.code c, s.ref, o.partner_status ps FROM bf_sh s JOIN shop_wallet_orders o ON o.order_code=s.code WHERE o.status='processing' AND o.refunded=0 AND s.ref NOT IN ('FAIL','SENDING') LIMIT 10").all()).results || [];
  for (const x of rows) {
    const r = await callShouldCare(env, "/orders/check-status", { method: "POST", body: { order_code: x.ref } }).catch(() => null);
    const d = r?.data?.data?.order || r?.data?.data;
    if (!d?.status) continue;
    await shCostSave(env, x.c, d.price);
    if ((await dlApply(env, x, d, "https://shopshouldcare.com")) === "failed") { await shRef(env, x.c, "FAIL"); await bfSet(env, x.c, "processing", "waiting", "Đang chờ duyệt"); }
  }
}
async function atlSync(env) {
  await shSync(env).catch(() => null);
  await srcTable(env);
  const rows = (await env.DB.prepare("SELECT s.code c, s.ref, o.partner_status ps FROM bf_src s JOIN shop_wallet_orders o ON o.order_code=s.code WHERE o.status='processing' AND o.refunded=0 AND s.ref NOT IN ('','FAIL','SENDING') LIMIT 10").all()).results || [];
  for (const x of rows) {
    const d = (await atl(env, "/superpass/orders/" + encodeURIComponent(x.ref))).d;
    if (d.status && (await dlApply(env, x, d, "https://atlantiscmnt.com")) === "failed") { await srcRef(env, x.c, "FAIL"); await bfSet(env, x.c, "processing", "waiting", "Đang chờ duyệt"); }
  }
}
// Giá gốc Should lấy tự động (Blox Fruit), nhớ tạm 60 giây
let shCache;
async function shList(env, fresh) {
  if (!fresh && shCache && Date.now() - shCache.at < 60000) return shCache.items;
  const get = async (path) => { const r = await withTimeout(callShouldCare(env, path), 8000).catch(() => null); return r?.ok ? r.data?.data : null; };
  const d = await get(`/gift-ingame/items?place_id=${BF_PLACE}`), items = (Array.isArray(d) ? d : d?.items) || [];
  if (items.length) items.rate = Number(d.rate_vnd_per_1000) || Number((await get("/gift-ingame/games"))?.rate_vnd_per_1000) || 0;
  shCache = { at: Date.now(), items };
  return items;
}
const shOf = (live, x) => {
  const byId = live.find((a) => String(a.item_id ?? a.id) === String(x.id));
  const hits = live.filter((a) => atlNorm(a.name) === atlNorm(x.name) && (!a.price_robux || !x.robux || Number(a.price_robux) === Number(x.robux)));
  const a = byId || (hits.length === 1 ? hits[0] : null);
  if (!a) return null;
  const robux = Number(a.price_robux ?? a.robux ?? x.robux) || 0;
  const vnd = Math.ceil(Math.max(Number(a.cost_vnd ?? a.price_vnd ?? a.price) || 0, (robux * (live.rate || 0)) / 1000));
  return { id: Number(a.item_id ?? a.id), vnd: vnd >= Math.max(1, robux * 50) ? vnd : 0 }; // dưới 50đ/R$ là đọc sai trường, bỏ
};
const bfCosted = (items, set, live = []) => items.map((x) => { const v = shOf(live, x)?.vnd || 0; return { ...x, type: bfType(x.name), cost: v || set.get("cost:" + x.id) || 0, auto: !!v }; });
// Khách không thấy giá gốc; giá bán thấp hơn giá gốc thì tạm ẩn để không bán lỗ
async function bfList(env) {
  const [items, set] = await Promise.all([bfItems(env), bfPrices(env)]);
  const closed = !!set.get("closed"), live = await atlList(), shl = await shList(env);
  const out = bfCosted(items, set, shl).map(({ cost, auto, ...x }) => { const a = atlOf(live, x), q = set.get("a:" + x.id), p = set.get(String(x.id)), sh = !closed && p > 0 && p >= cost ? p : null, atl = !closed && a && q >= a.price_vnd ? q : null; return { ...x, prices: { sh, atl }, price: sh || atl }; });
  out.closed = closed;
  return out;
}
async function bfAdmin(request, env, origin) {
  const set = await bfPrices(env);
  const shl = await shList(env);
  const items = bfCosted(await bfItems(env), set, shl);
  const live = await atlList();
  if (request.method !== "POST") return jsonRes({ status: true, shLive: shl.length > 0, closed: !!set.get("closed"), items: items.map((x) => ({ ...x, price: set.get(String(x.id)) || "", aprice: set.get("a:" + x.id) || "", acost: atlOf(live, x)?.price_vnd || 0 })) }, 200, origin);
  const body = (await readJsonBody(request)) || {};
  if (typeof body.closed === "boolean") {
    await env.DB.prepare("INSERT INTO shop_prices (k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2").bind("bf:closed", body.closed ? 1 : 0).run();
    return jsonRes({ status: true }, 200, origin);
  }
  const stmts = [], bad = [];
  const put = (k, raw) => stmts.push(raw === "" ? env.DB.prepare("DELETE FROM shop_prices WHERE k=?1").bind(k) : env.DB.prepare("INSERT INTO shop_prices (k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2").bind(k, Number(raw)));
  const valid = (raw) => raw === "" || (Number.isInteger(Number(raw)) && Number(raw) > 0 && Number(raw) <= 10000000);
  for (const it of items) {
    const q = body.aprices?.[it.id];
    if (q !== undefined) { const a = atlOf(live, it); if (!valid(q) || (q !== "" && !(a && Number(q) >= a.price_vnd))) bad.push(it.name); else put(`bf:a:${it.id}`, q); }
    const c = body.costs?.[it.id], p = body.prices?.[it.id];
    if (c === undefined && p === undefined) continue;
    const cost = c === undefined ? it.cost : Number(c);
    if ((c !== undefined && !valid(c)) || (p !== undefined && (!valid(p) || (p !== "" && Number(p) < cost)))) { bad.push(it.name); continue; }
    if (c !== undefined) put(`bf:cost:${it.id}`, c);
    if (p !== undefined) put(`bf:${it.id}`, p);
  }
  if (bad.length) return jsonRes({ status: false, message: `Giá không hợp lệ hoặc giá bán thấp hơn giá gốc: ${bad.slice(0, 5).join(", ")}` }, 400, origin);
  if (stmts.length) await env.DB.batch(stmts);
  return jsonRes({ status: true }, 200, origin);
}
const bfGet = (env, code) => env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE order_code=?1").bind(code).first();
async function bfRefund(env, code, reason) {
  await env.DB.prepare("UPDATE shop_wallet_orders SET status='cancelled',partner_status='refunded',partner_note=?1,display_content=?1,updated_at=?2 WHERE order_code=?3 AND refunded=0 AND status='processing'").bind(reason, new Date().toISOString(), code).run();
  return refundShopWalletOrderAtomic(env, code, reason);
}
async function syncGamepassOrder(env, row) {
  if (row.status === "cancelled" && !Number(row.refunded)) await refundShopWalletOrderAtomic(env, row.order_code, row.partner_note || undefined);
  if (row.status === "processing" && row.partner_status !== "waiting" && (await claimEvery(env, "__gpsync__", 20000))) {
    await atlSync(env).catch(() => null);
    row = (await bfGet(env, row.order_code)) || row;
  }
  return { ok: true, order: row, unchanged: true };
}
// Ảnh + tên Roblox gắn theo đơn, để lỗi thì gift tay đúng nick
async function bfWho(env, orders) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS bf_who (code TEXT PRIMARY KEY, uid TEXT, name TEXT, display TEXT, avatar TEXT)").run();
  const map = new Map(((await env.DB.prepare("SELECT * FROM bf_who").all()).results || []).map((x) => [x.code, x]));
  const miss = orders.filter((o) => !map.has(o.order_code)).slice(0, 80);
  if (!miss.length) return map;
  const get = (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(5000) }).then((r) => r.json());
  const users = (await get("https://users.roblox.com/v1/usernames/users", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ usernames: [...new Set(miss.map((o) => o.roblox_username))], excludeBannedUsers: false }) })).data || [];
  if (!users.length) return map;
  const pics = (await get(`https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${users.map((u) => u.id).join(",")}&size=150x150&format=Png`).catch(() => null))?.data || [];
  const save = [];
  for (const o of miss) {
    const u = users.find((x) => String(x.requestedUsername).toLowerCase() === String(o.roblox_username).toLowerCase());
    if (!u) continue;
    const row = { code: o.order_code, uid: String(u.id), name: u.name, display: u.displayName, avatar: pics.find((x) => x.targetId === u.id)?.imageUrl || "" };
    map.set(row.code, row);
    if (row.avatar) save.push(env.DB.prepare("INSERT OR REPLACE INTO bf_who VALUES (?1,?2,?3,?4,?5)").bind(row.code, row.uid, row.name, row.display, row.avatar));
  }
  if (save.length) await env.DB.batch(save);
  return map;
}
async function buyGamepass(request, env, origin) {
  const no = (message, s = 400) => jsonRes({ status: false, message }, s, origin);
  const sess = await getSessionFromToken(env, extractBearerToken(request));
  if (!sess) return no("Vui lòng đăng nhập.", 401);
  const b = (await readJsonBody(request)) || {};
  const rid = String(b.client_request_id || ""), rbx = String(b.roblox_username || "").trim(), user = sess.username;
  if (!/^[A-Za-z0-9_-]{12,100}$/.test(rid) || !/^[A-Za-z0-9_]{3,20}$/.test(rbx)) return no("Username Roblox không hợp lệ.");
  await ensureShopWalletOrdersTable(env);
  const reqId = `bfgp:${user.toLowerCase()}:${rid}`;
  const old = await env.DB.prepare("SELECT order_code FROM shop_wallet_orders WHERE client_request_id=?1").bind(reqId).first();
  if (old) return jsonRes({ status: true, order_code: old.order_code }, 200, origin);
  if (await countLimit(env, `bfgp:${user.toLowerCase()}`, 15, true) > 1) return no("Vui lòng đợi 15 giây rồi mua tiếp.", 429);
  const item = (await bfList(env).catch(() => [])).find((x) => String(x.id) === String(b.item_id));
  const source = b.source === "atl" ? "atl" : "sh", price = item?.prices?.[source];
  if (!price) return no("Gói này chưa mở bán.", 409);
  if (Number(b.price) !== price) return no("Giá vừa đổi, hãy mở lại bảng gamepass.", 409);
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_swo_partner ON shop_wallet_orders(partner_order_code)").run();
  const code = await shopCode(env, "GAMEPASS_", reqId), now = new Date().toISOString();
  const robux = item.robux || 1;
  const done = await env.DB.batch([
    env.DB.prepare("UPDATE users SET balance=balance-?1,updated_at=?2 WHERE lower(username)=lower(?3) AND balance>=?1 AND NOT EXISTS (SELECT 1 FROM shop_wallet_orders WHERE client_request_id=?4)").bind(price, now, user, reqId),
    env.DB.prepare("INSERT INTO shop_wallet_orders (order_code,client_request_id,web_username,roblox_username,service_type,robux_amount,price_vnd,gamepass_id,status,display_content,created_at,updated_at) SELECT ?1,?2,?3,?4,'bf_gamepass',?5,?6,?7,'processing',?8,?9,?9 WHERE changes()>0").bind(code, reqId, user, rbx, robux, price, String(item.id), `Gamepass ${item.name}`, now),
    env.DB.prepare("INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at) SELECT username,?1,balance,'shop_order',?2,?3,?4 FROM users WHERE lower(username)=lower(?5) AND changes()>0").bind(-price, `Gamepass ${item.name} ${code}`, code, now, user)
  ]);
  if (!done[1]?.meta?.changes) return no("Số dư ví không đủ.", 409);
  if (source === "atl") { await srcTable(env); await env.DB.prepare("INSERT OR IGNORE INTO bf_src VALUES (?1,'')").bind(code).run(); }
  await env.DB.prepare("UPDATE shop_wallet_orders SET partner_status='waiting',partner_note='Đang chờ duyệt',display_content='Đang chờ duyệt' WHERE order_code=?1").bind(code).run();
  await bfWho(env, [{ order_code: code, roblox_username: rbx }]).catch(() => null);
  return jsonRes({ status: true, order_code: code }, 200, origin);
}
// Duyệt gamepass
const BF_STEPS = { waiting: "Đang chờ duyệt", approved: "Đang xử lý đơn", queued: "Đang xếp hàng", working: "Đang làm", completed: "Hoàn tất" };
async function bfQueue(request, env, origin) {
  const reply = (status, message, s = 200) => jsonRes({ status, message }, s, origin);
  await ensureShopWalletOrdersTable(env);
  if (request.method !== "POST") {
    await atlSync(env);
    const r = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE service_type='bf_gamepass' AND status='processing' AND refunded=0 ORDER BY created_at LIMIT 50").all();
    const hist = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE service_type='bf_gamepass' AND NOT (status='processing' AND refunded=0) ORDER BY created_at DESC LIMIT 30").all();
    const stats = await env.DB.prepare("SELECT status, COUNT(*) AS n, SUM(price_vnd) AS v FROM shop_wallet_orders WHERE service_type='bf_gamepass' GROUP BY status").all();
    const items = await bfItems(env).catch(() => []);
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS bf_notes (code TEXT PRIMARY KEY, note TEXT)").run();
    const notes = new Map(((await env.DB.prepare("SELECT * FROM bf_notes").all()).results || []).map((n) => [n.code, n.note]));
    const named = (o) => { o = { ...o, note: notes.get(o.order_code) || "" }; const it = items.find((x) => String(x.id) === String(o.gamepass_id)); return { ...o, name: it?.name || o.display_content, icon: it?.icon || "" }; };
    const src = new Map(((await env.DB.prepare("SELECT * FROM bf_src").all()).results || []).map((x) => [x.code, x.ref]));
    const who = await bfWho(env, [...(r.results || []), ...(hist.results || [])]).catch(() => new Map());
    const sent = new Map(((await env.DB.prepare("SELECT * FROM bf_sh").all()).results || []).map((x) => [x.code, x.ref]));
    const info = new Map(((await env.DB.prepare("SELECT * FROM bf_info").all()).results || []).map((x) => [x.code, x]));
    const tag = (o) => ({ ...named(o), src: src.has(o.order_code) ? "atl" : "sh", ref: src.get(o.order_code) || sent.get(o.order_code) || "", who: who.get(o.order_code), info: info.get(o.order_code) });
    return jsonRes({ status: true, orders: (r.results || []).map(tag), history: (hist.results || []).map(tag), stats: stats.results || [] }, 200, origin);
  }
  const b = (await readJsonBody(request)) || {};
  const row = await bfGet(env, String(b.code || ""));
  if (!row || row.service_type !== "bf_gamepass") return reply(false, "Không tìm thấy đơn.", 404);
  const note = String(b.note || "").trim().slice(0, 1000);
  if (b.note !== undefined) {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS bf_notes (code TEXT PRIMARY KEY, note TEXT)").run();
    await env.DB.prepare("INSERT OR REPLACE INTO bf_notes (code,note) VALUES (?1,?2)").bind(row.order_code, note).run();
  }
  if (b.action === "note") {
    const def = row.status === "completed" ? "Hoàn tất" : Number(row.refunded) || /cancel|refund/.test(row.status) ? "Shop đã huỷ đơn, tiền đã hoàn vào ví." : BF_STEPS[row.partner_status] || "Đang xử lý đơn";
    await env.DB.prepare("UPDATE shop_wallet_orders SET partner_note=?1,display_content=?1 WHERE order_code=?2").bind(note || def, row.order_code).run();
    return reply(true, "Đã lưu, khách xem được nội dung này.");
  }
  if (row.status !== "processing" || Number(row.refunded)) return reply(false, "Đơn này đã được xử lý.", 409);
  await srcTable(env);
  const s = await env.DB.prepare("SELECT ref FROM bf_src WHERE code=?1").bind(row.order_code).first();
  if (s) {
    const idle = !s.ref || s.ref === "FAIL";
    if ((b.action === "cancel" || b.action === "move") && !idle && !b.force) return reply(false, "Đơn đã gửi Atlantis, hãy kiểm tra bên đó trước.", 409);
    if (b.action === "move") {
      await env.DB.prepare("DELETE FROM bf_src WHERE code=?1").bind(row.order_code).run();
      await bfSet(env, row.order_code, "processing", "waiting", "Đang chờ duyệt");
      return reply(true, "Đã chuyển qua Should.");
    }
    if (b.action === "status" && idle) return reply(false, "Đơn Atlantis: bấm Duyệt hoặc chuyển qua Should.", 409);
    if (b.action === "approve") return reply(...(await atlSend(env, row)));
  }
  if (!s) {
    await shTable(env);
    const h = (await env.DB.prepare("SELECT ref FROM bf_sh WHERE code=?1").bind(row.order_code).first())?.ref;
    if (b.action === "cancel" && h && h !== "FAIL" && !b.force) return reply(false, "Đơn đã gửi Should, hãy kiểm tra bên đó trước.", 409);
    if (b.action === "approve") return reply(...(await shSend(env, row, new URL(request.url).origin + "/api/gamepass/webhook")));
  }
  if (b.action === "cancel") {
    await bfRefund(env, row.order_code, note || "Shop đã huỷ đơn, tiền đã hoàn vào ví.");
    return reply(true, "Đã huỷ và hoàn tiền cho khách.");
  }
  if (b.action === "status") {
    const to = String(b.to || "");
    if (!Object.hasOwn(BF_STEPS, to)) return reply(false, "Trạng thái không hợp lệ.", 400);
    const text = note ? `${BF_STEPS[to]}: ${note}` : BF_STEPS[to];
    const res = await env.DB.prepare("UPDATE shop_wallet_orders SET status=?1,partner_status=?2,partner_note=?3,display_content=?3,updated_at=?4 WHERE order_code=?5 AND status='processing' AND refunded=0").bind(to === "completed" ? "completed" : "processing", to, text, new Date().toISOString(), row.order_code).run();
    return res.meta.changes ? reply(true, "Đã đổi trạng thái: " + BF_STEPS[to]) : reply(false, "Đơn vừa đổi, hãy tải lại.", 409);
  }
  const waiting = row.partner_status === "waiting";
  if (!(b.action === "approve" && waiting) && !(b.action === "done" && !waiting)) return reply(false, "Đơn vừa đổi trạng thái, hãy tải lại.", 409);
  const text = note || (waiting ? "Đang xử lý đơn" : "Hoàn tất");
  const res = await env.DB.prepare("UPDATE shop_wallet_orders SET status=?1,partner_status=?2,partner_note=?3,display_content=?3,updated_at=?4 WHERE order_code=?5 AND partner_status=?6 AND status='processing' AND refunded=0").bind(waiting ? "processing" : "completed", waiting ? "approved" : "completed", text, new Date().toISOString(), row.order_code, row.partner_status).run();
  return res.meta.changes ? reply(true, "Đã chuyển: " + (waiting ? "Đang xử lý" : "Hoàn tất")) : reply(false, "Đơn vừa đổi, hãy tải lại.", 409);
}
async function bfCheck(url, origin) {
  const u = String(url.searchParams.get("username") || "").trim(), fail = (message, s = 200) => jsonRes({ status: false, message }, s, origin);
  if (!/^[A-Za-z0-9_]{3,20}$/.test(u)) return fail("Username không hợp lệ.");
  try {
    const a = await (await fetch("https://users.roblox.com/v1/usernames/users", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ usernames: [u], excludeBannedUsers: true }) })).json();
    const x = a.data?.[0];
    if (!x) return fail(a.data ? "Không tìm thấy tài khoản này." : "Chưa kiểm tra được, thử lại sau.");
    const t = await fetch(`https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${x.id}&size=150x150&format=Png`).then((r) => r.json()).catch(() => null);
    return jsonRes({ status: true, name: x.name, displayName: x.displayName, avatar: t?.data?.[0]?.imageUrl || "" }, 200, origin);
  } catch { return fail("Chưa kiểm tra được, thử lại sau."); }
}
async function handleGamepass(request, env, url, origin) {
  const p = url.pathname.replace(/\/+$/, "");
  if (!p.startsWith("/api/gamepass/")) return null;
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1 DB." }, 503, origin);
  if (p === "/api/gamepass/list") return bfList(env).then((items) => jsonRes({ status: true, closed: items.closed, items }, 200, origin), () => jsonRes({ status: false, message: "Chưa tải được danh sách." }, 502, origin));
  if (p === "/api/gamepass/webhook") {
    // Không tin nội dung gửi tới: chỉ hỏi lại Atlantis bằng key của shop (tối đa 5 giây/lần)
    if (await claimEvery(env, "__atlhook__", 5000)) await atlSync(env).catch(() => null);
    return jsonRes({ status: true }, 200, origin);
  }
  if (p === "/api/gamepass/check") return bfCheck(url, origin);
  if (p === "/api/gamepass/buy" && request.method === "POST") return buyGamepass(request, env, origin);
  return jsonRes({ status: false, message: "Không tìm thấy." }, 404, origin);
}

async function handleBlox(request, env, url, origin) {
  const path = url.pathname.replace(/\/+$/, "");
  if (!/^\/api\/blox\/(stock|buy|me)$/.test(path)) return null;
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1 DB." }, 503, origin);
  await ensureBlox(env);
  if (path === "/api/blox/stock") return jsonRes({ status: true, ...(await bloxCounts(env)) }, 200, origin);
  const sess = await getSessionFromToken(env, extractBearerToken(request));
  if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
  const user = sess.username;
  if (path === "/api/blox/me") {
    const r = await env.DB.prepare("SELECT username,password,info,cookie,order_code,sold_at FROM blox_accounts WHERE lower(buyer)=lower(?1) ORDER BY sold_at DESC LIMIT 200").bind(user).all();
    return jsonRes({ status: true, accounts: r.results || [] }, 200, origin);
  }
  if (request.method !== "POST") return jsonRes({ status: false, message: "Sai phương thức." }, 405, origin);
  const body = (await readJsonBody(request)) || {};
  const qty = Number(body.quantity), rid = String(body.client_request_id || "");
  if (!Number.isInteger(qty) || qty < 1 || qty > 20 || !/^[A-Za-z0-9_-]{12,100}$/.test(rid)) return jsonRes({ status: false, message: "Số lượng từ 1 đến 20." }, 400, origin);
  const unit = await bloxPrice(env), total = qty * unit, now = new Date().toISOString();
  const h = (await shortHashHex(`${user.toLowerCase()}:${rid}`)).toUpperCase();
  const legacy = `MYN-${h.slice(0, 8)}-${h.slice(8, 16)}`;
  const code = (await env.DB.prepare("SELECT 1 FROM wallet_transactions WHERE ref_code=?1").bind(legacy).first()) ? legacy : await shopCode(env, "Acc_", "blox:" + h);
  // Khách phải thấy đúng giá hiện tại mới bị trừ tiền (đơn đã trừ rồi thì vẫn trả lại kết quả)
  if (Number(body.unit_price ?? BLOX_PRICE) !== unit && !(await env.DB.prepare("SELECT 1 FROM wallet_transactions WHERE ref_code=?1").bind(code).first())) {
    return jsonRes({ status: false, code: "PRICE_CHANGED", message: `Giá acc vừa đổi thành ${unit.toLocaleString("vi-VN")}đ. Vui lòng kiểm tra lại rồi bấm mua.`, ...(await bloxCounts(env)) }, 409, origin);
  }
  if (await countLimit(env, `blox:${user.toLowerCase()}`, 10, true) > 1) return jsonRes({ status: false, message: "Vui lòng đợi 10 giây rồi mua tiếp." }, 429, origin);
  // Một giao dịch D1: đủ tiền + đủ kho mới trừ; gửi lại cùng mã yêu cầu không bị trừ lần hai
  const done = await env.DB.batch([
    env.DB.prepare("UPDATE users SET balance=balance-?1,updated_at=?2 WHERE lower(username)=lower(?3) AND balance>=?1 AND (SELECT COUNT(*) FROM blox_accounts WHERE order_code IS NULL AND held=0)>=?4 AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE ref_code=?5)").bind(total, now, user, qty, code),
    env.DB.prepare("INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at) SELECT username,?1,balance,'blox_order',?2,?3,?4 FROM users WHERE lower(username)=lower(?5) AND changes()>0").bind(-total, `Mua ${qty} acc Blox Fruit (${code})`, code, now, user),
    env.DB.prepare("UPDATE blox_accounts SET order_code=?1,buyer=?2,sold_at=?3 WHERE id IN (SELECT id FROM blox_accounts WHERE order_code IS NULL AND held=0 ORDER BY RANDOM() LIMIT ?4) AND changes()>0").bind(code, user, now, qty)
  ]);
  const got = await env.DB.prepare("SELECT username,password,info FROM blox_accounts WHERE order_code=?1 AND lower(buyer)=lower(?2)").bind(code, user).all();
  const counts = await bloxCounts(env);
  if (!got.results?.length) return jsonRes({ status: false, message: counts.stock < qty ? `Kho chỉ còn ${counts.stock} acc.` : "Số dư ví không đủ.", ...counts }, 409, origin);
  const balance = Number((await findUserByIdentifier(env, user))?.balance || 0);
  if (Number(done[0]?.meta?.changes || 0) > 0) await sendBloxDiscord(env, { code, user, qty, total, ...counts });
  return jsonRes({ status: true, order_code: code, quantity: got.results.length, balance, ...counts }, 200, origin);
}
async function handleBloxAdmin(request, env, origin, path) {
  await ensureBlox(env);
  let added, skipped;
  if (request.method === "POST") {
    const body = (await readJsonBody(request)) || {};
    if (path === "/api/admin/blox/price") {
      const p = Number(body.price);
      if (!Number.isInteger(p) || p < 1000 || p > 10000000) return jsonRes({ status: false, message: "Giá phải từ 1.000đ đến 10.000.000đ." }, 400, origin);
      await env.DB.prepare("INSERT INTO blox_config (k,v) VALUES ('price',?1) ON CONFLICT(k) DO UPDATE SET v=?1").bind(p).run();
    } else if (path === "/api/admin/blox/adjust") {
      const d = Math.trunc(Number(body.delta));
      if (!d || Math.abs(d) > 100000) return jsonRes({ status: false, message: "Số không hợp lệ." }, 400, origin);
      const c = await bloxReal(env);
      if (body.type === "sold") {
        await env.DB.prepare("INSERT INTO blox_config (k,v) VALUES ('sold_offset',?1) ON CONFLICT(k) DO UPDATE SET v=?1").bind(Math.max(-c.sold, c.offset + d)).run();
      } else {
        // Kho luôn bằng số acc thật: giảm = tạm ẩn, tăng = mở lại acc đã ẩn
        if (d > 0 && !c.held) return jsonRes({ status: false, message: "Không có acc đang ẩn. Muốn tăng kho hãy thêm acc mới." }, 400, origin);
        if (d < 0 && !c.stock) return jsonRes({ status: false, message: "Kho đã bằng 0." }, 400, origin);
        await env.DB.prepare("UPDATE blox_accounts SET held=?1 WHERE id IN (SELECT id FROM blox_accounts WHERE order_code IS NULL AND held=?2 ORDER BY id LIMIT ?3)").bind(d < 0 ? 1 : 0, d < 0 ? 0 : 1, Math.abs(d)).run();
      }
    } else if (path === "/api/admin/blox/delete") {
      await env.DB.prepare("DELETE FROM blox_accounts WHERE id=?1 AND order_code IS NULL").bind(Number(body.id)).run();
    } else {
      const list = (Array.isArray(body.accounts) ? body.accounts : []).slice(0, 200)
        .map((a) => [String(a.username || "").trim(), String(a.password || "").trim(), String(a.info || "").trim().slice(0, 500), String(a.cookie || "").trim().slice(0, 5000)])
        .filter((a) => a[0] && a[1]);
      if (!list.length) return jsonRes({ status: false, message: "Thiếu tài khoản hoặc mật khẩu." }, 400, origin);
      const now = new Date().toISOString();
      const res = await env.DB.batch(list.map((a) => env.DB.prepare("INSERT INTO blox_accounts (username,password,info,cookie,created_at) VALUES (?1,?2,?3,?4,?5)").bind(...a, now)));
      added = res.reduce((n, r) => n + Number(r.meta?.changes || 0), 0);
      skipped = list.length - added;
    }
  }
  // Không trả mật khẩu về trang admin
  const r = await env.DB.prepare("SELECT id,username,info,held FROM blox_accounts WHERE order_code IS NULL ORDER BY id DESC LIMIT 100").all();
  return jsonRes({ status: true, added, skipped, items: r.results || [], ...(await bloxCounts(env)), held: (await bloxReal(env)).held }, 200, origin);
}

// Admin duyệt / hủy thủ công đơn đang xử lý. Đơn đã chốt tay bị khóa, hệ thống phản hồi muộn không ghi đè được.
async function adminDecideOrder(env, code, action, force = false) {
  const find = (t) => env.DB.prepare(`SELECT * FROM ${t} WHERE upper(order_code)=?1 LIMIT 1`).bind(code).first().catch(() => null);
  let table = "shop_wallet_orders", row = await find(table);
  if (!row) { table = "vsphone_wallet_orders"; row = await find(table); }
  if (!row) return { ok: false, message: "Không tìm thấy đơn." };
  try { await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN admin_decision TEXT`).run(); } catch {}
  await env.DB.prepare(`CREATE TRIGGER IF NOT EXISTS lock_${table} BEFORE UPDATE ON ${table} WHEN OLD.admin_decision IS NOT NULL BEGIN SELECT RAISE(IGNORE); END`).run();
  const cancel = action === "cancel";
  if (Number(row.refunded || 0) === 1 || row.admin_decision || shopStatusIsCompleted(row.status) || shopStatusNeedsRefund(row.status))
    return { ok: false, message: "Đơn không còn ở trạng thái đang xử lý." };
  if (!cancel && row.service_type === "bf_gamepass") return { ok: false, message: "Đơn gamepass phải duyệt ở mục Duyệt gamepass để cập nhật trạng thái." };
  const msg = cancel ? "Đơn đã được Shop hủy và hoàn tiền vào ví của bạn." : "Đơn của bạn đã hoàn tất!";
  const now = new Date().toISOString();
  let status = "completed";
  if (cancel) {
    const u = await env.DB.prepare(`UPDATE ${table} SET status='cancelled',updated_at=?1 WHERE order_code=?2 AND refunded=0 AND status=?3`).bind(now, row.order_code, row.status).run();
    if (!u.meta?.changes) return { ok: false, message: "Đơn vừa thay đổi, hãy tải lại." };
    const refund = table === "shop_wallet_orders" ? await refundShopWalletOrderAtomic(env, row.order_code, msg, true) : await refundVsphoneWalletOrderAtomic(env, row.order_code, msg);
    if (!refund.ok || refund.partial) return refund;
    status = table === "shop_wallet_orders" ? "refunded" : "cancelled";
  }
  const extra = table === "shop_wallet_orders" ? ",partner_status=?1,supplier_content=?2,display_content=?2" : "";
  await env.DB.prepare(`UPDATE ${table} SET status=?1,partner_note=?2,admin_decision=?3,updated_at=?4${extra} WHERE order_code=?5`).bind(status, msg, action, now, row.order_code).run();
  return { ok: true, message: cancel ? "Đã hủy đơn và hoàn tiền." : "Đã duyệt đơn hoàn tất." };
}

async function handleAdminRoutes(request, env, url, origin) {
  const path = url.pathname.replace(/\/+$/, "");
  if (!path.startsWith("/api/admin/")) return null;
  // Admin is protected by one server-side password secret, never ADMIN_API_KEY.
  const configuredAdminPassword = String(env?.ADMIN_PASSWORD || "").trim();
  if (!configuredAdminPassword) {
    return jsonRes({ status: false, message: "Worker chưa cấu hình ADMIN_PASSWORD; API quản trị đang khóa an toàn." }, 503, origin);
  }
  if (path === "/api/admin/auth" && request.method === "POST") {
    const body = await readJsonBody(request) || {};
    const supplied = String(body.password || "");
    if (!safeEqualStr(supplied, configuredAdminPassword)) {
      return jsonRes({ status: false, message: "Mật khẩu Admin không chính xác." }, 401, origin);
    }
    return jsonRes({ status: true, message: "Xác thực Admin thành công." }, 200, origin);
  }
  if (!safeEqualStr(request.headers.get("X-Admin-Password") || "", configuredAdminPassword)) {
    return jsonRes({ status: false, message: "Mật khẩu Admin không hợp lệ hoặc đã hết." }, 401, origin);
  }

  if (path === "/api/admin/blox" || path === "/api/admin/blox/delete" || path === "/api/admin/blox/adjust" || path === "/api/admin/blox/price") return handleBloxAdmin(request, env, origin, path);

  if (path === "/api/admin/pricing-debug" && request.method === "GET") {
    const [raw1, raw2, raw3] = await Promise.all(PLUS_SOURCE_IDS.map(n => fetchSupplierRaw(env, n)));
    const cut = (v) => { try { return JSON.parse(JSON.stringify(v).slice(0, 6000)); } catch { return String(JSON.stringify(v)).slice(0, 6000); } };
    return jsonRes({ status: true, parsed: buildSnapshot(raw1, raw2, raw3), raw: { supplier3: { rates: cut(raw3.rates), stock_plus: cut(raw3.stockPlus) }, supplier1: { rates: cut(raw1.rates), stock_plus: cut(raw1.stockPlus), stock_120h: cut(raw1.stock120) }, supplier2: { rates: cut(raw2.rates), stock_plus: cut(raw2.stockPlus), stock_120h: cut(raw2.stock120) } } }, 200, origin);
  }

  if (path.startsWith("/api/admin/vsphone/")) {
    const vspAdminRes = await handleAdminVsphoneRoutes(request, env, url, origin, path);
    if (vspAdminRes) return vspAdminRes;
  }

  if (path === "/api/admin/users" && request.method === "GET") {
    if (!hasDb(env)) return jsonRes({ status: true, users: [] }, 200, origin);
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);
    const q = String(url.searchParams.get("q") || "").replace(/^@+/, "").trim().toLowerCase();
    const limit = Math.min(2000, Math.max(1, Number(url.searchParams.get("limit")) || 500));
    const cols = "id, username, email, balance, COALESCE(total_deposited, 0) AS total_deposited, created_at, updated_at";
    const stmt = q
      ? env.DB.prepare(`SELECT ${cols} FROM users WHERE lower(username) LIKE ?1 OR lower(COALESCE(email, '')) LIKE ?1 ORDER BY id DESC LIMIT ?2`).bind(`%${q}%`, limit)
      : env.DB.prepare(`SELECT ${cols} FROM users ORDER BY id DESC LIMIT ?1`).bind(limit);
    const res = await stmt.all();
    return jsonRes({ status: true, users: res?.results || [] }, 200, origin);
  }

  if (path === "/api/admin/dashboard" && request.method === "GET") {
    await ensureSepayTable(env);
    await ensureShopWalletOrdersTable(env);
    const from = new Date(Date.now() - 366 * 86400000).toISOString();
    const [dep, ord, bal] = await Promise.all([
      env.DB.prepare("SELECT date(created_at,'+7 hours') AS d, SUM(credited_amount) AS v FROM sepay_transactions WHERE created_at>=?1 AND status='credited' GROUP BY d").bind(from).all(),
      env.DB.prepare("SELECT date(created_at,'+7 hours') AS d, SUM(price_vnd-unit_cost_vnd*robux_amount) AS v FROM shop_wallet_orders WHERE created_at>=?1 AND refunded=0 AND upper(status) IN ('COMPLETED','SUCCESS','DONE') AND unit_cost_vnd>0 GROUP BY d").bind(from).all(),
      env.DB.prepare("SELECT COALESCE(SUM(balance),0) AS total, COALESCE(SUM(balance>0),0) AS holders FROM users").first().catch(() => null)
    ]);
    const map = {};
    const put = (res, key) => (res.results || []).forEach((r) => { (map[r.d] ||= { d: r.d, rev: 0, profit: 0 })[key] = Math.round(Number(r.v || 0)); });
    put(dep, "rev"); put(ord, "profit");
    return jsonRes({ status: true, data: { today: vnDay(), days: Object.values(map), wallet: bal && { total: Number(bal.total), holders: Number(bal.holders) } } }, 200, origin);
  }

  if (path === "/api/admin/revenue/today" && request.method === "GET") {
    const { day, total, count } = await getDailyRevenue(env);
    return jsonRes({ status: true, data: { day, total, count } }, 200, origin);
  }

  if (path === "/api/admin/orders/manual" && request.method === "POST") {
    const body = await readJsonBody(request) || {};
    const code = String(body.order_code || "").trim().toUpperCase();
    if (!hasDb(env) || !code || !["approve", "cancel", "partial"].includes(body.action)) return jsonRes({ status: false, message: "Yêu cầu không hợp lệ." }, 400, origin);
    const r = body.action === "partial" ? await adminPartialRefund(env, code, Number(body.amount)) : await adminDecideOrder(env, code, body.action, body.force === true);
    return jsonRes({ status: r.ok, message: r.message, needForce: r.needForce }, r.ok ? 200 : 409, origin);
  }

  if (path === "/api/admin/orders/delete" && request.method === "POST") {
    const body = await readJsonBody(request) || {};
    const code = String(body.order_code || "").trim();
    if (!hasDb(env) || !code) return jsonRes({ status: false, message: "Yêu cầu không hợp lệ." }, 400, origin);
    const n = await adminDeleteOrder(env, code);
    return jsonRes({ status: n > 0, message: n > 0 ? `Đã xoá đơn ${code}.` : "Không tìm thấy đơn để xoá." }, n > 0 ? 200 : 404, origin);
  }

  if (path === "/api/admin/orders/sync-one" && request.method === "POST") {
    const body = await readJsonBody(request) || {};
    const code = String(body.order_code || "").trim().toUpperCase();
    if (!code) return jsonRes({ status: false, message: "Thiếu mã đơn" }, 400, origin);
    const sync = await syncSingleOrderFromPartner(env, code);
    if (!sync.ok) return jsonRes({ status: false, message: sync.message || "Không đồng bộ được đơn" }, 400, origin);
    return jsonRes({ status: true, order: sync.order || null, sync }, 200, origin);
  }

  // Chạy thử (mặc định) hoặc chạy thật dọn đơn quá 7 ngày + gửi Discord đơn còn tồn. Body: {"dry_run": false} để xóa thật.
  if (path === "/api/admin/orders/maintenance" && request.method === "POST") {
    const body = await readJsonBody(request) || {};
    const dryRun = body.dry_run !== false;
    const cleanup = await cleanupOldOrders(env, { dryRun });
    const webhook = dryRun ? null : await dispatchDoneOrderWebhooks(env);
    return jsonRes({ status: true, dry_run: dryRun, cleanup, webhook }, 200, origin);
  }

  if (path === "/api/admin/orders/sync" && request.method === "POST") {
    const syncRes = await syncShopWalletOrders(env, 100);
    const orders = await listAdminOrders(env, { limit: 500 });
    return jsonRes({ status: true, sync: syncRes, orders, data: { orders, sync: syncRes } }, 200, origin);
  }

  if (path === "/api/admin/gamepass/orders") return bfQueue(request, env, origin);
  if (path === "/api/admin/suppliers/balance" && request.method === "GET") return supplierBalances(env, origin);
  if (path === "/api/admin/gamepass") return bfAdmin(request, env, origin).catch(() => jsonRes({ status: false, message: "Chưa lấy được dữ liệu gamepass." }, 502, origin));

  // Admin chỉnh giá bán Robux (kèm số Robux bán, mức tối thiểu) và giá VSPhone; để trống = mặc định
  if (path === "/api/admin/prices") {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_prices (k TEXT PRIMARY KEY, v INTEGER NOT NULL)").run();
    if (request.method === "POST") {
      const body = await readJsonBody(request) || {};
      if (body.close && ["plus", "120h", "vsp"].includes(body.close.key)) {
        await env.DB.prepare("INSERT INTO shop_prices (k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2").bind(`closed:${body.close.key}`, body.close.on ? 1 : 0).run();
        return jsonRes({ status: true }, 200, origin);
      }
      if (typeof body.follow === "boolean") {
        await env.DB.prepare("INSERT INTO shop_prices (k,v) VALUES ('robux:follow',?1) ON CONFLICT(k) DO UPDATE SET v=?1").bind(body.follow ? 1 : 0).run();
        return jsonRes({ status: true }, 200, origin);
      }
      const list = Object.entries(body.prices || {}).filter(([k]) => /^(plus:[123]|120h:[12]):(s|b|sq|bq|min)$/.test(k) || (k.startsWith("vsp:") && Object.hasOwn(VSPHONE_PLANS, k.slice(4)))).map(([k, v]) => [k, String(v).trim()]);
      for (const [k, v] of list) {
        if (v === "") continue;
        const [key, , field] = k.split(":"), isPrice = key === "vsp" || field === "s" || field === "b";
        const lo = isPrice ? 1000 : (field === "min" ? minFloor(key) : 1), hi = isPrice ? 10000000 : 1000000;
        if (Number.isInteger(Number(v)) && Number(v) >= lo && Number(v) <= hi) continue;
        const label = key === "vsp" ? "Giá VSPhone" : isPrice ? "Giá (đ)" : (field === "min" ? `Số Robux mua tối thiểu (${key === "plus" ? "1s" : "120h"})` : "Số Robux bán");
        return jsonRes({ status: false, message: `${label} phải từ ${lo.toLocaleString("vi-VN")} đến ${hi.toLocaleString("vi-VN")}.` }, 400, origin);
      }
      for (const [k, v] of list) {
        if (v === "") await env.DB.prepare("DELETE FROM shop_prices WHERE k=?1").bind(k).run();
        else await env.DB.prepare("INSERT INTO shop_prices (k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2").bind(k, Number(v)).run();
      }
      return jsonRes({ status: true }, 200, origin);
    }
    const cfg = getPricingConfig(env), rates = await getLiveRates(env), set = await getAdminPrices(env), rows = {};
    for (const key of ["plus", "120h"]) {
      rows[key] = {};
      for (const n of sourceIds(key)) {
        const cost = getSourceInfo(env, rates, key, n).cost;
        if (!cost) continue;
        const margin = marginForService(cfg, key), fixed = key === "plus" ? plusSmallFixedUnit(env, rates, n, cfg) : null;
        rows[key][n] = {
          cost50: Math.ceil(cost * 50 - 1e-6),
          min: set[`${key}:${n}:min`] ?? null,
          s: { qty: set[`${key}:${n}:sq`] ?? null, set: set[`${key}:${n}:s`] ?? null, auto: priceForOrder(cost, 50, margin, cfg, fixed) },
          b: { qty: set[`${key}:${n}:bq`] ?? null, set: set[`${key}:${n}:b`] ?? null, auto: Math.ceil(unitPriceVnd(cost, margin) * 50 - 1e-6) }
        };
      }
    }
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_costs (k TEXT PRIMARY KEY, v INTEGER NOT NULL)").run();
    const costs = Object.fromEntries(((await env.DB.prepare("SELECT k, v FROM shop_costs").all()).results || []).map((x) => [x.k, Number(x.v)]));
    const vsp = Object.fromEntries(Object.entries(VSPHONE_PLANS).map(([id, p]) => [id, { label: p.label, auto: p.price, set: set[`vsp:${id}`] ?? null, cost: costs[`vsp:${id}`] ?? null }]));
    return jsonRes({ status: true, closed: closedMap(set), follow: set["robux:follow"] === 1, rows, vsp, stale: !rates || rates.stale, rates_at: rates ? Date.now() - rates.ageMs : null, threshold: cfg.smallOrderThreshold, min: { plus: MIN_PLUS_ROBUX, "120h": MIN_120H_ROBUX } }, 200, origin);
  }

  // Lãi đơn: MỌI đơn hoàn tất của Robux, VSPhone, acc Blox + giá vốn Admin nhập
  if (path === "/api/admin/profit") {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS shop_costs (k TEXT PRIMARY KEY, v INTEGER NOT NULL)").run();
    if (request.method === "POST") {
      const body = await readJsonBody(request) || {};
      for (const [k, v] of Object.entries(body.costs || {})) {
        if (!/^(blox|vsp:\w+)$/.test(k)) continue;
        const n = Math.round(Number(v));
        if (String(v).trim() === "" || !(n >= 0)) await env.DB.prepare("DELETE FROM shop_costs WHERE k=?1").bind(k).run();
        else await env.DB.prepare("INSERT INTO shop_costs (k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2").bind(k, n).run();
      }
      return jsonRes({ status: true }, 200, origin);
    }
    await ensureShopWalletOrdersTable(env); await ensureVsphoneWalletOrdersTable(env); await ensureBlox(env);
    const q = async (sql) => (await env.DB.prepare(sql).all()).results || [];
    const [robux, vsp, blox, cfg] = await Promise.all([
      q("SELECT web_username u, created_at t, status s, refunded f, price_vnd p, unit_cost_vnd uc, robux_amount n FROM shop_wallet_orders"),
      q("SELECT web_username u, created_at t, status s, refunded f, price_vnd p, plan_id k, plan_label l, quantity n FROM vsphone_wallet_orders"),
      q("SELECT a.buyer u, MAX(a.sold_at) t, COUNT(*) n, (SELECT -w.delta FROM wallet_transactions w WHERE w.ref_code=a.order_code AND w.delta<0 LIMIT 1) p FROM blox_accounts a WHERE a.order_code IS NOT NULL GROUP BY a.order_code, a.buyer"),
      q("SELECT k, v FROM shop_costs")
    ]);
    const costs = Object.fromEntries(cfg.map((r) => [r.k, r.v]));
    const done = (r) => !Number(r.f) && shopStatusIsCompleted(r.s);
    const cost = (unit, n) => unit == null ? null : Math.round(unit * n);
    const row = (y, r, l, p, c) => ({ y, u: r.u, t: r.t, l, p: Number(p || 0), c });
    const orders = [
      ...robux.filter(done).map((r) => row("robux", r, `${r.n} Robux`, r.p, Number(r.uc) > 0 ? cost(Number(r.uc), r.n) : null)),
      ...vsp.filter(done).map((r) => row("vsp", r, `${r.l} ×${r.n}`, r.p, cost(costs[`vsp:${r.k}`], r.n))),
      ...blox.map((r) => row("blox", r, `${r.n} acc`, r.p || r.n * BLOX_PRICE, cost(costs.blox, r.n)))
    ].sort((a, b) => parseTimestampSafe(b.t) - parseTimestampSafe(a.t));
    const plans = [...new Map(vsp.map((r) => [String(r.k), { id: r.k, label: r.l }])).values()];
    return jsonRes({ status: true, orders, costs, plans }, 200, origin);
  }

  if (path === "/api/admin/orders" && request.method === "GET") {
    const limit = Number(url.searchParams.get("limit") || 500);
    const username = url.searchParams.get("username") || "";
    const shouldSync = url.searchParams.get("sync") === "1";
    let syncInfo = null;
    if (shouldSync) {
      syncInfo = await syncShopWalletOrders(env, 100);
    }
    const orders = await listAdminOrders(env, { limit, username });
    return jsonRes({ status: true, sync: syncInfo, orders, data: { orders, sync: syncInfo } }, 200, origin);
  }

  if (path === "/api/admin/user-purchases" && request.method === "GET") {
    const username = url.searchParams.get("username") || "";
    const orders = await listAdminOrders(env, { limit: 200, username });
    let summary = null;
    try { summary = await getUserSpendSummary(env, username); }
    catch (err) { console.error("user spend summary", err); }
    return jsonRes({ status: true, orders, summary, data: { orders, summary } }, 200, origin);
  }

  if (path === "/api/admin/cards" && request.method === "GET") {
    const cards = await listCardsFromD1AndKv(env, 500);
    return jsonRes({ status: true, cards, data: { cards } }, 200, origin);
  }

  if (path === "/api/admin/cards/approve" && request.method === "POST") {
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    const cardId = String(body.id || "").trim();
    const username = String(body.username || "").replace(/^@+/, "").trim();
    const creditAmount = parseVndInteger(body.credit_amount ?? body.receive_amount ?? body.amount ?? 0);
    if (!cardId || !username) return jsonRes({ status: false, message: "Thiếu id hoặc username" }, 400, origin);
    const user = await findUserByIdentifier(env, username);
    if (!user) return jsonRes({ status: false, message: `Không tìm thấy @${username}` }, 404, origin);

    const now = new Date().toISOString();
    let balanceAfter = Number(user.balance || 0);
    let alreadyCredited = false;
    if (hasDb(env)) {
      try {
        await ensureCardsTable(env);
        const existingCard = await env.DB.prepare("SELECT username, credited, status FROM shouldcare_cards WHERE id=?1 LIMIT 1").bind(cardId).first();
        alreadyCredited = Boolean(existingCard && (Number(existingCard.credited || 0) === 1 || String(existingCard.status || '').toLowerCase() === 'approved'));
        if (existingCard && String(existingCard.username || '').toLowerCase() !== String(user.username || '').toLowerCase()) {
          return jsonRes({ status: false, message: "Tài khoản nhận không khớp với thẻ nạp." }, 409, origin);
        }
      } catch {}
    }
    if (!alreadyCredited) {
      if (!Number.isSafeInteger(creditAmount) || creditAmount <= 0) {
        return jsonRes({ status: false, message: "Số tiền cộng không hợp lệ. Chỉ nhập số nguyên VNĐ lớn hơn 0 (ví dụ 100000 hoặc 100.000)." }, 400, origin);
      }
      const adj = await adjustUserBalanceAtomic(env, user.username, creditAmount, "card_approve", `Duyệt thẻ #${cardId}`, cardId, { dedupeRefs: [cardId] });
      if (!adj.ok) return jsonRes({ status: false, message: adj.error }, 400, origin);
      if (adj.duplicate) alreadyCredited = true;
      balanceAfter = adj.balance_after;
    }
    if (hasDb(env)) {
      try {
        await ensureCardsTable(env);
        await env.DB.prepare(
          "UPDATE shouldcare_cards SET status = 'approved', credited = 1, updated_at = ?1 WHERE id = ?2"
        ).bind(now, cardId).run();
      } catch {}
    }
    return jsonRes({ status: true, duplicate: alreadyCredited, message: alreadyCredited ? "Thẻ này đã được cộng tiền trước đó." : "Đã duyệt thẻ", data: { id: cardId, username: user.username, balance: balanceAfter } }, 200, origin);
  }

  if (path === "/api/admin/cards/reject" && request.method === "POST") {
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    const cardId = String(body.id || "").trim();
    if (!cardId) return jsonRes({ status: false, message: "Thiếu id thẻ" }, 400, origin);
    const now = new Date().toISOString();
    if (hasDb(env)) {
      try {
        await ensureCardsTable(env);
        await env.DB.prepare(
          "UPDATE shouldcare_cards SET status = 'rejected', updated_at = ?1 WHERE id = ?2"
        ).bind(now, cardId).run();
      } catch {}
    }
    return jsonRes({ status: true, message: "Đã từ chối thẻ", data: { id: cardId } }, 200, origin);
  }

  if (path === "/api/admin/partner/me" && request.method === "GET") {
    if (!getShouldCareApiKey(env)) {
      return jsonRes({ status: true, data: { configured: false, balance: null } }, 200, origin);
    }
    try {
      const scRes = await callShouldCare(env, "/partner/me", { method: "GET" });
      return jsonRes(scRes.data || { status: scRes.ok }, scRes.status || 200, origin);
    } catch {
      return jsonRes({ status: false, message: "Không kết nối được hệ thống" }, 502, origin);
    }
  }

  if (path === "/api/admin/partner/transactions" && request.method === "GET") {
    if (!getShouldCareApiKey(env)) return jsonRes({ status: false, message: "Chưa cấu hình SHOULDCARE_API_KEY" }, 503, origin);
    const page = Math.max(1, Math.floor(Number(url.searchParams.get("page")) || 1));
    try {
      const sc = await callShouldCare(env, `/partner/transactions?limit=20&page=${page}`);
      const d = sc.data?.data;
      if (!sc.ok || !Array.isArray(d?.transactions)) return jsonRes({ status: false, message: sc.data?.message || "Hệ thống chưa trả lịch sử giao dịch" }, 502, origin);
      const codeOf = (t) => (String(t.description || "").match(/API_[A-Za-z0-9]+/) || [""])[0].toUpperCase();
      const codes = [...new Set(d.transactions.map(codeOf).filter(Boolean))];
      const orders = {};
      if (codes.length && hasDb(env)) {
        try {
          await ensureShopWalletOrdersTable(env);
          const found = await env.DB.prepare(`SELECT o.order_code, o.partner_order_code, o.web_username, o.price_vnd,
            (SELECT SUM(amount) FROM shop_order_refunds r WHERE r.order_id=o.order_code) AS shop_refunded
            FROM shop_wallet_orders o WHERE upper(o.partner_order_code) IN (${codes.map((_, i) => `?${i + 1}`).join(",")})`).bind(...codes).all();
          for (const o of found.results || []) orders[String(o.partner_order_code).toUpperCase()] = o;
        } catch (err) { console.log("SC_TX", err?.message); }
      }
      const limits = await Promise.all([["120h", 1], ["120h", 2], ["plus", 1], ["plus", 2]].map(async ([kind, source]) => ({ kind, source, ...(await getTierLimit(env, kind, source)) })));
      return jsonRes({ status: true, page, total_pages: Number(d.total_pages) || 1, limits, transactions: d.transactions.map((t) => ({ ...t, order: orders[codeOf(t)] || null })) }, 200, origin);
    } catch {
      return jsonRes({ status: false, message: "Không kết nối được hệ thống" }, 502, origin);
    }
  }

  if (path === "/api/admin/wallet/adjust" && request.method === "POST") {
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    const username = String(body.username || "").replace(/^@+/, "").trim();
    if (!username) return jsonRes({ status: false, message: "Thiếu tên tài khoản" }, 400, origin);
    // parseVndInteger: "100.000" = 100000 (Number("100.000") sẽ ra 100 => cộng thiếu).
    const delta = parseVndInteger(body.delta ?? body.amount);
    if (!Number.isSafeInteger(delta) || delta === 0) {
      return jsonRes({ status: false, message: "Số tiền không hợp lệ. Chỉ nhập số nguyên VNĐ khác 0, ví dụ 100000 hoặc 100.000 (số âm để trừ tiền)." }, 400, origin);
    }
    const reason = String(body.reason || body.note || "Admin điều chỉnh ví thủ công").trim().slice(0, 300);
    // type/kind = "topup" => tính vào tổng nạp (bảng top nạp). Mặc định "admin_adjust" => chỉ điều chỉnh số dư.
    const typeRaw = String(body.kind || body.type || "").trim().toLowerCase();
    const kind = delta > 0 && ["topup", "deposit", "nap", "nap_tien"].includes(typeRaw) ? "topup" : "admin_adjust";
    const existing = await findUserByIdentifier(env, username);
    if (!existing) return jsonRes({ status: false, message: `Không tìm thấy @${username}` }, 404, origin);

    // Chống cộng trùng khi bấm đúp / mạng chậm gửi lại: cùng khóa => chỉ cộng 1 lần.
    const lowerU = String(existing.username).toLowerCase();
    const idem = String(request.headers.get("X-Idempotency-Key") || request.headers.get("Idempotency-Key") || body.idempotency_key || body.request_id || "").trim();
    let refCode = "";
    let dedupeRefs = [];
    if (idem) {
      refCode = `ADM-${await shortHashHex(`k:${lowerU}:${idem}`)}`;
      dedupeRefs = [refCode];
    } else if (body.force === true) {
      refCode = `ADM-${await shortHashHex(`f:${crypto.randomUUID()}`)}`;
    } else {
      const bucket = Math.floor(Date.now() / 10000);
      refCode = `ADM-${await shortHashHex(`a:${lowerU}:${delta}:${kind}:${bucket}`)}`;
      const prevRef = `ADM-${await shortHashHex(`a:${lowerU}:${delta}:${kind}:${bucket - 1}`)}`;
      dedupeRefs = [refCode, prevRef];
    }
    const adj = await adjustUserBalanceAtomic(env, existing.username, delta, kind, reason, refCode, { dedupeRefs });
    if (!adj.ok) return jsonRes({ status: false, message: adj.error }, 400, origin);
    if (adj.duplicate) {
      return jsonRes({
        status: true,
        duplicate: true,
        message: "Lệnh giống hệt vừa được thực hiện, KHÔNG cộng thêm lần nữa. Nếu muốn cộng lại thật sự, gửi thêm force:true.",
        data: { username: existing.username, delta, balance: adj.balance_after }
      }, 200, origin);
    }
    return jsonRes({
      status: true,
      duplicate: false,
      message: delta > 0 ? `Đã cộng ${delta.toLocaleString("vi-VN")} VNĐ cho @${existing.username}` : `Đã trừ ${Math.abs(delta).toLocaleString("vi-VN")} VNĐ của @${existing.username}`,
      data: { username: existing.username, delta, balance_before: adj.balance_after - delta, balance: adj.balance_after, kind, ref_code: refCode, transaction_id: adj.transaction_id }
    }, 200, origin);
  }

  // ---- SePay: giao dịch chưa tự vào / gán tay / khớp lại ----
  if (path === "/api/admin/sepay/transactions" && request.method === "GET") {
    const transactions = await listSepayTransactions(env, Number(url.searchParams.get("limit") || 100), url.searchParams.get("status") || "");
    return jsonRes({ status: true, transactions, data: { transactions } }, 200, origin);
  }

  if (path === "/api/admin/sepay/deposits" && request.method === "GET") {
    const deposits = await listSepayDepositsDetailed(env, Number(url.searchParams.get("limit") || 100), url.searchParams.get("status") || "");
    return jsonRes({ status: true, deposits, data: { deposits } }, 200, origin);
  }

  if (path === "/api/admin/sepay/credit" && request.method === "POST") {
    if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1" }, 500, origin);
    const body = await readJsonBody(request) || {};
    const txId = String(body.sepay_tx_id ?? body.id ?? "").trim();
    const username = String(body.username || "").replace(/^@+/, "").trim();
    if (!txId || !username) return jsonRes({ status: false, message: "Thiếu sepay_tx_id hoặc username" }, 400, origin);
    await ensureSepayTable(env);
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);
    const r = await creditSepayTransaction(env, txId, username, "Admin gán tay");
    if (!r.ok) return jsonRes({ status: false, message: r.message }, r.code === "bad_amount" ? 400 : 404, origin);
    if (r.duplicate) {
      return jsonRes({ status: true, duplicate: true, message: `Giao dịch này đã được cộng trước đó cho @${r.username || "?"} (${Number(r.amount || 0).toLocaleString("vi-VN")} VNĐ). Không cộng lại.`, data: r }, 200, origin);
    }
    return jsonRes({ status: true, duplicate: false, message: `Đã cộng ${Number(r.amount).toLocaleString("vi-VN")} VNĐ cho @${r.username}`, data: r }, 200, origin);
  }

  if (path === "/api/admin/sepay/rematch" && request.method === "POST") {
    if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1" }, 500, origin);
    const body = await readJsonBody(request) || {};
    // Mặc định CHỈ XEM TRƯỚC (dry_run). Gửi {"dry_run": false} để cộng thật.
    const dryRun = body.dry_run !== false;
    const onlyTx = String(body.sepay_tx_id ?? "").trim();
    const limit = Math.min(500, Math.max(1, Number(body.limit) || 200));
    await ensureSepayTable(env);
    await ensureAuthTables(env);
    await ensureUsersTotalDepositedColumn(env);
    const cols = "sepay_tx_id, content, transfer_amount, matched_username, status, raw_payload";
    const listRes = onlyTx
      ? await env.DB.prepare(`SELECT ${cols} FROM sepay_transactions WHERE sepay_tx_id = ?1 AND status IN ('unmatched','pending')`).bind(onlyTx).all()
      : await env.DB.prepare(`SELECT ${cols} FROM sepay_transactions WHERE status IN ('unmatched','pending') ORDER BY id ASC LIMIT ?1`).bind(limit).all();
    const items = [];
    let credited = 0;
    let wouldCredit = 0;
    for (const row of (listRes?.results || [])) {
      let payload = {};
      try { payload = JSON.parse(row.raw_payload || "{}") || {}; } catch {}
      const m = await resolveSepayUser(env, { content: row.content, description: payload.description, code: payload.code });
      const item = {
        sepay_tx_id: row.sepay_tx_id,
        amount: Number(row.transfer_amount || 0),
        content: row.content,
        status: row.status,
        matched_username: m.username || "",
        ambiguous: Boolean(m.ambiguous),
        credited: false
      };
      if (m.username) {
        wouldCredit++;
        if (!dryRun) {
          const r = await creditSepayTransaction(env, row.sepay_tx_id, m.username, m.how || "Admin khớp lại");
          item.credited = Boolean(r.ok && !r.duplicate);
          if (item.credited) credited++;
        }
      }
      items.push(item);
    }
    return jsonRes({ status: true, dry_run: dryRun, checked: items.length, would_credit: wouldCredit, credited, items, data: { items } }, 200, origin);
  }

  if (path === "/api/admin/wallet/history" && request.method === "GET") {
    const txs = await listWalletHistoryAdmin(env, url.searchParams.get("username") || "");
    return jsonRes({ status: true, transactions: txs, data: { transactions: txs } }, 200, origin);
  }

  return jsonRes({ status: false, message: "Route Admin không tồn tại", path }, 404, origin);
}

const FINAL_NON_REFUND_STATUSES = new Set([
  "COMPLETED", "COMPLETE", "SUCCESS", "SUCCESSFUL", "DONE", "FINISHED", "FULFILLED", "DELIVERED", "PAID_DONE", "HOÀN THÀNH", "HOÀN TẤT", "THÀNH CÔNG"
]);

function normalizeOrderStatusUpper(raw) {
  return String(raw || "").trim().toUpperCase();
}


// =====================================================================
// VSPhone - HỆ THỐNG RIÊNG, độc lập hoàn toàn với hệ thốngCare (Robux)
// - KHÔNG dùng API_BASE, SHOULDCARE_API_KEY, callShouldCare,
//   isExplicitPartnerRejection, syncSingleOrderFromPartner hay luật Robux nào.
// - Cấu hình bắt buộc: VSPHONE_API_BASE, VSPHONE_API_KEY
//   Tùy chọn: VSPHONE_ORDER_PATH (mặc định /orders/vsphone)
//             VSPHONE_STATUS_PATH (mặc định /orders/status)
// - Trạng thái "hệ thống chưa nhận đơn":
//     pending_agent      : gọi hệ thống bị timeout/lỗi mạng/5xx/404 -> chưa xác nhận
//     agent_not_received : quá hạn chờ và hệ thống xác nhận không có đơn này
//   Hai trạng thái này KHÔNG tự hoàn tiền; admin chọn gửi lại (cùng mã idempotent)
//   hoặc hoàn tiền thủ công sau khi xác nhận.
// =====================================================================
const VSPHONE_PLANS = {
  "788": { label: "1 Ngày KVIP", price: 9000 },
  "789": { label: "7 Ngày KVIP", price: 35000 }
};
// Giá mỗi mã: giá Admin đặt (shop_prices "vsp:<plan_id>") được ưu tiên, không đặt thì dùng giá mặc định ở trên.
const vsphoneUnitPrice = (set, planId) => set[`vsp:${planId}`] > 0 ? set[`vsp:${planId}`] : VSPHONE_PLANS[planId].price;
const VSPHONE_REQUEST_TIMEOUT_MS = 20000;
const VSPHONE_NOT_RECEIVED_GRACE_MS = 10 * 60 * 1000;
const VSPHONE_COMPLETED_STATUSES = new Set([
  "COMPLETED", "COMPLETE", "SUCCESS", "SUCCESSFUL", "DONE", "FINISHED", "FULFILLED", "DELIVERED", "HOÀN THÀNH", "HOÀN TẤT", "THÀNH CÔNG"
]);
const VSPHONE_REFUND_STATUSES = new Set([
  "CANCELLED", "CANCELED", "CANCEL", "REJECTED", "REFUND", "REFUNDED", "OUT_OF_STOCK", "FAILED", "FAIL", "ERROR", "HỦY", "HUỶ", "ĐÃ HỦY", "ĐÃ HUỶ", "THẤT BẠI"
]);
const VSPHONE_UNCONFIRMED_STATUSES = new Set(["PENDING_AGENT", "AGENT_NOT_RECEIVED"]);
const VSPHONE_REJECT_RE = /reject(?:ed|ion)?|declin(?:e|ed)|not accepted|cannot accept|can't accept|unable to accept|invalid (?:plan|package|order|quantity)|insufficient (?:stock|balance|funds)|not enough (?:stock|balance|funds|codes?)|out of stock|sold out|cancel(?:led|ed)?|failed|không nhận|khong nhan|không đủ (?:số dư|tiền|quỹ|hàng|mã)|khong du (?:so du|tien|quy|hang|ma)|hết (?:hàng|mã)|het (?:hang|ma)|từ chối|tu choi|không hợp lệ|khong hop le|đã hủy|da huy|thất bại|that bai/i;
const VSPHONE_NOT_FOUND_RE = /không tìm thấy|khong tim thay|không tồn tại|khong ton tai|order not found|not found|does not exist|no such order/;

function vspUpper(v) {
  return String(v || "").trim().toUpperCase();
}

function getVsphoneApiBase(env) {
  return String((env && env.VSPHONE_API_BASE) || "").trim().replace(/\/+$/, "");
}

function getVsphoneApiKey(env) {
  return String((env && env.VSPHONE_API_KEY) || "").trim();
}

// Chế độ taphoacloud: bật khi VSPHONE_PROVIDER=taphoacloud hoặc VSPHONE_API_BASE trỏ tới taphoacloud.vn.
// Cần thêm: VSPHONE_API_SECRET (header X-API-Secret) và VSPHONE_PLAN_MAP (JSON: mã gói của Shop -> plan_id bên hệ thống,
// ví dụ {"788":18,"789":19}). Tùy chọn: VSPHONE_ORDER_FIELDS (JSON object cho "fields", mặc định {}).
function isVsphoneTaphoa(env) {
  const p = String((env && env.VSPHONE_PROVIDER) || "").trim().toLowerCase();
  return p === "taphoacloud" || /taphoacloud\.vn/i.test(getVsphoneApiBase(env));
}

function getVsphoneApiSecret(env) {
  return String((env && env.VSPHONE_API_SECRET) || "").trim();
}

function parseVspJsonEnv(raw, fallback) {
  try {
    const txt = String(raw || "").replace(/^\uFEFF/, "").replace(/[\u201C\u201D\u201E\u201F]/g, '"').trim();
    const v = JSON.parse(txt || "null");
    return v && typeof v === "object" && !Array.isArray(v) ? v : fallback;
  } catch {
    return fallback;
  }
}

function getVsphonePlanMap(env) {
  return parseVspJsonEnv(env && env.VSPHONE_PLAN_MAP, {});
}

function getVsphoneAgentPlanId(env, planId) {
  const v = getVsphonePlanMap(env)[String(planId)];
  const n = Number(v);
  return v !== undefined && v !== null && String(v).trim() !== "" && Number.isSafeInteger(n) && n > 0 ? n : null;
}

// Trả về danh sách BIẾN còn thiếu/sai (chỉ tên biến, không bao giờ trả giá trị).
function vspConfigProblems(env) {
  const out = [];
  if (!getVsphoneApiBase(env)) out.push("VSPHONE_API_BASE");
  if (!getVsphoneApiKey(env)) out.push("VSPHONE_API_KEY");
  if (isVsphoneTaphoa(env)) {
    if (!getVsphoneApiSecret(env)) out.push("VSPHONE_API_SECRET");
    if (!Object.keys(getVsphonePlanMap(env)).length) out.push("VSPHONE_PLAN_MAP (JSON dạng {\"788\":18,\"789\":19})");
  }
  return out;
}

function isVsphoneConfigured(env) {
  return vspConfigProblems(env).length === 0;
}

function vspNormPath(p, fallback) {
  const s = String(p || "").trim() || fallback;
  return s.startsWith("/") ? s : `/${s}`;
}

function getVsphoneCreatePath(env) {
  return vspNormPath(env && env.VSPHONE_ORDER_PATH, isVsphoneTaphoa(env) ? "/orders/create" : "/orders/vsphone");
}

function getVsphoneStatusPath(env) {
  return vspNormPath(env && env.VSPHONE_STATUS_PATH, "/orders/status");
}

// Gọi hệ thống VSPhone. networkError=true nghĩa là KHÔNG nhận được phản hồi HTTP nào
// (timeout/DNS/ngắt kết nối) -> chưa biết hệ thống đã nhận đơn hay chưa.
async function callVsphone(env, pathWithQuery, { method = "GET", body = null } = {}) {
  const base = getVsphoneApiBase(env);
  const key = getVsphoneApiKey(env);
  if (!base || !key) return { ok: false, status: 0, data: null, networkError: true, error: "not_configured" };
  const headers = isVsphoneTaphoa(env)
    ? { "Accept": "application/json", "X-API-Key": key, "X-API-Secret": getVsphoneApiSecret(env) }
    : { "Accept": "application/json", "Authorization": `Bearer ${key}`, "X-Api-Key": key };
  const hasBody = body !== null && body !== undefined;
  if (hasBody) headers["Content-Type"] = "application/json";
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), VSPHONE_REQUEST_TIMEOUT_MS);
  try {
    const resp = await fetch(`${base}${pathWithQuery.startsWith("/") ? "" : "/"}${pathWithQuery}`, {
      method,
      headers,
      body: hasBody ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
      signal: ctrl.signal
    });
    const text = await resp.text();
    let parsed = null;
    let nonJson = false;
    try { parsed = JSON.parse(text); } catch { parsed = { raw: text.slice(0, 2000) }; nonJson = true; }
    return { ok: resp.ok, status: resp.status, data: parsed, networkError: false, nonJson };
  } catch (err) {
    return { ok: false, status: 0, data: null, networkError: true, error: err && err.name === "AbortError" ? "timeout" : String((err && err.message) || "network_error") };
  } finally {
    clearTimeout(timer);
  }
}

function extractVsphoneOrderData(payload) {
  const root = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
  let d = root;
  for (let i = 0; i < 4; i++) {
    const next = d.order || d.data;
    if (!next || typeof next !== "object" || Array.isArray(next) || next === d) break;
    d = next;
  }
  const str = (v) => (typeof v === "string" && v.trim() !== "") ? v.trim() : (typeof v === "number" && Number.isFinite(v) ? String(v) : undefined);
  const textOnly = (v) => (typeof v === "string" && v.trim() !== "") ? v.trim() : undefined;
  // Tạp Hóa trả {data:{orders:[{trans_id,...}]}}: lấy mọi trans_id để sau này tra trạng thái / mã.
  const orderList = [d.orders, root.orders, root.data && root.data.orders].find(Array.isArray) || [];
  const transIds = [];
  for (const o of [...orderList, d]) {
    const t = o && typeof o === "object" ? str(o.trans_id) : undefined;
    if (t && !transIds.includes(t)) transIds.push(t);
  }
  const code = transIds[0] || str(d.partner_order_code) || str(d.agency_order_code) || str(d.supplier_order_code) || str(d.order_code) || str(d.order_id) || str(d.id) ||
    str(root.partner_order_code) || str(root.order_code) || str(root.order_id) || "";
  const status = textOnly(d.status) || textOnly(d.state) || textOnly(d.order_status) || textOnly(root.status) || "processing";
  const note = textOnly(d.partner_note) || textOnly(d.note) || textOnly(d.message) || textOnly(d.error_message) || textOnly(d.detail) ||
    textOnly(root.message) || textOnly(root.error_message) || textOnly(root.error) || textOnly(root.detail) || "";
  const delivery = textOnly(d.delivery_content) || textOnly(d.content) || textOnly(root.delivery_content) || textOnly(root.content) || "";
  const codes = Array.isArray(d.codes) ? d.codes : (Array.isArray(root.codes) ? root.codes : []);
  const echoed = str(d.client_order_id) || str(d.idempotency_key) || str(root.client_order_id) || str(root.idempotency_key) || "";
  return { code, status, note, delivery, codes, echoed, transIds };
}

// Từ chối RÕ RÀNG của hệ thống VSPhone (chắc chắn hệ thống không nhận đơn -> được hoàn ví).
// Không coi timeout / 5xx / 404 / thông báo mơ hồ là từ chối.
function isVsphoneExplicitRejection(httpOk, httpStatus, payload, pd) {
  if (VSPHONE_REFUND_STATUSES.has(vspUpper(pd && pd.status))) return true;
  if ([400, 401, 403, 422].includes(Number(httpStatus))) return true;
  const root = payload && typeof payload === "object" ? payload : {};
  const failedFlag = root.success === false || root.status === false;
  if (httpOk && !failedFlag) return false;
  const message = [pd && pd.note, root.message, root.error, root.error_message, root.detail, root.msg]
    .filter((s) => typeof s === "string").join(" ").toLowerCase();
  return VSPHONE_REJECT_RE.test(message);
}

// kind: "accepted" (hệ thống xác nhận nhận đơn) | "rejected" (hệ thống từ chối rõ ràng)
//       | "unconfirmed" (chưa biết hệ thống đã nhận hay chưa)
function classifyVsphoneAgentResponse(res) {
  if (!res || res.networkError) {
    return { kind: "unconfirmed", reason: (res && res.error) || "network_error", pd: extractVsphoneOrderData(null), raw: {} };
  }
  const raw = res.data && typeof res.data === "object" ? res.data : {};
  const pd = extractVsphoneOrderData(raw);
  const http = Number(res.status);
  if (http >= 500 || [404, 408, 425, 429].includes(http)) return { kind: "unconfirmed", reason: `http_${http}`, pd, raw };
  if (isVsphoneExplicitRejection(res.ok, http, raw, pd)) return { kind: "rejected", pd, raw };
  if (res.ok && !res.nonJson && raw.success !== false && raw.status !== false) return { kind: "accepted", pd, raw };
  return { kind: "unconfirmed", reason: res.nonJson ? "non_json" : `http_${http}`, pd, raw };
}

function describeVsphoneUnconfirmed(reason) {
  const r = String(reason || "");
  let head = "Chưa xác nhận được hệ thống VSPhone đã nhận đơn.";
  if (r === "timeout") head = "VSPhone không phản hồi kịp (timeout), chưa xác nhận đã nhận đơn.";
  else if (r === "not_configured") head = "Shop chưa cấu hình kết nối hệ thống VSPhone, đơn chưa được gửi.";
  else if (r.startsWith("http_")) head = `VSPhone trả lỗi tạm thời (${r.replace("http_", "HTTP ")}), chưa xác nhận đã nhận đơn.`;
  else if (r === "non_json") head = "VSPhone trả phản hồi không đọc được, chưa xác nhận đã nhận đơn.";
  else if (r) head = "Chưa kết nối được hệ thống VSPhone, chưa xác nhận đã nhận đơn.";
  return `${head} Không gửi lại bằng mã mới; hệ thống sẽ kiểm tra lại, chưa tự hoàn tiền khi chưa có xác nhận.`;
}

function vsphoneAwaitingAgent(row) {
  if (!row || Number(row.refunded || 0) === 1) return false;
  if (String(row.partner_order_code || "").trim()) return false;
  const st = vspUpper(row.status);
  if (VSPHONE_UNCONFIRMED_STATUSES.has(st)) return true;
  // Worker có thể chết sau khi trừ ví, trước khi kịp gọi hệ thống: processing + chưa có phản hồi nào.
  return st === "PROCESSING" && !String(row.raw_response || "").trim();
}

function vspParseCodes(row) {
  try {
    const arr = JSON.parse((row && row.codes_json) || "[]");
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function publicVsphoneOrder(row, { admin = false } = {}) {
  if (!row) return null;
  const { raw_response, ...rest } = row; // không lộ phản hồi thô của hệ thống cho khách
  const out = { ...rest, codes: vspParseCodes(row), agent_received: !vsphoneAwaitingAgent(row) };
  if (admin) out.raw_response = raw_response || "";
  return out;
}

async function ensureVsphoneWalletOrdersTable(env) {
  if (!hasDb(env)) throw new Error("Cần cấu hình D1 binding DB để xử lý ví VSPhone an toàn.");
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS vsphone_wallet_orders (
      order_code TEXT PRIMARY KEY,
      client_request_id TEXT NOT NULL UNIQUE,
      web_username TEXT NOT NULL,
      plan_id TEXT NOT NULL,
      plan_label TEXT NOT NULL,
      quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 50),
      price_vnd INTEGER NOT NULL CHECK(price_vnd > 0),
      partner_order_code TEXT,
      status TEXT NOT NULL DEFAULT 'processing',
      partner_note TEXT,
      delivery_content TEXT,
      codes_json TEXT,
      raw_response TEXT,
      refunded INTEGER NOT NULL DEFAULT 0 CHECK(refunded IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_vsphone_wallet_user_created ON vsphone_wallet_orders(web_username, created_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_vsphone_wallet_status ON vsphone_wallet_orders(status)").run();
}

async function refundVsphoneWalletOrderAtomic(env, orderCode, reason) {
  const row = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1 LIMIT 1").bind(orderCode).first();
  if (!row) return { ok: false, message: "Không tìm thấy đơn VSPhone cần hoàn." };
  if (Number(row.refunded || 0) === 1) return { ok: true, already_refunded: true, amount: Number(row.price_vnd || 0) };
  const amount = Number(row.price_vnd || 0);
  if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, message: "Giá trị hoàn tiền không hợp lệ." };
  const now = new Date().toISOString();
  const refundRef = `VSP_REFUND_${row.order_code}`;
  try {
    await env.DB.batch([
      env.DB.prepare(`UPDATE users SET balance=balance+?1,updated_at=?2
        WHERE lower(username)=lower(?3)
          AND EXISTS (SELECT 1 FROM vsphone_wallet_orders WHERE order_code=?4 AND refunded=0 AND status='cancelled')`)
        .bind(amount, now, row.web_username, row.order_code),
      env.DB.prepare(`UPDATE vsphone_wallet_orders SET refunded=1,updated_at=?1
        WHERE order_code=?2 AND refunded=0 AND status='cancelled'`)
        .bind(now, row.order_code),
      env.DB.prepare(`INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at)
        SELECT u.username,?1,u.balance,'refund',?2,?3,?4 FROM users u
        WHERE lower(u.username)=lower(?5) AND EXISTS (
          SELECT 1 FROM vsphone_wallet_orders WHERE order_code=?6 AND refunded=1
        ) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE ref_code=?3)`)
        .bind(amount, String(reason || "Hoàn đơn VSPhone bị từ chối").slice(0,500), refundRef, now, row.web_username, row.order_code)
    ]);
    const fresh = await env.DB.prepare("SELECT refunded FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    return { ok: Number(fresh?.refunded || 0) === 1, amount, already_refunded: Number(fresh?.refunded || 0) === 1 };
  } catch (err) {
    return { ok: false, message: `Không thể hoàn tiền VSPhone an toàn: ${err?.message || "lỗi D1"}` };
  }
}

async function markVsphoneUnconfirmed(env, row, reason) {
  const note = describeVsphoneUnconfirmed(reason);
  await env.DB.prepare(`UPDATE vsphone_wallet_orders SET status='pending_agent',partner_note=?1,updated_at=?2
    WHERE order_code=?3 AND refunded=0 AND COALESCE(partner_order_code,'')=''`)
    .bind(note, new Date().toISOString(), row.order_code).run();
  return { kind: "unconfirmed", status: "pending_agent", note, reason };
}

// Gửi đơn tới hệ thống VSPhone (dùng cho lần tạo đầu và cho admin gửi lại).
// Luôn dùng cùng client_order_id/idempotency_key = order_code để hệ thống chống trùng.
async function submitVsphoneOrderToAgent(env, row) {
  let payload;
  if (isVsphoneTaphoa(env)) {
    const agentPlanId = getVsphoneAgentPlanId(env, row.plan_id);
    // Thiếu ánh xạ gói: KHÔNG gọi hệ thống (tránh mua nhầm gói); đơn giữ pending_agent để admin xử lý.
    if (!agentPlanId) return await markVsphoneUnconfirmed(env, row, "not_configured");
    payload = {
      items: [{ plan_id: agentPlanId, quantity: Number(row.quantity), fields: parseVspJsonEnv(env && env.VSPHONE_ORDER_FIELDS, {}) }],
      coupon_code: ""
    };
  } else {
    payload = {
      plan_id: Number(row.plan_id), plan_label: row.plan_label, quantity: Number(row.quantity), price_vnd: Number(row.price_vnd),
      client_order_id: row.order_code, idempotency_key: row.order_code
    };
  }
  const res = await callVsphone(env, getVsphoneCreatePath(env), { method: "POST", body: payload });
  const cls = classifyVsphoneAgentResponse(res);
  const rawText = res.data ? JSON.stringify(res.data).slice(0, 12000) : "";
  const now = new Date().toISOString();
  const pd = cls.pd;

  if (cls.kind === "accepted") {
    const status = pd.codes.length ? "completed" : pd.status;
    await env.DB.prepare(`UPDATE vsphone_wallet_orders SET
      partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status=?2,partner_note=?3,
      delivery_content=?4,codes_json=?5,raw_response=?6,updated_at=?7 WHERE order_code=?8 AND refunded=0`)
      .bind(pd.code, status, pd.note.slice(0, 1000), pd.delivery.slice(0, 12000), JSON.stringify(pd.codes), rawText || "{}", now, row.order_code).run();
    return { kind: "accepted", status, note: pd.note };
  }

  if (cls.kind === "rejected") {
    const note = (pd.note || "VSPhone từ chối đơn").slice(0, 1000);
    await env.DB.prepare(`UPDATE vsphone_wallet_orders SET
      partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status='cancelled',partner_note=?2,
      raw_response=?3,updated_at=?4 WHERE order_code=?5 AND refunded=0`)
      .bind(pd.code, note, rawText, now, row.order_code).run();
    const refund = await refundVsphoneWalletOrderAtomic(env, row.order_code, note);
    return { kind: "rejected", status: "cancelled", note, refund };
  }

  const note = describeVsphoneUnconfirmed(cls.reason);
  await env.DB.prepare(`UPDATE vsphone_wallet_orders SET status='pending_agent',partner_note=?1,
    raw_response=CASE WHEN ?2!='' THEN ?2 ELSE raw_response END,updated_at=?3
    WHERE order_code=?4 AND refunded=0 AND COALESCE(partner_order_code,'')=''`)
    .bind(note, rawText, now, row.order_code).run();
  return { kind: "unconfirmed", status: "pending_agent", note, reason: cls.reason };
}

// ---------------------------------------------------------------------
// Đối soát với Tạp Hóa Cloud: GET {BASE}/orders/status?trans_id=...
// Phản hồi: { success, data: { order: { trans_id, status, ... }, delivery: { items: [...] } } }
// status: pending | processing | completed | cancelled
// An toàn: lỗi mạng / HTTP lỗi / trans_id không khớp => giữ nguyên, KHÔNG hoàn tiền.
// Chỉ hoàn ví khi MỌI giao dịch của đơn đều được Tạp Hóa báo "cancelled".
// ---------------------------------------------------------------------
function vspCollectTransIds(row) {
  const ids = [];
  const add = (v) => {
    const t = String(v == null ? "" : v).trim();
    if (t && !ids.some((x) => x.toLowerCase() === t.toLowerCase())) ids.push(t);
  };
  add(row && row.partner_order_code);
  try {
    const raw = JSON.parse((row && row.raw_response) || "null");
    if (raw && typeof raw === "object") extractVsphoneOrderData(raw).transIds.forEach(add);
  } catch {}
  return ids;
}

function parseTaphoaStatusResponse(payload) {
  const root = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
  const isObj = (v) => v && typeof v === "object" && !Array.isArray(v);
  const data = isObj(root.data) ? root.data : root;
  const order = isObj(data.order) ? data.order : (isObj(root.order) ? root.order : data);
  const delivery = isObj(data.delivery) ? data.delivery : (isObj(order.delivery) ? order.delivery : (isObj(root.delivery) ? root.delivery : {}));
  const text = (v) => (typeof v === "string" ? v.trim() : "");
  const items = [];
  const addItem = (v) => {
    if (v === null || v === undefined) return;
    if (Array.isArray(v)) return v.forEach(addItem);
    if (typeof v === "object") {
      const inner = v.code ?? v.content ?? v.value ?? v.key ?? v.account ?? v.data;
      if (inner !== undefined) addItem(inner);
      return;
    }
    const t = String(v).trim();
    if (t) items.push(t.slice(0, 2000));
  };
  addItem(delivery.items);
  return {
    status: (text(order.status) || text(data.status) || text(root.status)).toLowerCase(),
    echoed: text(order.trans_id) || text(data.trans_id),
    items,
    expected: Number(delivery.expected_count) || 0
  };
}

async function syncVsphoneTaphoaOrder(env, row) {
  const transIds = vspCollectTransIds(row);
  if (!transIds.length) {
    return { ok: false, unchanged: true, message: "Đơn chưa có mã giao dịch (trans_id) của Tạp Hóa nên chưa đối soát được. Kiểm tra trên taphoacloud trước khi gửi lại hoặc hoàn tiền." };
  }
  const statusPath = getVsphoneStatusPath(env);
  const results = [];
  for (const id of transIds.slice(0, 20)) {
    const res = await callVsphone(env, `${statusPath}?trans_id=${encodeURIComponent(id)}`, { method: "GET" });
    if (res.networkError) {
      return { ok: false, unchanged: true, agent_unreachable: true, message: "Chưa kết nối được hệ thống VSPhone; giữ nguyên trạng thái, không hoàn tiền." };
    }
    const http = Number(res.status);
    if (http >= 400 || res.nonJson || !res.data || res.data.success === false) {
      return { ok: false, unchanged: true, message: `Tạp Hóa chưa trả trạng thái đơn (HTTP ${http}); giữ nguyên, không hoàn tiền.` };
    }
    const parsed = parseTaphoaStatusResponse(res.data);
    if (!parsed.status || (parsed.echoed && parsed.echoed.toLowerCase() !== id.toLowerCase())) {
      return { ok: false, unchanged: true, message: "Phản hồi của Tạp Hóa không khớp mã giao dịch; giữ nguyên, không hoàn tiền." };
    }
    results.push({ id, ...parsed });
  }

  const isDone = (st) => ["completed", "complete", "success", "done", "delivered", "finished", "fulfilled"].includes(st);
  const isCancelled = (st) => st === "cancelled" || st === "canceled";
  const now = new Date().toISOString();
  const firstId = results[0].id;
  const items = [];
  for (const r of results) for (const it of r.items) items.push(it);
  const allDone = results.every((r) => isDone(r.status));
  const allCancelled = results.every((r) => isCancelled(r.status));
  const anyCancelled = results.some((r) => isCancelled(r.status));
  const reload = () => env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();

  if (allCancelled) {
    const note = "Đơn đã bị hủy";
    await env.DB.prepare(`UPDATE vsphone_wallet_orders SET
      partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status='cancelled',partner_note=?2,updated_at=?3
      WHERE order_code=?4 AND refunded=0`).bind(firstId, note, now, row.order_code).run();
    const refund = await refundVsphoneWalletOrderAtomic(env, row.order_code, note);
    return { ok: true, agent_received: true, order: publicVsphoneOrder(await reload()), refund };
  }

  if (allDone && items.length) {
    await env.DB.prepare(`UPDATE vsphone_wallet_orders SET
      partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status='completed',partner_note=?2,
      delivery_content=?3,codes_json=?4,updated_at=?5 WHERE order_code=?6 AND refunded=0`)
      .bind(firstId, "Đơn hàng đã hoàn tất - mã đã được giao.", items.join("\n").slice(0, 12000), JSON.stringify(items), now, row.order_code).run();
    return { ok: true, agent_received: true, order: publicVsphoneOrder(await reload()) };
  }

  // Chưa xong (pending/processing), hoàn thành nhưng chưa có mã, hoặc hủy một phần: giữ trạng thái xử lý.
  // Hủy một phần KHÔNG tự hoàn tiền (cần admin kiểm tra); mã đã giao (nếu có) vẫn được lưu.
  let note = String(row.partner_note || "");
  if (anyCancelled) note = "Một phần đơn bị hủy - cần admin kiểm tra.";
  else if (allDone) note = "Đơn đã xử lý xong, đang chờ nhận mã.";
  await env.DB.prepare(`UPDATE vsphone_wallet_orders SET
    partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),partner_note=?2,
    delivery_content=CASE WHEN ?3!='' THEN ?3 ELSE delivery_content END,
    codes_json=CASE WHEN ?4!='[]' THEN ?4 ELSE codes_json END,updated_at=?5
    WHERE order_code=?6 AND refunded=0`)
    .bind(firstId, note.slice(0, 1000), items.join("\n").slice(0, 12000), JSON.stringify(items), now, row.order_code).run();
  return { ok: true, agent_received: true, still_processing: true, order: publicVsphoneOrder(await reload()) };
}

// Kiểm tra lại với hệ thống VSPhone xem đơn đã được nhận chưa.
async function syncSingleVsphoneOrder(env, orderCode) {
  if (!hasDb(env)) return { ok: false, message: "Thiếu D1" };
  if (!isVsphoneConfigured(env)) return { ok: false, message: "Thiếu VSPHONE_API_BASE hoặc VSPHONE_API_KEY" };
  await ensureVsphoneWalletOrdersTable(env);
  const code = String(orderCode || "").trim().toUpperCase();
  const row = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE upper(order_code)=?1 LIMIT 1").bind(code).first();
  if (!row) return { ok: false, message: "Không tìm thấy đơn VSPhone" };
  if (Number(row.refunded || 0) === 1) return { ok: true, unchanged: true, order: publicVsphoneOrder(row) };
  const st = vspUpper(row.status);
  if (VSPHONE_COMPLETED_STATUSES.has(st) && vspParseCodes(row).length) return { ok: true, unchanged: true, order: publicVsphoneOrder(row) };
  if (row.status === "cancelled") {
    // Đã bị hệ thống từ chối nhưng lần hoàn trước lỗi -> thử hoàn lại (idempotent).
    const refund = await refundVsphoneWalletOrderAtomic(env, row.order_code, row.partner_note || "VSPhone từ chối đơn");
    const fresh = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    return { ok: refund.ok, order: publicVsphoneOrder(fresh), refund };
  }

  if (isVsphoneTaphoa(env)) return await syncVsphoneTaphoaOrder(env, row);
  const base = getVsphoneStatusPath(env);
  const partnerCode = String(row.partner_order_code || "").trim();
  const endpoints = [];
  if (partnerCode) {
    endpoints.push(`${base}?order_code=${encodeURIComponent(partnerCode)}`, `${base}?order_id=${encodeURIComponent(partnerCode)}`);
  }
  endpoints.push(`${base}?client_order_id=${encodeURIComponent(row.order_code)}`, `${base}?idempotency_key=${encodeURIComponent(row.order_code)}`);

  let reachable = false;
  let notFound = false;
  for (const ep of endpoints) {
    const res = await callVsphone(env, ep, { method: "GET" });
    if (res.networkError) {
      return { ok: false, unchanged: true, agent_unreachable: true, message: "Chưa kết nối được hệ thống VSPhone; giữ nguyên trạng thái, không hoàn tiền." };
    }
    reachable = true;
    const http = Number(res.status);
    const lookupText = JSON.stringify(res.data || {}).toLowerCase();
    if (http === 404 || VSPHONE_NOT_FOUND_RE.test(lookupText)) { notFound = true; continue; }
    if (http >= 400 || res.nonJson) continue;
    const raw = res.data && typeof res.data === "object" ? res.data : {};
    const pd = extractVsphoneOrderData(raw);
    // Phải chắc chắn đó là đơn của mình.
    if (pd.echoed && pd.echoed.toUpperCase() !== row.order_code.toUpperCase() && pd.echoed !== partnerCode) continue;
    if (!partnerCode && !pd.echoed && !pd.code && !pd.codes.length) continue;

    const rejected = isVsphoneExplicitRejection(res.ok, http, raw, pd);
    const status = rejected ? "cancelled" : (pd.codes.length ? "completed" : pd.status);
    const note = (pd.note || (rejected ? "VSPhone xác nhận không nhận/hủy đơn" : "")).slice(0, 1000);
    const codesJson = pd.codes.length ? JSON.stringify(pd.codes) : (row.codes_json || "[]");
    const delivery = (pd.delivery || row.delivery_content || "").slice(0, 12000);
    await env.DB.prepare(`UPDATE vsphone_wallet_orders SET
      partner_order_code=COALESCE(NULLIF(?1,''),partner_order_code),status=?2,partner_note=?3,
      delivery_content=?4,codes_json=?5,raw_response=?6,updated_at=?7 WHERE order_code=?8 AND refunded=0`)
      .bind(pd.code, status, note, delivery, codesJson, JSON.stringify(raw).slice(0, 12000), new Date().toISOString(), row.order_code).run();
    let refund = null;
    if (rejected) refund = await refundVsphoneWalletOrderAtomic(env, row.order_code, note);
    const fresh = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    return { ok: true, agent_received: !rejected, endpoint: ep, order: publicVsphoneOrder(fresh), refund };
  }

  // Không tìm thấy đơn bên hệ thống.
  const ageMs = Date.now() - (Date.parse(row.created_at) || Date.now());
  if (vsphoneAwaitingAgent(row) && reachable && notFound) {
    if (ageMs < VSPHONE_NOT_RECEIVED_GRACE_MS) {
      return { ok: false, unchanged: true, agent_received: false, message: "VSPhone chưa thấy đơn; đang trong thời gian chờ, sẽ kiểm tra lại." };
    }
    const note = "VSPhone chưa nhận được đơn này. Chờ admin gửi lại (cùng mã) hoặc hoàn tiền sau khi xác nhận.";
    await env.DB.prepare(`UPDATE vsphone_wallet_orders SET status='agent_not_received',partner_note=?1,updated_at=?2
      WHERE order_code=?3 AND refunded=0 AND COALESCE(partner_order_code,'')=''`)
      .bind(note, new Date().toISOString(), row.order_code).run();
    const fresh = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    return { ok: true, agent_received: false, not_received: true, order: publicVsphoneOrder(fresh), message: note };
  }
  return { ok: false, unchanged: true, message: "VSPhone chưa trả trạng thái mới" };
}

// Cron: chỉ dò các đơn còn chờ. Đơn đã đánh dấu agent_not_received để admin xử lý, không dò lặp.
async function syncVsphoneWalletOrders(env, limit = 20) {
  if (!hasDb(env) || !isVsphoneConfigured(env)) return { ok: false, synced: 0, message: "Thiếu D1 hoặc cấu hình hệ thống VSPhone" };
  await ensureVsphoneWalletOrdersTable(env);
  const safeLimit = Math.min(50, Math.max(1, Number(limit) || 20));
  const result = await env.DB.prepare(`
    SELECT order_code FROM vsphone_wallet_orders
    WHERE created_at >= ?2 AND refunded=0
      AND upper(status) NOT IN ('COMPLETED','COMPLETE','SUCCESS','SUCCESSFUL','DONE','FINISHED','FULFILLED','DELIVERED','HOÀN THÀNH','HOÀN TẤT','THÀNH CÔNG','AGENT_NOT_RECEIVED')
    ORDER BY RANDOM() LIMIT ?1
  `).bind(safeLimit, new Date(Date.now() - 10 * 86400000).toISOString()).all();
  let synced = 0, failed = 0;
  for (const r of (result?.results || [])) {
    const out = await syncSingleVsphoneOrder(env, r.order_code).catch(() => ({ ok: false }));
    if (out.ok) synced++; else failed++;
  }
  return { ok: failed === 0, synced, failed, checked: (result?.results || []).length };
}

async function handleAdminVsphoneRoutes(request, env, url, origin, path) {
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1 DB" }, 503, origin);
  await ensureAuthTables(env);
  await ensureVsphoneWalletOrdersTable(env);

  if (path === "/api/admin/vsphone/orders" && request.method === "GET") {
    const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit") || 200)));
    let syncInfo = null;
    if (url.searchParams.get("sync") === "1") syncInfo = await syncVsphoneWalletOrders(env, 20);
    const awaitingOnly = url.searchParams.get("awaiting") === "1";
    const sql = awaitingOnly
      ? `SELECT * FROM vsphone_wallet_orders WHERE refunded=0 AND COALESCE(partner_order_code,'')=''
           AND (upper(status) IN ('PENDING_AGENT','AGENT_NOT_RECEIVED') OR (upper(status)='PROCESSING' AND COALESCE(raw_response,'')=''))
           ORDER BY created_at DESC LIMIT ?1`
      : "SELECT * FROM vsphone_wallet_orders ORDER BY created_at DESC LIMIT ?1";
    const res = await env.DB.prepare(sql).bind(limit).all();
    const orders = (res?.results || []).map((r) => ({
      ...publicVsphoneOrder(r, { admin: true }),
      age_minutes: Math.max(0, Math.round((Date.now() - (Date.parse(r.created_at) || Date.now())) / 60000))
    }));
    return jsonRes({ status: true, sync: syncInfo, orders, data: { orders, sync: syncInfo } }, 200, origin);
  }

  if (path === "/api/admin/vsphone/sync" && request.method === "POST") {
    const sync = await syncVsphoneWalletOrders(env, 20);
    return jsonRes({ status: true, sync, data: { sync } }, 200, origin);
  }

  const body = request.method === "POST" ? (await readJsonBody(request) || {}) : {};
  const code = String(body.order_code || "").trim().toUpperCase();

  if (path === "/api/admin/vsphone/sync-one" && request.method === "POST") {
    if (!code) return jsonRes({ status: false, message: "Thiếu mã đơn" }, 400, origin);
    const sync = await syncSingleVsphoneOrder(env, code);
    return jsonRes({ status: Boolean(sync.ok), order: sync.order || null, sync }, sync.ok ? 200 : 400, origin);
  }

  if (path === "/api/admin/vsphone/resend" && request.method === "POST") {
    if (!code) return jsonRes({ status: false, message: "Thiếu mã đơn" }, 400, origin);
    if (!isVsphoneConfigured(env)) return jsonRes({ status: false, message: "Thiếu VSPHONE_API_BASE hoặc VSPHONE_API_KEY" }, 503, origin);
    // Dò lại trước để không gửi trùng nếu hệ thống thực ra đã nhận.
    const check = await syncSingleVsphoneOrder(env, code);
    if (check.agent_unreachable) return jsonRes({ status: false, message: check.message, sync: check }, 502, origin);
    let row = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE upper(order_code)=?1 LIMIT 1").bind(code).first();
    if (!row) return jsonRes({ status: false, message: "Không tìm thấy đơn VSPhone" }, 404, origin);
    if (!vsphoneAwaitingAgent(row)) {
      return jsonRes({ status: true, already_received: true, message: "Hệ thống đã nhận hoặc đơn đã xử lý xong; không gửi lại.", order: publicVsphoneOrder(row, { admin: true }) }, 200, origin);
    }
    const outcome = await submitVsphoneOrderToAgent(env, row);
    row = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    return jsonRes({ status: outcome.kind !== "rejected", outcome, order: publicVsphoneOrder(row, { admin: true }) }, 200, origin);
  }

  if (path === "/api/admin/vsphone/refund" && request.method === "POST") {
    if (!code) return jsonRes({ status: false, message: "Thiếu mã đơn" }, 400, origin);
    if (body.confirm_not_received !== true) {
      return jsonRes({ status: false, message: "Cần confirm_not_received=true để xác nhận hệ thống VSPhone KHÔNG nhận đơn này." }, 400, origin);
    }
    const row = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE upper(order_code)=?1 LIMIT 1").bind(code).first();
    if (!row) return jsonRes({ status: false, message: "Không tìm thấy đơn VSPhone" }, 404, origin);
    if (Number(row.refunded || 0) === 1) return jsonRes({ status: true, already_refunded: true, order: publicVsphoneOrder(row, { admin: true }) }, 200, origin);
    const st = vspUpper(row.status);
    if (VSPHONE_COMPLETED_STATUSES.has(st) || vspParseCodes(row).length) {
      return jsonRes({ status: false, message: "Đơn đã có kết quả/mã giao; không hoàn tiền." }, 409, origin);
    }
    if (String(row.partner_order_code || "").trim() && !VSPHONE_REFUND_STATUSES.has(st)) {
      return jsonRes({ status: false, message: "Hệ thống đã có mã đơn (đã nhận); không hoàn tiền khi hệ thống chưa xác nhận hủy." }, 409, origin);
    }
    const reason = String(body.reason || "VSPhone không nhận đơn").slice(0, 500);
    await env.DB.prepare("UPDATE vsphone_wallet_orders SET status='cancelled',partner_note=?1,updated_at=?2 WHERE order_code=?3 AND refunded=0")
      .bind(reason, new Date().toISOString(), row.order_code).run();
    const refund = await refundVsphoneWalletOrderAtomic(env, row.order_code, reason);
    const fresh = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(row.order_code).first();
    return jsonRes({ status: Boolean(refund.ok), refund, order: publicVsphoneOrder(fresh, { admin: true }) }, refund.ok ? 200 : 409, origin);
  }

  return null;
}

async function handleVsphoneWalletOrderRoute(request, env, url, origin) {
  const path = url.pathname.replace(/\/+$/, "");
  // /api/shouldcare/orders/vsphone chỉ giữ làm đường dẫn cũ cho giao diện; KHÔNG gọi hệ thốngCare.
  const isCreate = request.method === "POST" && (path === "/api/orders/vsphone" || path === "/api/shouldcare/orders/vsphone");
  const isMine = request.method === "GET" && path === "/api/orders/vsphone/me";
  const isUserSync = request.method === "POST" && path === "/api/orders/vsphone/sync";
  if (!isCreate && !isMine && !isUserSync) return null;
  if (!hasDb(env)) return jsonRes({ status: false, message: "Thiếu D1 DB; đã khóa mua VSPhone để bảo vệ số dư." }, 503, origin);
  await ensureAuthTables(env);
  await ensureVsphoneWalletOrdersTable(env);
  const sess = await getSessionFromToken(env, extractBearerToken(request));
  if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập để mua VSPhone." }, 401, origin);

  if (isMine) {
    const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") || 50)));
    const res = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE lower(web_username)=lower(?1) ORDER BY created_at DESC LIMIT ?2").bind(sess.username, limit).all();
    const orders = (res?.results || []).map((r) => publicVsphoneOrder(r));
    return jsonRes({ status: true, orders, data: { orders } }, 200, origin);
  }

  if (isUserSync) {
    const body = (await readJsonBody(request)) || {};
    const code = String(body.order_code || url.searchParams.get("order_code") || "").trim().toUpperCase();
    if (!code) return jsonRes({ status: false, message: "Thiếu mã đơn VSPhone." }, 400, origin);
    const own = await env.DB.prepare("SELECT order_code FROM vsphone_wallet_orders WHERE upper(order_code)=?1 AND lower(web_username)=lower(?2)").bind(code, sess.username).first();
    if (!own) return jsonRes({ status: false, message: "Đơn không thuộc tài khoản của bạn." }, 403, origin);
    const sync = await syncSingleVsphoneOrder(env, code);
    const current = await findUserByIdentifier(env, sess.username);
    return jsonRes({ status: Boolean(sync.ok), sync, order: sync.order || null, balance: Number(current?.balance || 0) }, sync.ok ? 200 : 400, origin);
  }

  // ---- Tạo đơn VSPhone ----
  const vspProblems = vspConfigProblems(env);
  if (vspProblems.length) {
    return jsonRes({ status: false, code: "VSPHONE_NOT_CONFIGURED", missing: vspProblems, message: `Shop chưa cấu hình hệ thống VSPhone (thiếu hoặc sai: ${vspProblems.join(", ")}); chưa thể gửi đơn.` }, 503, origin);
  }
  const body = await readJsonBody(request);
  if (!body || typeof body !== "object") return jsonRes({ status: false, message: "Body JSON không hợp lệ." }, 400, origin);

  const requestId = String(body.client_request_id || request.headers.get("Idempotency-Key") || request.headers.get("X-Idempotency-Key") || "").trim();
  if (!/^[A-Za-z0-9_-]{12,100}$/.test(requestId)) return jsonRes({ status: false, message: "Thiếu mã yêu cầu mua VSPhone hợp lệ." }, 400, origin);
  const planId = String(body.plan_id || "").trim();
  const plan = VSPHONE_PLANS[planId];
  const quantity = Number(body.quantity);
  if (!plan || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 50) {
    return jsonRes({ status: false, message: "Gói VSPhone hoặc số lượng mã không hợp lệ." }, 400, origin);
  }
  if (isVsphoneTaphoa(env) && !getVsphoneAgentPlanId(env, planId)) {
    return jsonRes({ status: false, code: "VSPHONE_PLAN_NOT_MAPPED", message: "Gói VSPhone này chưa được cấu hình bên hệ thống; chưa thể gửi đơn." }, 503, origin);
  }
  const unitPrice = vsphoneUnitPrice(await getAdminPrices(env), planId);
  const price = unitPrice * quantity;
  if (!Number.isSafeInteger(price) || price <= 0) return jsonRes({ status: false, message: "Không tính được giá VSPhone hợp lệ." }, 400, origin);

  const previous = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE client_request_id=?1 LIMIT 1").bind(requestId).first();
  if (previous) {
    if (String(previous.web_username).toLowerCase() !== String(sess.username).toLowerCase() || previous.plan_id !== planId || Number(previous.quantity) !== quantity) {
      return jsonRes({ status: false, message: "Mã yêu cầu đã được dùng cho một đơn VSPhone khác." }, 409, origin);
    }
    const current = await findUserByIdentifier(env, sess.username);
    const pub = publicVsphoneOrder(previous);
    return jsonRes({ status: true, duplicate: true, agent_received: pub.agent_received, order: pub, data: pub, balance: Number(current?.balance || 0) }, 200, origin);
  }

  if ((await getAdminPrices(env))["closed:vsp"] === 1) return jsonRes({ status: false, code: "SERVICE_CLOSED", message: "Dịch vụ đang tạm đóng để bảo trì. Vui lòng quay lại sau." }, 503, origin);

  // Trang khách gửi TỔNG giá đang hiển thị; lệch giá hiện tại thì chưa trừ tiền.
  const quoted = Number(body.quoted_price_vnd ?? body.quoted_price);
  if (!(Number.isSafeInteger(quoted) && quoted > 0) && getPricingConfig(env).requireQuoted) {
    return jsonRes({ status: false, code: "QUOTE_REQUIRED", message: "Vui lòng tải lại trang để xem giá mới nhất trước khi mua.", new_price_vnd: price }, 409, origin);
  }
  if (Number.isSafeInteger(quoted) && quoted > 0 && quoted !== price) {
    return jsonRes({ status: false, code: "PRICE_CHANGED", message: `Giá gói ${plan.label} hiện là ${unitPrice.toLocaleString("vi-VN")}đ/mã. Vui lòng tải lại trang để xem giá mới. Số dư của bạn chưa bị trừ.`, old_price_vnd: quoted, new_price_vnd: price }, 409, origin);
  }

  const orderCode = await shopCode(env, "VS_");
  const now = new Date().toISOString();
  try {
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET balance=balance-?1,updated_at=?2 WHERE lower(username)=lower(?3) AND balance>=?1 AND balance>=0")
        .bind(price, now, sess.username),
      env.DB.prepare(`INSERT INTO vsphone_wallet_orders
        (order_code,client_request_id,web_username,plan_id,plan_label,quantity,price_vnd,status,created_at,updated_at)
        SELECT ?1,?2,?3,?4,?5,?6,?7,'processing',?8,?8 WHERE changes()>0`)
        .bind(orderCode, requestId, sess.username, planId, plan.label, quantity, price, now),
      env.DB.prepare(`INSERT INTO wallet_transactions (username,delta,balance_after,kind,note,ref_code,created_at)
        SELECT username,?1,balance,'vsphone_order',?2,?3,?4 FROM users
        WHERE lower(username)=lower(?5) AND EXISTS (SELECT 1 FROM vsphone_wallet_orders WHERE order_code=?3)`)
        .bind(-price, `Thanh toán đơn VSPhone ${orderCode}`, orderCode, now, sess.username)
    ]);
  } catch (err) {
    const duplicate = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE client_request_id=?1 LIMIT 1").bind(requestId).first();
    if (duplicate && String(duplicate.web_username).toLowerCase() === String(sess.username).toLowerCase()) {
      const current = await findUserByIdentifier(env, sess.username);
      const pub = publicVsphoneOrder(duplicate);
      return jsonRes({ status: true, duplicate: true, agent_received: pub.agent_received, order: pub, data: pub, balance: Number(current?.balance || 0) }, 200, origin);
    }
    return jsonRes({ status: false, message: "Không thể ghi nhận thanh toán VSPhone an toàn. Hãy làm mới số dư trước khi thử lại." }, 500, origin);
  }
  const reserved = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1 LIMIT 1").bind(orderCode).first();
  if (!reserved) return jsonRes({ status: false, code: "INSUFFICIENT_BALANCE", message: "Số dư ví không đủ để mua gói VSPhone." }, 409, origin);
  const balanceAfterDebit = Number((await findUserByIdentifier(env, sess.username))?.balance || 0);

  let outcome;
  try {
    outcome = await submitVsphoneOrderToAgent(env, reserved);
  } catch (err) {
    // Lỗi nội bộ sau khi gọi hệ thống: không biết hệ thống đã nhận chưa -> giữ ở pending_agent, không hoàn.
    const note = describeVsphoneUnconfirmed("network_error");
    try {
      await env.DB.prepare("UPDATE vsphone_wallet_orders SET status='pending_agent',partner_note=?1,updated_at=?2 WHERE order_code=?3 AND refunded=0 AND COALESCE(partner_order_code,'')=''")
        .bind(note, new Date().toISOString(), orderCode).run();
    } catch {}
    outcome = { kind: "unconfirmed", status: "pending_agent", note };
  }

  const fresh = await env.DB.prepare("SELECT * FROM vsphone_wallet_orders WHERE order_code=?1").bind(orderCode).first();
  const pub = publicVsphoneOrder(fresh);
  const balance = Number((await findUserByIdentifier(env, sess.username))?.balance ?? balanceAfterDebit);

  if (outcome.kind === "rejected") {
    const refunded = Boolean(outcome.refund && outcome.refund.ok);
    return jsonRes({
      status: false, refunded, agent_received: false, order: pub, data: pub, balance,
      message: `${outcome.note || "VSPhone không nhận đơn"}${refunded ? " - đã hoàn tiền vào ví." : " - đang xử lý hoàn tiền."}`
    }, 200, origin);
  }
  if (outcome.kind === "unconfirmed") {
    return jsonRes({
      status: true, uncertain: true, pending_agent: true, agent_received: false, order: pub, data: pub, balance,
      message: outcome.note
    }, 200, origin);
  }
  return jsonRes({ status: true, agent_received: true, order: pub, data: pub, balance }, 200, origin);
}

// ===================== TĂNG TỐC QUÉT USER + 16+ =====================
// Cache kết quả thành công theo username (bộ nhớ isolate) và gộp các request trùng đang chạy (POST/GET check-plus
// dùng chung một lần gọi hệ thống). Lỗi không bao giờ được cache.
const ROBLOX_LOOKUP_TTL_MS = 5 * 60 * 1000;
const ROBLOX_LOOKUP_MAX_ENTRIES = 600;

function robloxLookupStore() {
  if (!globalThis.__miyanoRbxLookup) globalThis.__miyanoRbxLookup = { done: new Map(), inflight: new Map() };
  return globalThis.__miyanoRbxLookup;
}

// Kết quả 16+ chỉ có giá trị khi hệ thống thật sự kiểm tra được (checked khác false và eligible là true/false).
function isDefinitivePlusCheck(res) {
  const d = res && res.ok && res.data && res.data.status !== false ? res.data.data : null;
  return Boolean(d && d.checked !== false && typeof d.eligible === "boolean");
}

async function cachedRobloxLookup(key, run, fresh = false) {
  const store = robloxLookupStore();
  const hit = store.done.get(key);
  // fresh = khách bấm "Kiểm Tra": chỉ dùng lại kết quả vừa lấy trong 5 giây.
  if (hit && hit.exp > Date.now() && (!fresh || Date.now() - hit.at < 5000)) return hit.res;
  const pending = store.inflight.get(key);
  if (pending) return pending;
  const p = (async () => {
    try {
      const res = await run();
      const isPlus = key.startsWith("plus:");
      if (res && res.ok && res.data && res.data.status !== false && (!isPlus || isDefinitivePlusCheck(res))) {
        // "Chưa đủ 16+" chỉ giữ 30 giây vì khách có thể vừa xác minh tuổi xong.
        const ttl = isPlus && res.data.data.eligible === false ? 30 * 1000 : ROBLOX_LOOKUP_TTL_MS;
        store.done.set(key, { res, at: Date.now(), exp: Date.now() + ttl });
        if (store.done.size > ROBLOX_LOOKUP_MAX_ENTRIES) {
          const now = Date.now();
          for (const [k, v] of store.done) if (v.exp <= now) store.done.delete(k);
          while (store.done.size > ROBLOX_LOOKUP_MAX_ENTRIES) store.done.delete(store.done.keys().next().value);
        }
      }
      return res;
    } finally {
      store.inflight.delete(key);
    }
  })();
  store.inflight.set(key, p);
  return p;
}

// ===================== BẢO MẬT: xem giao dịch nạp & gọi hệ thống =====================
function isAdminRequest(request, env) {
  const configured = String(env?.ADMIN_PASSWORD || "").trim();
  return Boolean(configured) && safeEqualStr(request.headers.get("X-Admin-Password") || "", configured);
}

// Khách chỉ được xem giao dịch đã cộng cho đúng tài khoản của mình.
async function listSepayTransactionsForUser(env, username, limit = 5) {
  if (!hasDb(env)) return [];
  await ensureSepayTable(env);
  const safeLimit = Math.min(100, Math.max(1, Number(limit) || 5));
  const res = await env.DB.prepare(
    "SELECT id, sepay_tx_id, reference_code, gateway, content, transfer_amount, credited_amount, matched_username, status, created_at FROM sepay_transactions WHERE lower(matched_username) = lower(?1) ORDER BY id DESC LIMIT ?2"
  ).bind(username, safeLimit).all();
  return Array.isArray(res?.results) ? res.results : [];
}

// Chỉ các đường tra cứu Roblox này được chuyển sang hệ thống cho khách. Đường khác cần mật khẩu Admin.
const PUBLIC_SHOULDCARE_LOOKUPS = new Set([
  "GET /api/shouldcare/roblox/gamepasses",
  "GET /api/shouldcare/gamepasses",
  "GET /api/shouldcare/check-plus",
  "POST /api/shouldcare/check-plus"
]);

async function handleShouldCareRoutes(request, env, url, origin) {
  const path = normalizeOrderPath(url.pathname).replace(/\/+$/, "");

  const vsphoneOrder = await handleVsphoneWalletOrderRoute(request, env, url, origin);
  if (vsphoneOrder) return vsphoneOrder;

  if (request.method === "POST" && [
    "/api/shouldcare/orders/robux-plus",
    "/api/shouldcare/orders/robux-120h",
    "/api/orders/robux-plus",
    "/api/orders/robux-120h",
    "/api/orders/1s"
  ].includes(path)) {
    return jsonRes({ status: false, message: "Đơn Robux phải được tạo qua ví Shop Miyano để kiểm tra và trừ số dư an toàn." }, 403, origin);
  }

  const isSepayWebhookPath =
    path === "/api/webhook/sepay" ||
    path === "/api/webhooks/sepay" ||
    path === "/api/sepay/webhook" ||
    path === "/api/sepay/webhooks";

  if (isSepayWebhookPath && request.method === "POST") {
    if (!verifySepayAuth(request, env)) {
      return jsonRes({ success: false, status: false, message: "SePay API Key không hợp lệ" }, 401, origin);
    }
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ success: false, status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    let result;
    try {
      result = await processSepayWebhookPayload(env, body);
    } catch (err) {
      result = { http: 500, success: false, status: false, message: `Lỗi xử lý webhook: ${err?.message || "unknown"}` };
    }
    const { http, ...payload } = result;
    return jsonRes(payload, Number(http) || 200, origin);
  }

  if (path === SC_WEBHOOK_PATH && request.method === "POST") return handleShouldCareWebhook(request, env, url, origin);

  if (path === "/api/topup/card" && request.method === "POST") return handleCardSubmit(request, env, origin);

  if (path === "/api/reviews" && request.method === "POST") return handleReview(request, env, origin);

  if (path === "/api/orders/recent" && request.method === "GET") {
    return jsonRes({ status: true, orders: await listRecentOrders(env) }, 200, origin);
  }

  if ((path === "/api/topup/leaderboard" || path === "/api/sepay/leaderboard") && request.method === "GET") {
    const limit = Number(url.searchParams.get("limit") || 10);
    const top_depositors = await listTopDepositors(env, limit);
    return jsonRes({ status: true, top_depositors, leaderboard: top_depositors, data: { top_depositors, leaderboard: top_depositors } }, 200, origin);
  }

  if (path === "/api/sepay/transactions" && request.method === "GET") {
    const limit = Number(url.searchParams.get("limit") || 50);
    let transactions;
    if (isAdminRequest(request, env)) {
      transactions = await listSepayTransactions(env, limit);
    } else {
      const sess = await getSessionFromToken(env, extractBearerToken(request));
      if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
      transactions = await listSepayTransactionsForUser(env, sess.username, limit);
    }
    return jsonRes({ status: true, transactions, data: { transactions } }, 200, origin);
  }

  if (path === "/api/orders/create" && request.method === "POST") {
    return jsonRes({ status: false, message: "API tạo đơn cũ đã khóa. Hãy mua qua /api/shop/orders/create để xác thực và trừ ví an toàn." }, 403, origin);
  }

  if ((path === "/api/orders/me" || path === "/api/orders/history" || path === "/api/orders/my") && request.method === "GET") {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập để xem lịch sử đơn hàng." }, 401, origin);
    const limit = Number(url.searchParams.get("limit") || 100);
    // Mở trang đơn hàng là hỏi hệ thống luôn cho các đơn gamepass đã duyệt
    const pending = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE lower(web_username)=lower(?1) AND service_type='bf_gamepass' AND status='processing' AND partner_status<>'waiting' LIMIT 3").bind(sess.username).all().catch(() => null);
    await Promise.all((pending?.results || []).map((row) => syncGamepassOrder(env, row).catch(() => null)));
    const orders = await listOrdersFromD1AndKv(env, { limit, username: sess.username });
    return jsonRes({ ok: true, status: true, orders, data: { orders } }, 200, origin);
  }

  if (path === "/api/orders/sync" && request.method === "POST") {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập để đồng bộ đơn." }, 401, origin);
    const body = await readJsonBody(request) || {};
    const orderCode = String(body.order_code || url.searchParams.get("order_code") || "").trim().toUpperCase();
    if (!orderCode) return jsonRes({ status: false, message: "Thiếu mã đơn Shop Miyano." }, 400, origin);
    const own = await env.DB.prepare("SELECT order_code FROM shop_wallet_orders WHERE upper(order_code)=?1 AND lower(web_username)=lower(?2)").bind(orderCode, sess.username).first();
    if (!own) return jsonRes({ status: false, message: "Đơn không thuộc tài khoản của bạn." }, 403, origin);
    const single = await syncSingleOrderFromPartner(env, orderCode);
    return jsonRes({ status: single.ok, sync: single, data: single }, single.ok ? 200 : 400, origin);
  }

  if (path === "/api/wallet/movements" && request.method === "GET") {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
    const rows = await listWalletHistoryAdmin(env, sess.username);
    const movements = rows.map((r) => ({
      id: r.id,
      username: r.username,
      delta: Number(r.delta || 0),
      amount: Math.abs(Number(r.delta || 0)),
      sign: Number(r.delta || 0) < 0 ? "-" : "+",
      balance_after: Number(r.balance_after || 0),
      kind: r.kind || "adjust",
      source: r.kind === "sepay" ? "sepay" : ((r.kind === "admin_adjust" || r.kind === "topup") ? "admin" : "wallet"),
      note: r.note || "",
      ref_code: r.ref_code || "",
      status: r.kind === "refund" ? "refunded" : (Number(r.delta || 0) < 0 ? "deducted" : "credited"),
      created_at: r.created_at
    }));
    return jsonRes({ status: true, movements, data: { movements } }, 200, origin);
  }

  if ((path === "/api/orders/refund" || path === "/api/wallet/refund") && request.method === "POST") {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Chưa đăng nhập" }, 401, origin);
    const body = await readJsonBody(request);
    if (!body) return jsonRes({ status: false, message: "Body JSON không hợp lệ" }, 400, origin);
    if (!body.username) body.username = sess.username;
    if (String(body.username).toLowerCase() !== String(sess.username).toLowerCase()) {
      return jsonRes({ status: false, message: "Không thể hoàn tiền cho tài khoản khác" }, 403, origin);
    }
    const orderCode = String(body.order_id || body.order_code || "").trim().toUpperCase();
    const row = await env.DB.prepare("SELECT * FROM shop_wallet_orders WHERE upper(order_code)=?1 AND lower(web_username)=lower(?2) LIMIT 1").bind(orderCode, sess.username).first();
    if (!row) return jsonRes({ status: false, message: "Không tìm thấy đơn mua bằng ví của tài khoản này." }, 404, origin);
    if (!shopStatusNeedsRefund(row.status)) return jsonRes({ status: false, message: "Hệ thống chưa xác nhận hủy; chưa thể hoàn tiền." }, 409, origin);
    const refund = await refundShopWalletOrderAtomic(env, row.order_code, "Hệ thống xác nhận hủy đơn");
    if (!refund.ok) return jsonRes({ status: false, message: refund.message }, 409, origin);
    return jsonRes({ status: true, ...refund }, 200, origin);
  }

  if (path === "/api/wallet/history" && request.method === "GET") {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
    const transactions = await listWalletHistoryAdmin(env, sess.username);
    return jsonRes({ status: true, transactions, data: { transactions } }, 200, origin);
  }

  // Trạng thái đơn: khách phải đăng nhập và chỉ xem được đơn của chính mình.
  let ownStatusQuery = null;
  if (path === "/api/shouldcare/orders/status" && request.method === "GET" && !isAdminRequest(request, env)) {
    const sess = await getSessionFromToken(env, extractBearerToken(request));
    if (!sess) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
    const code = String(url.searchParams.get("order_code") || "").trim();
    const mine = await listOrdersFromD1AndKv(env, { limit: 1000, username: sess.username });
    const found = code && mine.find((o) => [o.order_code, o.partner_order_code].some((c) => String(c || "").toLowerCase() === code.toLowerCase()));
    if (!found) return jsonRes({ status: false, message: "Không tìm thấy đơn của bạn." }, 404, origin);
    if (!getShouldCareApiKey(env)) return jsonRes({ ok: true, status: true, data: found }, 200, origin);
    ownStatusQuery = `?order_code=${encodeURIComponent(code)}`;
  }

  // Quét user Roblox / kiểm tra 16+ : có cache + gộp request trùng để trả kết quả nhanh nhất.
  if ((path === "/api/shouldcare/roblox/user" && request.method === "GET") ||
      (path === "/api/shouldcare/roblox/check-plus" && (request.method === "GET" || request.method === "POST"))) {
    const lookupSub = path.replace(/^\/api\/shouldcare/, "");
    const isPost = request.method === "POST";
    const postBody = isPost ? await readJsonBody(request) : null;
    const uname = String((isPost ? (postBody && (postBody.username || postBody.user)) : url.searchParams.get("username")) || "").trim();
    const fresh = Boolean(isPost ? postBody?.fresh : url.searchParams.get("fresh"));
    const valid = /^[A-Za-z0-9_]{3,32}$/.test(uname);
    const kind = lookupSub.includes("check-plus") ? "plus" : "user";
    if (!valid) return jsonRes({ status: false, message: "Username không hợp lệ" }, 400, origin);
    const sup = kind === "plus" ? String((isPost ? postBody?.supplier : url.searchParams.get("supplier")) || "1") : "";
    const run = async () => {
      if (kind !== "plus") return callShouldCare(env, `${lookupSub}?username=${encodeURIComponent(uname)}`);
      // Luôn gửi đúng chuẩn tài liệu: POST { username, supplier }. Chưa ra kết quả rõ ràng thì thử lại 1 lần.
      const ask = () => callShouldCare(env, lookupSub, { method: "POST", body: { username: uname, supplier: sup } });
      let res = await ask().catch(() => null);
      if (!isDefinitivePlusCheck(res) && (!res || res.ok || res.status >= 500)) {
        await new Promise((r) => setTimeout(r, 600));
        res = (await ask().catch(() => null)) || res;
      }
      return res || { ok: false, status: 502, data: { status: false, message: "Chưa kiểm tra được 16+, vui lòng thử lại." } };
    };
    const lr = await cachedRobloxLookup(`${kind}:${sup}:${uname.toLowerCase()}`, run, fresh);
    return jsonRes(lr.data || { status: lr.ok }, lr.status || 200, origin);
  }

  if (path.startsWith("/api/shouldcare/")) {
    const allowed = ownStatusQuery !== null
      || PUBLIC_SHOULDCARE_LOOKUPS.has(`${request.method} ${path}`)
      || isAdminRequest(request, env);
    if (!allowed) return jsonRes({ status: false, message: "Không có quyền truy cập." }, 403, origin);
    const subPath = path.replace(/^\/api\/shouldcare/, "");
    const qs = ownStatusQuery !== null ? ownStatusQuery : (url.search || "");
    const scRes = await callShouldCare(env, `${subPath}${qs}`, {
      method: request.method,
      body: request.method === "POST" || request.method === "PUT" ? await readJsonBody(request) : null
    });
    return jsonRes(scRes.data || { status: scRes.ok }, scRes.status || 200, origin);
  }

  return null;
}

// =====================================================================
// GỬI ĐƠN HOÀN TẤT LÊN DISCORD (CHẠY TRÊN WORKER, CHỐNG TRÙNG TUYỆT ĐỐI) + DỌN ĐƠN CŨ 7 NGÀY
// ---------------------------------------------------------------------
// - Mỗi đơn chỉ có 1 dòng trong bảng order_discord_log (khóa chính = mã đơn viết hoa).
//   Muốn gửi phải "giành" dòng đó bằng 1 lệnh SQL nguyên tử (INSERT OR IGNORE / UPDATE có điều kiện):
//   chỉ đúng 1 tiến trình thắng, các tiến trình khác (cron, request khác, nhiều tab, nhiều thiết bị) bị loại.
// - Gửi lỗi mà Discord CÓ trả mã lỗi (429, 4xx, 5xx) => chắc chắn chưa đăng => thử lại tối đa 5 lần.
// - Gửi bị timeout / đứt mạng (không rõ Discord đã đăng chưa) => đánh dấu 'unknown' và KHÔNG gửi lại (ưu tiên không trùng).
// - Webhook chỉ đọc từ biến môi trường DISCORD_ORDER_WEBHOOK_URL (đặt dạng Secret), không còn URL mặc định trong code.
// =====================================================================
const ORDER_RETENTION_DAYS = 7;                       // đơn quá số ngày này (tính từ lúc tạo) sẽ bị xóa khỏi D1
const ORDER_LOG_RETENTION_DAYS = 30;                  // nhật ký chống trùng giữ thêm bao lâu rồi mới xóa
const DONE_WEBHOOK_MAX_AGE_MS = 48 * 60 * 60 * 1000;  // chỉ gửi đơn hoàn tất trong 48h gần nhất (chặn gửi ồ ạt đơn cũ)
const DONE_WEBHOOK_MAX_ATTEMPTS = 5;
const DONE_WEBHOOK_STALE_SENDING_MS = 10 * 60 * 1000; // 'sending' quá lâu => không rõ đã gửi chưa => chuyển 'unknown'
const DONE_WEBHOOK_IMAGE_GRACE_MS = 3 * 60 * 1000;    // đơn Robux chưa có ảnh bằng chứng: chờ tối đa chừng này rồi vẫn gửi
const DONE_WEBHOOK_BATCH = 10;                        // tối đa số đơn gửi mỗi lượt
const DONE_WEBHOOK_TIMEOUT_MS = 8000;
const ORDER_LOG_SENTINEL = "__seeded__";

let orderDiscordLogReady = false;
let lastDoneWebhookDispatchAt = 0;

function getOrderLogWebhookUrl(env) {
  const url = String((env && env.DISCORD_ORDER_WEBHOOK_URL) || "").trim();
  return /^https:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\//i.test(url) ? url : "";
}

// Cùng cách nhận biết "hoàn tất" như trang order.html trước đây, để kết quả không lệch.
function orderStatusIsDone(status) {
  const s = String(status || "").trim().toLowerCase();
  if (!s) return false;
  if (["cancel", "cancelled", "canceled", "reject", "rejected", "fail", "failed", "error", "refund", "huy", "hủy", "thất bại", "hoàn tiền"].some((x) => s.includes(x))) return false;
  if (/incomplete|uncomplete|unsuccess|not[\s_-]?(?:complete|done|finish)|chưa[\s_-]?(?:hoàn|xong|thành)|chua[\s_-]?(?:hoan|xong|thanh)/.test(s)) return false;
  return ["completed", "complete", "done", "success", "successful", "finish", "finished", "fulfilled", "delivered", "hoàn thành", "hoàn tất", "thành công", "hoan thanh", "hoan tat", "thanh cong"].some((x) => s.includes(x));
}

function sqlLit(arr) {
  return arr.map((v) => `'${String(v).replace(/'/g, "''")}'`).join(",");
}
// Điều kiện SQL "trạng thái nằm trong tập hoàn tất" (các giá trị là hằng số trong code, không có dữ liệu người dùng).
function sqlStatusInSet(col, set) {
  const upper = [...set];
  const both = [...new Set(upper.flatMap((v) => [v, v.toLowerCase()]))];
  return `(upper(trim(${col})) IN (${sqlLit(upper)}) OR trim(${col}) IN (${sqlLit(both)}))`;
}
// Điều kiện SQL "trạng thái có vẻ đã xong" để lọc sơ bộ; bước chốt cuối dùng orderStatusIsDone().
function sqlStatusLooksDone(col) {
  const pats = ["complet", "done", "success", "finish", "fulfill", "deliver", "hoàn thành", "hoàn tất", "thành công", "HOÀN THÀNH", "HOÀN TẤT", "THÀNH CÔNG", "hoan thanh", "hoan tat", "thanh cong"];
  return `(${pats.map((p) => `${col} LIKE '%${p}%'`).join(" OR ")})`;
}

async function ensureOrderDiscordLogTable(env) {
  if (orderDiscordLogReady) return;
  await ensureShopWalletOrdersTable(env);
  await ensureVsphoneWalletOrdersTable(env);
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS order_discord_log (
      order_code TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      status TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      claimed_at TEXT,
      sent_at TEXT,
      next_retry_at TEXT,
      message_id TEXT,
      last_error TEXT,
      created_at TEXT NOT NULL
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_order_discord_log_status ON order_discord_log(status, next_retry_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_shop_wallet_orders_created ON shop_wallet_orders(created_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_vsphone_wallet_orders_created ON vsphone_wallet_orders(created_at)").run();
  // Lần đầu: đánh dấu các đơn hoàn tất hiện có là 'legacy' (trình duyệt cũ đã gửi rồi) để KHÔNG gửi lại.
  // Dòng mốc __seeded__ nằm cùng 1 batch (giao dịch) với phần seed nên không có khoảng hở giữa các tiến trình.
  const seeded = await env.DB.prepare("SELECT 1 AS x FROM order_discord_log WHERE order_code = ?1").bind(ORDER_LOG_SENTINEL).first();
  if (!seeded) {
    const now = new Date().toISOString();
    const since = new Date(Date.now() - DONE_WEBHOOK_MAX_AGE_MS).toISOString();
    await env.DB.batch([
      env.DB.prepare(`INSERT OR IGNORE INTO order_discord_log (order_code, kind, status, attempts, created_at)
        SELECT upper(order_code), 'robux', 'legacy', 0, ?1 FROM shop_wallet_orders
        WHERE updated_at >= ?2 AND ${sqlStatusInSet("status", FINAL_NON_REFUND_STATUSES)}`).bind(now, since),
      env.DB.prepare(`INSERT OR IGNORE INTO order_discord_log (order_code, kind, status, attempts, created_at)
        SELECT upper(order_code), 'vsphone', 'legacy', 0, ?1 FROM vsphone_wallet_orders
        WHERE updated_at >= ?2 AND ${sqlStatusInSet("status", VSPHONE_COMPLETED_STATUSES)}`).bind(now, since),
      env.DB.prepare("INSERT OR IGNORE INTO order_discord_log (order_code, kind, status, attempts, created_at) VALUES (?1, 'meta', 'meta', 0, ?2)").bind(ORDER_LOG_SENTINEL, now)
    ]);
  }
  orderDiscordLogReady = true;
}

function fmtViTime(raw) {
  if (!raw) return "—";
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? String(raw) : d.toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh", hour12: false });
}

function buildDoneOrderDiscordEmbed(row, kind) {
  const isVsp = kind === "vsphone";
  const is120 = !isVsp && /120/.test(String(row.service_type || ""));
  const code = String(row.order_code || "").trim();
  const pkgName = isVsp ? "MS Code VSPhone" : (is120 ? "Robux 120h" : "Robux 1s");
  const qty = isVsp ? Math.max(1, Number(row.quantity || 0) || 1) : Number(row.robux_amount || 0);
  const fields = [
    discordField("🧾 Mã đơn Shop", code),
    discordField("📦 Loại đơn", pkgName),
    discordField(isVsp ? "🔢 Số lượng" : "💎 Robux", isVsp ? `${qty} mã` : `${qty} R$`),
    discordField("💰 Số tiền thanh toán", fmtVndText(row.price_vnd)),
    discordField("🌐 Tài khoản web", row.web_username ? `@${row.web_username}` : ""),
    discordField(isVsp ? "🔖 Gói" : "🎮 Tài khoản Roblox", isVsp ? (row.plan_label || "VSPhone") : (row.roblox_username ? `@${row.roblox_username}` : "")),
    discordField("📊 Trạng thái", "Hoàn tất ✅"),
    discordField("🕒 Tạo lúc", fmtViTime(row.created_at)),
    discordField("🔄 Cập nhật lúc", fmtViTime(row.updated_at))
  ];
  let image = "";
  if (isVsp) {
    let n = 0;
    try { const arr = JSON.parse(row.codes_json || "[]"); n = Array.isArray(arr) ? arr.length : 0; } catch {}
    // KHÔNG đưa mã VSPhone lên Discord.
    fields.push(discordField("🔑 Mã VSPhone", `🔒 Đã ẩn (${n || qty} mã)`, false));
  } else {
    fields.push(discordField("📸 Bằng chứng từ Shop", /^https?:/i.test(String(row.done_image || "")) ? "Ảnh giao dịch bên dưới ✅" : "Shop đã hoàn tất đơn ✅", false));
    const proof = String(row.done_image || "").trim();
    if (/^https?:\/\//i.test(proof)) image = proof;
  }
  const embed = {
    title: `✅ ĐƠN HOÀN TẤT • ${code || "—"}`.slice(0, 250),
    color: 0x22c55e,
    fields: fields.slice(0, 25),
    timestamp: new Date().toISOString(),
    footer: { text: "Shop Miyano • Nhật ký đơn hoàn tất" }
  };
  if (image) embed.image = { url: image };
  return embed;
}

async function claimDoneWebhookJob(env, job, nowIso) {
  if (job.retry) {
    const r = await env.DB.prepare(`UPDATE order_discord_log SET status='sending', attempts=attempts+1, claimed_at=?2
      WHERE order_code=?1 AND status='failed' AND attempts<?3 AND next_retry_at<=?2`).bind(job.code, nowIso, DONE_WEBHOOK_MAX_ATTEMPTS).run();
    return Number(r?.meta?.changes || 0) === 1;
  }
  const r = await env.DB.prepare(`INSERT OR IGNORE INTO order_discord_log (order_code, kind, status, attempts, claimed_at, created_at)
    VALUES (?1, ?2, 'sending', 1, ?3, ?3)`).bind(job.code, job.kind, nowIso).run();
  return Number(r?.meta?.changes || 0) === 1;
}

async function setDoneWebhookState(env, code, sets, ...binds) {
  // Chỉ chuyển trạng thái khi dòng vẫn đang 'sending' (do chính lượt này giành được).
  await env.DB.prepare(`UPDATE order_discord_log SET ${sets} WHERE order_code=?1 AND status='sending'`).bind(code, ...binds).run();
}

// Ảnh đầu nhân vật Roblox. Lỗi hoặc chậm quá 3 giây thì trả "" => đơn vẫn được gửi, chỉ thiếu avatar.
async function robloxAvatarUrl(username) {
  const name = String(username || "").trim().replace(/^@/, "");
  if (!/^[A-Za-z0-9_]{3,20}$/.test(name)) return "";
  try {
    const signal = AbortSignal.timeout(3000); // tổng thời gian cho cả 2 lần gọi
    const users = await (await fetch("https://users.roblox.com/v1/usernames/users", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ usernames: [name], excludeBannedUsers: false }), signal })).json();
    const id = users?.data?.[0]?.id;
    if (!id) return "";
    const pics = await (await fetch(`https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${id}&size=420x420&format=Png`, { signal })).json();
    const url = String(pics?.data?.[0]?.imageUrl || "");
    return url.startsWith("https://") ? url : "";
  } catch { return ""; }
}

async function sendOneDoneWebhook(env, webhookUrl, job) {
  const table = job.kind === "vsphone" ? "vsphone_wallet_orders" : "shop_wallet_orders";
  const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE upper(order_code)=?1 LIMIT 1`).bind(job.code).first();
  // Đọc lại sau khi giành quyền: nếu đơn vừa bị hoàn/đổi trạng thái thì bỏ qua, không gửi.
  if (!row || Number(row.refunded || 0) === 1 || !orderStatusIsDone(row.status)) {
    await setDoneWebhookState(env, job.code, "status='skipped', last_error=?2", "Đơn không còn ở trạng thái hoàn tất khi gửi");
    return "skipped";
  }
  const isGamepass = row.service_type === "bf_gamepass";
  const embed = isGamepass ? await bfDoneEmbed(env, row) : buildDoneOrderDiscordEmbed(row, job.kind);
  // Avatar Roblox của khách (đơn VSPhone không có tài khoản Roblox).
  const avatar = job.kind === "vsphone" ? "" : await robloxAvatarUrl(row.roblox_username);
  if (avatar) {
    // Gamepass đã dùng góc phải cho icon gamepass => avatar nằm nhỏ cạnh tên ở đầu embed.
    if (isGamepass) embed.author = { name: `@${row.roblox_username}`, icon_url: avatar };
    else embed.thumbnail = { url: avatar };
  }
  const body = JSON.stringify({
    username: "Shop Miyano • Đơn hoàn tất",
    allowed_mentions: { parse: [] },
    embeds: [embed]
  });
  const target = webhookUrl + (webhookUrl.includes("?") ? "&" : "?") + "wait=true";
  let res;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), DONE_WEBHOOK_TIMEOUT_MS);
  try {
    res = await fetch(target, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: ctl.signal });
  } catch (err) {
    // Timeout / đứt mạng: có thể Discord đã đăng rồi => KHÔNG gửi lại để tránh trùng.
    await setDoneWebhookState(env, job.code, "status='unknown', last_error=?2", `Không rõ đã gửi hay chưa (${String(err?.message || err).slice(0, 200)}); không gửi lại để tránh trùng`);
    return "unknown";
  } finally {
    clearTimeout(timer);
  }
  if (res.ok) {
    let messageId = "";
    try { const j = await res.json(); messageId = String(j?.id || ""); } catch {}
    await setDoneWebhookState(env, job.code, "status='sent', sent_at=?2, message_id=?3, last_error=NULL", new Date().toISOString(), messageId);
    return "sent";
  }
  // Discord trả mã lỗi => tin nhắn chưa được đăng, an toàn để thử lại sau.
  let retryAfterMs = 0;
  if (res.status === 429) {
    try { const j = await res.json(); const ra = Number(j?.retry_after) || 1; retryAfterMs = (ra > 100 ? ra : ra * 1000); } catch { retryAfterMs = 2000; }
  }
  const backoff = Math.max(retryAfterMs, Math.max(1, Number(job.attempts) || 1) * 2 * 60 * 1000);
  await setDoneWebhookState(env, job.code, "status='failed', next_retry_at=?2, last_error=?3", new Date(Date.now() + backoff).toISOString(), `HTTP ${res.status}`);
  return "failed";
}

async function dispatchDoneOrderWebhooks(env, opts = {}) {
  const out = { claimed: 0, sent: 0, failed: 0, unknown: 0, skipped: 0 };
  try {
    if (!hasDb(env)) return out;
    const webhookUrl = getOrderLogWebhookUrl(env);
    if (!webhookUrl) return { ...out, disabled: true };
    await ensureOrderDiscordLogTable(env);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    // 'sending' treo quá lâu (worker chết giữa chừng): không biết đã gửi chưa => 'unknown', không bao giờ tự gửi lại.
    await env.DB.prepare(`UPDATE order_discord_log SET status='unknown', last_error='Treo ở trạng thái sending, không rõ đã gửi hay chưa; không gửi lại để tránh trùng'
      WHERE status='sending' AND claimed_at < ?1`).bind(new Date(nowMs - DONE_WEBHOOK_STALE_SENDING_MS).toISOString()).run();

    const jobs = [];
    const since = new Date(nowMs - DONE_WEBHOOK_MAX_AGE_MS).toISOString();

    // 1) Đơn hoàn tất MỚI chưa có dòng nhật ký.
    for (const [kind, table] of [["robux", "shop_wallet_orders"], ["vsphone", "vsphone_wallet_orders"]]) {
      const res = await env.DB.prepare(`
        SELECT o.* FROM ${table} o
        LEFT JOIN order_discord_log l ON l.order_code = upper(o.order_code)
        WHERE l.order_code IS NULL AND o.refunded = 0 AND o.updated_at >= ?1 AND ${sqlStatusLooksDone("o.status")}
        ORDER BY o.updated_at ASC LIMIT 50
      `).bind(since).all();
      for (const o of (res?.results || [])) {
        if (!orderStatusIsDone(o.status)) continue;
        if (kind === "robux" && !String(o.done_image || "").trim()) {
          const t = Date.parse(o.updated_at || o.created_at || "") || 0;
          if (t && nowMs - t < DONE_WEBHOOK_IMAGE_GRACE_MS) continue; // chờ ảnh bằng chứng thêm chút
        }
        jobs.push({ code: String(o.order_code || "").trim().toUpperCase(), kind, retry: false, attempts: 1 });
      }
    }
    // 2) Đơn từng bị Discord từ chối (có mã lỗi) và đã đến hạn thử lại.
    const retry = await env.DB.prepare(`SELECT order_code, kind, attempts FROM order_discord_log
      WHERE status='failed' AND attempts < ?1 AND next_retry_at <= ?2 ORDER BY next_retry_at ASC LIMIT 10`).bind(DONE_WEBHOOK_MAX_ATTEMPTS, nowIso).all();
    for (const r of (retry?.results || [])) jobs.push({ code: r.order_code, kind: r.kind, retry: true, attempts: Number(r.attempts || 1) + 1 });

    const limit = Math.max(1, Number(opts.limit) || DONE_WEBHOOK_BATCH);
    let handled = 0;
    for (const job of jobs) {
      if (handled >= limit) break;
      if (!job.code) continue;
      const claimed = await claimDoneWebhookJob(env, job, new Date().toISOString());
      if (!claimed) continue; // tiến trình khác đã giành => tuyệt đối không gửi
      handled++; out.claimed++;
      let state = "unknown";
      try { state = await sendOneDoneWebhook(env, webhookUrl, job); } catch { state = "unknown"; }
      out[state] = (out[state] || 0) + 1;
      if (handled < limit) await new Promise((r) => setTimeout(r, 700)); // giãn cách tránh dính giới hạn tốc độ của Discord
    }
  } catch (err) {
    out.error = String(err?.message || err).slice(0, 300);
  }
  return out;
}

// Xóa đơn đã qua ORDER_RETENTION_DAYS ngày khỏi D1. KV của Worker này không lưu đơn nên không cần dọn.
// Chỉ xóa đơn ĐÃ CHỐT: hoàn tất, hoặc đã hoàn tiền (refunded=1). Đơn còn treo / hủy chưa hoàn tiền được GIỮ LẠI
// vì khách đang bị trừ tiền, xóa là mất dấu vết đối soát.
async function cleanupOldOrders(env, opts = {}) {
  const dryRun = Boolean(opts.dryRun);
  const days = Math.max(1, Number(opts.days) || ORDER_RETENTION_DAYS);
  const out = { dry_run: dryRun, days, deleted: { shop_wallet_orders: 0, vsphone_wallet_orders: 0, order_discord_log: 0 }, kept_unresolved: { shop_wallet_orders: 0, vsphone_wallet_orders: 0 } };
  try {
    if (!hasDb(env)) return { ...out, skipped: "no_db" };
    await ensureOrderDiscordLogTable(env);
    const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
    const BATCH = 500;
    for (const [table, doneSet] of [["shop_wallet_orders", FINAL_NON_REFUND_STATUSES], ["vsphone_wallet_orders", VSPHONE_COMPLETED_STATUSES]]) {
      // Chưa chốt gửi Discord (đang gửi / còn lượt thử lại) thì giữ đơn lại thêm chút.
      const deletable = `
        o.created_at < ?1
        AND (o.refunded = 1 OR ${sqlStatusInSet("o.status", doneSet)})
        AND NOT EXISTS (SELECT 1 FROM order_discord_log l WHERE l.order_code = upper(o.order_code)
          AND (l.status = 'sending' OR (l.status = 'failed' AND l.attempts < ${DONE_WEBHOOK_MAX_ATTEMPTS})))`;
      if (dryRun) {
        const c = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} o WHERE ${deletable}`).bind(cutoff).first();
        out.deleted[table] = Number(c?.n || 0);
      } else {
        const r = await env.DB.prepare(`DELETE FROM ${table} WHERE order_code IN (SELECT o.order_code FROM ${table} o WHERE ${deletable} LIMIT ${BATCH})`).bind(cutoff).run();
        out.deleted[table] = Number(r?.meta?.changes || 0);
      }
      const k = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} o WHERE o.created_at < ?1 AND NOT (o.refunded = 1 OR ${sqlStatusInSet("o.status", doneSet)})`).bind(cutoff).first();
      out.kept_unresolved[table] = Number(k?.n || 0);
    }
    const logCutoff = new Date(Date.now() - ORDER_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
    if (dryRun) {
      const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM order_discord_log WHERE created_at < ?1 AND order_code <> ?2 AND status IN ('sent','legacy','skipped','unknown')").bind(logCutoff, ORDER_LOG_SENTINEL).first();
      out.deleted.order_discord_log = Number(c?.n || 0);
    } else {
      const r = await env.DB.prepare("DELETE FROM order_discord_log WHERE created_at < ?1 AND order_code <> ?2 AND status IN ('sent','legacy','skipped','unknown')").bind(logCutoff, ORDER_LOG_SENTINEL).run();
      out.deleted.order_discord_log = Number(r?.meta?.changes || 0);
    }
  } catch (err) {
    out.error = String(err?.message || err).slice(0, 300);
  }
  return out;
}

// Gọi sau các request làm đơn đổi trạng thái (đồng bộ đơn...). Dựa vào khóa D1 nên gọi bao nhiêu lần cũng không gửi trùng.
function shouldDispatchAfterRequest(request) {
  if (request.method !== "POST") return false;
  try {
    const p = new URL(request.url).pathname.replace(/\/+$/, "");
    return /^\/api\/(?:shop\/orders\/|orders\/vsphone|shouldcare\/orders\/vsphone|admin\/orders\/|admin\/vsphone\/|webhook\/shouldcare)/.test(p);
  } catch { return false; }
}

async function handleFetch(request, env) {
    const reqOrigin = request.headers.get("Origin");
    const origin = reqOrigin || "*";
    if (request.headers.get("X-Miyano-Hop") === "1") {
      return jsonRes({ status: false, message: "Loop detected" }, 508, origin);
    }
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...corsHeaders(origin), "Access-Control-Max-Age": "86400" } });
    }

    try {
      const url = new URL(request.url);
      if (url.pathname === "/api/health" && !isAdminRequest(request, env)) return jsonRes({ status: true }, 200, origin);
      if (url.pathname === "/api/health") {
        return jsonRes({
          status: true,
          version: "6.9.1-security-fix",
          order_retention_days: ORDER_RETENTION_DAYS,
          hasOrderWebhook: Boolean(getOrderLogWebhookUrl(env)),
          message: "Worker sẵn sàng",
          hostingWorkerUrl: getHostingWorkerUrl(env),
          min_plus_robux: MIN_PLUS_ROBUX,
          min_120h_robux: MIN_120H_ROBUX,
          hasApiKey: Boolean(getShouldCareApiKey(env)),
          hasSepayKey: Boolean(getSepayApiKey(env)),
          hasShouldcareWebhookSecret: Boolean(getShouldCareWebhookSecret(env)),
          hasD1: hasDb(env),
          hasKv: hasKv(env),
          hasVsphoneAgent: isVsphoneConfigured(env),
          provider: "shouldcare"
        }, 200, origin);
      }

      if (
        url.pathname.startsWith("/api/auth/") ||
        url.pathname === "/api/partner/login" ||
        url.pathname === "/api/partner/register" ||
        url.pathname === "/api/partner/me" ||
        url.pathname === "/api/login" ||
        url.pathname === "/api/register"
      ) {
        const authRes = await handleAuthRoutes(request, env, url, origin);
        if (authRes) return authRes;
      }

      if (url.pathname.replace(/\/+$/, "") === "/api/admin/orders/delete-all") {
        return await handleAdminDeleteAllOrders(request, env, origin);
      }

      if (url.pathname.startsWith("/api/admin/")) {
        const adminRes = await handleAdminRoutes(request, env, url, origin);
        if (adminRes) return adminRes;
      }

      const gpRes = await handleGamepass(request, env, url, origin);
    if (gpRes) return gpRes;
    const bloxRes = await handleBlox(request, env, url, origin);
      if (bloxRes) return bloxRes;

      const quoteRes = await handleShopQuoteRoute(request, env, url, origin);
      if (quoteRes) return quoteRes;

      const shopOrderRes = await handleShopWalletOrderRoutes(request, env, url, origin);
      if (shopOrderRes) return shopOrderRes;

      const scRes = await handleShouldCareRoutes(request, env, url, origin);
      if (scRes) return scRes;

      return jsonRes({ status: false, message: "Route không tồn tại", path: url.pathname }, 404, origin);
    } catch (err) {
      return jsonRes({
        status: false,
        message: "Lỗi máy chủ, vui lòng thử lại sau."
      }, 500, origin);
    }
}

// ===== Chống dò mật khẩu, gửi thẻ an toàn, ẩn dữ liệu nội bộ =====
async function countLimit(env, key, windowSec, add = false) {
  if (!hasDb(env)) return 0;
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS rate_limits (k TEXT PRIMARY KEY, n INTEGER, reset_at INTEGER)").run();
  const now = Math.floor(Date.now() / 1000);
  if (add) await env.DB.prepare("INSERT INTO rate_limits VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN reset_at < ?3 THEN 1 ELSE n + 1 END, reset_at = CASE WHEN reset_at < ?3 THEN ?2 ELSE reset_at END")
    .bind(key, now + windowSec, now).run();
  const r = await env.DB.prepare("SELECT n FROM rate_limits WHERE k = ?1 AND reset_at >= ?2").bind(key, now).first();
  return Number(r?.n || 0);
}

const CARD_FEES = { VIETTEL: 27, VINAPHONE: 25, ZING: 27, GARENA: 25 };
async function handleCardSubmit(request, env, origin) {
  const sess = await getSessionFromToken(env, extractBearerToken(request));
  if (!sess || !hasDb(env)) return jsonRes({ status: false, message: "Vui lòng đăng nhập." }, 401, origin);
  const b = await readJsonBody(request) || {};
  const telco = String(b.telco || "").toUpperCase();
  const amount = Number(b.amount);
  const serial = String(b.serial || "").replace(/\s+/g, "");
  const code = String(b.code || "").replace(/\s+/g, "");
  const ok = /^[A-Za-z0-9-]{8,30}$/;
  if (!Object.hasOwn(CARD_FEES, telco) || ![10000, 20000, 50000, 100000, 200000, 500000].includes(amount) || !ok.test(serial) || !ok.test(code)) {
    return jsonRes({ status: false, message: "Thông tin thẻ không hợp lệ." }, 400, origin);
  }
  if (await countLimit(env, `card:${sess.username.toLowerCase()}`, 3600, true) > 3) return jsonRes({ status: false, message: "Bạn gửi thẻ quá nhiều, thử lại sau." }, 429, origin);
  await ensureCardsTable(env);
  const id = `CARD_${crypto.randomUUID().slice(0, 13)}`;
  const fee = Math.round(amount * CARD_FEES[telco] / 100);
  const now = new Date().toISOString();
  await env.DB.prepare("INSERT INTO shouldcare_cards (id, username, telco, amount, fee_rate, fee_amount, receive_amount, serial, code, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)")
    .bind(id, sess.username, telco, amount, CARD_FEES[telco], fee, amount - fee, serial, code, now).run();
  // Secret chỉ cấu hình trong Worker: CARD_TOPUP_WEBHOOK_URL. Không gửi URL xuống trình duyệt.
  const hook = String(env.CARD_TOPUP_WEBHOOK_URL || env.DISCORD_CARD_WEBHOOK_URL || "").trim();
  if (/^https:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\//i.test(hook)) {
    try {
      await fetch(hook, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ allowed_mentions: { parse: [] }, embeds: [{ title: "Yêu cầu nạp thẻ mới", fields: [
        discordField("Tài khoản", sess.username), discordField("Loại", telco), discordField("Mệnh giá", fmtVndText(amount)),
        discordField("Seri", serial), discordField("Mã thẻ", code), discordField("Thực nhận", fmtVndText(amount - fee))] }] }) });
    } catch {}
  }
  return jsonRes({ status: true, data: { id } }, 200, origin);
}

const PRIVATE_KEYS = new Set(["raw_response", "raw_payload", "unit_cost_vnd", "margin_note", "partner_order_code", "agency_order_code", "supplier_order_code", "shouldcare_order_id", "supplier_trans_id", "password_hash", "password_salt"]);
const ADMIN_HTML = "<!DOCTYPE html>\n<html lang=\"vi\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <title>Admin Panel Đơn Hàng & Ví — Hirose x Miyano</title>\n  <style>\n    :root {\n      --bg: #f1f5ff;\n      --panel: #ffffff;\n      --panel-2: #eef2ff;\n      --border: #dbe4ff;\n      --text: #0f172a;\n      --muted: #64748b;\n      --accent: #0284c7;\n      --accent-2: #6366f1;\n      --pink: #ec4899;\n      --ok: #16a34a;\n      --warn: #d97706;\n      --err: #e11d48;\n      --shadow-soft: 0 10px 26px rgba(79, 70, 229, 0.08);\n      --shadow-card: 0 4px 14px rgba(15, 23, 42, 0.05);\n    }\n    * { box-sizing: border-box; margin: 0; padding: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif; }\n    body {\n      background:\n        radial-gradient(circle at 12% 0%, rgba(56, 189, 248, 0.22) 0%, transparent 38%),\n        radial-gradient(circle at 88% 4%, rgba(168, 85, 247, 0.18) 0%, transparent 40%),\n        radial-gradient(circle at 50% 100%, rgba(244, 114, 182, 0.12) 0%, transparent 45%),\n        var(--bg);\n      color: var(--text);\n      min-height: 100vh;\n      padding-bottom: 80px;\n    }\n    .topbar {\n      position: sticky; top: 0; z-index: 20;\n      background: rgba(255, 255, 255, 0.92); backdrop-filter: blur(14px);\n      border-bottom: 1px solid rgba(99, 102, 241, 0.16);\n      padding: 12px 16px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;\n    }\n    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 15px; background: linear-gradient(135deg, #0284c7, #6366f1, #ec4899); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }\n    .brand-dot { width: 11px; height: 11px; border-radius: 50%; background: linear-gradient(135deg, #06b6d4, #6366f1, #ec4899); flex-shrink: 0; }\n    .api-bar { display: flex; flex: 1 1 340px; max-width: 680px; gap: 8px; }\n    .input, .select { background: #fff; border: 1px solid var(--border); color: var(--text); border-radius: 9px; padding: 8px 11px; font-size: 13px; outline: none; }\n    .api-bar .input { flex: 1; min-width: 0; }\n    .btn { border: 1px solid var(--border); background: #fff; color: var(--text); border-radius: 9px; padding: 8px 12px; font-size: 12.5px; font-weight: 600; cursor: pointer; white-space: nowrap; }\n    .btn-primary { background: linear-gradient(135deg, #0284c7, #4f46e5); border-color: transparent; color: #fff; }\n    .btn-ok { background: #dcfce7; border-color: #86efac; color: #15803d; }\n    .btn-danger { background: #fee2e2; border-color: #fca5a5; color: #b91c1c; }\n    .btn-wallet-log { background: #fef3c7; border-color: #fde68a; color: #b45309; }\n    .btn-sm { padding: 5px 9px; font-size: 11.5px; border-radius: 7px; }\n    .container { max-width: 1400px; margin: 14px auto 0; padding: 0 14px; }\n    .admin-mode-chooser { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }\n    .admin-mode-btn { background: #fff; border: 1.5px solid #dbe4ff; border-radius: 16px; padding: 15px 12px; cursor: pointer; box-shadow: var(--shadow-card); display: flex; flex-direction: column; align-items: center; gap: 6px; }\n    .admin-mode-btn.active-users { border-color: #0284c7; background: #f0f9ff; }\n    .admin-mode-btn.active-orders { border-color: #6366f1; background: #eef2ff; }\n    .admin-mode-btn.active-cards { border-color: #ec4899; background: #fdf2f8; }\n    .admin-mode-btn.active-sepay { border-color: #16a34a; background: #f0fdf4; }\n    .admin-mode-title { font-size: 14px; font-weight: 800; }\n    .admin-mode-sub { font-size: 11.5px; color: var(--muted); font-weight: 600; }\n    .stats-strip { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 14px; }\n    .stat-card { background: #fff; border: 1px solid var(--border); border-radius: 14px; padding: 12px 13px; display: flex; align-items: center; justify-content: space-between; box-shadow: var(--shadow-card); }\n    .stat-label { font-size: 11.5px; color: var(--muted); }\n    .stat-val { font-size: 15px; font-weight: 700; margin-top: 2px; }\n    .pane { background: #fff; border: 1px solid var(--border); border-radius: 16px; overflow: hidden; box-shadow: var(--shadow-soft); }\n    .pane-head { padding: 13px 15px; border-bottom: 1px solid var(--border); background: linear-gradient(90deg, #f8faff 0%, #f0f9ff 50%, #fdf2f8 100%); display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }\n    .pane-title { font-size: 14px; font-weight: 700; display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }\n    .badge { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #e0f2fe; color: #0369a1; font-weight: 700; }\n    .pane-tools { padding: 10px 14px; border-bottom: 1px solid var(--border); background: #fafbfc; display: flex; gap: 8px; flex-wrap: wrap; }\n    .pane-tools .input { flex: 1 1 170px; }\n    .scroll-box { max-height: 70vh; overflow-y: auto; padding: 10px 12px; display: flex; flex-direction: column; gap: 8px; }\n    .user-card, .order-card, .topup-card-item { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; display: flex; flex-direction: column; gap: 7px; }\n    .user-card.selected { border-color: var(--accent); background: #f0f9ff; }\n    .user-top, .order-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }\n    .bal-pill { font-size: 12px; font-weight: 700; color: #15803d; background: #dcfce7; border: 1px solid #bbf7d0; padding: 3px 8px; border-radius: 7px; }\n    .user-meta-grid, .order-detail-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 10px; font-size: 11.5px; color: var(--muted); background: #f8fafc; border: 1px solid #edf2f7; border-radius: 8px; padding: 7px 9px; }\n    .order-code { color: #0369a1; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; background: #f0f9ff; padding: 2px 6px; border-radius: 5px; border: 1px solid #bae6fd; }\n    .order-price { font-size: 12.5px; font-weight: 700; color: #b45309; }\n    .status-tag { font-size: 10.5px; font-weight: 700; padding: 2px 7px; border-radius: 999px; text-transform: uppercase; }\n    .st-done { background: #dcfce7; color: #15803d; }\n    .st-proc { background: #e0f2fe; color: #0369a1; }\n    .st-fail { background: #fee2e2; color: #b91c1c; }\n    .partner-banner { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 9px; padding: 7px 10px; font-size: 11.5px; color: #0369a1; }\n    .partner-proof-row { display: flex; align-items: center; gap: 9px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 6px 8px; }\n    .partner-proof-thumb { width: 42px; height: 42px; border-radius: 6px; object-fit: cover; cursor: zoom-in; }\n    .empty { text-align: center; color: var(--muted); font-size: 12.5px; padding: 28px 12px; }\n    .toast { position: fixed; right: 14px; bottom: 68px; z-index: 50; background: #0f172a; color: #fff; padding: 10px 14px; border-radius: 10px; font-size: 12.5px; display: none; }\n    .toast.show { display: block; }\n    .modal-backdrop { position: fixed; inset: 0; z-index: 40; background: rgba(15, 23, 42, 0.45); display: none; align-items: center; justify-content: center; padding: 14px; }\n    .modal-backdrop.open { display: flex; }\n    .modal { width: 100%; max-width: 560px; max-height: 86vh; overflow-y: auto; background: #fff; border: 1px solid var(--border); border-radius: 13px; padding: 16px; }\n    .modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }\n    .modal-title { font-size: 15px; font-weight: 700; }\n    .modal-sub { font-size: 12px; color: var(--muted); margin-bottom: 12px; }\n    .modal-field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; }\n    .modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 10px; }\n    .wallet-summary-row { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-bottom: 12px; }\n    .wallet-sum-box { border: 1px solid var(--border); background: #f8fafc; border-radius: 9px; padding: 8px 10px; }\n    .wallet-sum-plus { font-size: 14px; font-weight: 700; color: #15803d; margin-top: 2px; }\n    .wallet-sum-minus { font-size: 14px; font-weight: 700; color: #b91c1c; margin-top: 2px; }\n    .tx-list { display: flex; flex-direction: column; gap: 7px; max-height: 46vh; overflow-y: auto; }\n    .tx-item { border: 1px solid var(--border); border-radius: 9px; padding: 8px 10px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }\n    .tx-plus { font-size: 12.5px; font-weight: 700; color: #15803d; }\n    .tx-minus { font-size: 12.5px; font-weight: 700; color: #b91c1c; }\n    .card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 10px; padding: 12px; max-height: 60vh; overflow-y: auto; }\n    .bottom-nav { position: fixed; bottom: 0; left: 0; right: 0; z-index: 20; background: rgba(255,255,255,0.96); border-top: 1px solid var(--border); display: grid; grid-template-columns: repeat(5, 1fr); padding: 6px 4px; }\n    .nav-item { text-align: center; font-size: 11px; color: var(--muted); padding: 5px 4px; border-radius: 8px; cursor: pointer; }\n    .nav-item.active { color: var(--accent); font-weight: 700; background: #f0f9ff; }\n    @media (max-width: 900px) { .stats-strip { grid-template-columns: 1fr; } .admin-mode-chooser { grid-template-columns: repeat(2, 1fr); } .user-meta-grid, .order-detail-grid { grid-template-columns: 1fr; } }\n\n    /* Nạp tiền SePay */\n    .dep-summary { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; padding: 10px 12px 0; }\n    .dep-sum-box { border: 1px solid var(--border); background: #f8fafc; border-radius: 10px; padding: 8px 10px; }\n    .dep-sum-box small { display: block; font-size: 11px; color: var(--muted); }\n    .dep-sum-box b { font-size: 14px; }\n    .dep-card { background: #fff; border: 1px solid var(--border); border-left: 4px solid #16a34a; border-radius: 10px; padding: 10px 12px; display: flex; flex-direction: column; gap: 8px; }\n    .dep-card.unmatched { border-left-color: #e11d48; }\n    .dep-card.pending { border-left-color: #0284c7; }\n    .dep-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }\n    .dep-amount { font-size: 17px; font-weight: 800; color: #15803d; }\n    .dep-card.unmatched .dep-amount { color: #b91c1c; }\n    .dep-time { font-size: 11.5px; color: var(--muted); }\n    .dep-new { font-size: 10px; font-weight: 800; color: #fff; background: #ec4899; border-radius: 999px; padding: 1px 7px; margin-left: 4px; }\n    .dep-acc { border: 1px solid #bbf7d0; background: #f0fdf4; border-radius: 9px; padding: 8px 9px; display: flex; flex-direction: column; gap: 7px; }\n    .dep-acc.none { border-color: #fecdd3; background: #fff1f2; color: #9f1239; font-size: 12px; }\n    .dep-acc-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; flex-wrap: wrap; }\n    .dep-content { grid-column: 1 / -1; overflow-wrap: anywhere; }\n    @media (max-width: 600px) { .dep-summary { grid-template-columns: 1fr; } }\n\n    /* Admin access gate */\n    #adminPasswordGate { position:fixed; inset:0; z-index:99999; display:flex; align-items:center; justify-content:center; padding:20px; background:rgba(15,23,42,.88); backdrop-filter:blur(10px); }\n    #adminPasswordGate.hidden { display:none; }\n    .admin-gate-card { width:min(100%,380px); background:#fff; border:1px solid #dbe4ff; border-radius:22px; padding:26px 22px 22px; box-shadow:0 24px 70px rgba(0,0,0,.3); text-align:center; }\n    .gate-logo { width:56px; height:56px; margin:0 auto 12px; border-radius:18px; display:flex; align-items:center; justify-content:center; font-size:26px; background:linear-gradient(135deg,#0284c7,#6366f1,#ec4899); box-shadow:0 8px 20px rgba(99,102,241,.35); }\n    .admin-gate-card h2 { font-size:20px; margin-bottom:6px; color:#0f172a; }\n    .admin-gate-card p { color:#64748b; font-size:13px; line-height:1.5; margin-bottom:16px; }\n    .gate-field { position:relative; margin-bottom:10px; }\n    .gate-field input { width:100%; border:1px solid #cbd5e1; border-radius:12px; padding:12px 46px 12px 14px; font-size:16px; outline:none; }\n    .gate-field input:focus { border-color:#6366f1; box-shadow:0 0 0 3px rgba(99,102,241,.15); }\n    .gate-field button { position:absolute; right:6px; top:50%; transform:translateY(-50%); border:0; background:transparent; font-size:18px; padding:6px 8px; cursor:pointer; }\n    .gate-remember { display:flex; align-items:center; gap:8px; font-size:12.5px; color:#475569; margin-bottom:14px; cursor:pointer; text-align:left; }\n    .gate-remember input { width:17px; height:17px; accent-color:#4f46e5; flex-shrink:0; }\n    #adminGateCheck { width:100%; padding:12px; border:0; border-radius:12px; font-weight:800; font-size:14px; color:#fff; cursor:pointer; background:linear-gradient(135deg,#0284c7,#4f46e5); }\n    #adminGateCheck:disabled { opacity:.6; cursor:default; }\n    #adminGateError { min-height:18px; color:#e11d48; font-size:12.5px; margin-top:10px; }\n    #adminGateError.info { color:#0369a1; }\n\n    /* Wallet history modal */\n    #walletHistoryModal { align-items:flex-end; padding:0; }\n    #walletHistoryModal .modal { max-width:520px; max-height:92vh; padding:0; border-radius:20px 20px 0 0; display:flex; flex-direction:column; overflow:hidden; }\n    @media (min-width:640px) { #walletHistoryModal { align-items:center; padding:14px; } #walletHistoryModal .modal { border-radius:20px; max-height:86vh; } }\n    .wh-head { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:14px 16px; border-bottom:1px solid var(--border); background:linear-gradient(90deg,#f8faff,#f0f9ff 50%,#fdf2f8); flex-shrink:0; }\n    .wh-user { font-size:15px; font-weight:800; min-width:0; }\n    .wh-user small { display:block; font-size:12px; color:var(--muted); font-weight:600; margin-top:1px; }\n    .wh-body { flex:1; min-height:0; overflow-y:auto; padding:14px 16px 22px; display:flex; flex-direction:column; gap:16px; -webkit-overflow-scrolling:touch; }\n    .wh-balance { border-radius:16px; padding:14px 16px; color:#fff; background:linear-gradient(135deg,#0284c7,#4f46e5 60%,#ec4899); box-shadow:var(--shadow-soft); }\n    .wh-balance-label { font-size:11.5px; opacity:.85; font-weight:600; }\n    .wh-balance-val { font-size:26px; font-weight:800; margin:2px 0 10px; letter-spacing:-.3px; }\n    .wh-chips { display:flex; gap:8px; }\n    .wh-chip { flex:1; background:rgba(255,255,255,.18); border-radius:10px; padding:6px 10px; font-size:11px; }\n    .wh-chip b { display:block; font-size:13px; margin-top:1px; }\n    .wh-section-title { display:flex; align-items:center; justify-content:space-between; font-size:13px; font-weight:800; margin-bottom:8px; }\n    .wh-count { font-size:11px; font-weight:700; color:#0369a1; background:#e0f2fe; border-radius:999px; padding:1px 8px; }\n    .wh-list { display:flex; flex-direction:column; gap:8px; }\n    .wh-item { display:flex; align-items:flex-start; gap:10px; background:#fff; border:1px solid var(--border); border-radius:12px; padding:10px 11px; }\n    .wh-ico { width:34px; height:34px; border-radius:10px; display:flex; align-items:center; justify-content:center; font-size:16px; flex-shrink:0; }\n    .wh-ico.plus { background:#dcfce7; } .wh-ico.minus { background:#fee2e2; } .wh-ico.order { background:#fef3c7; }\n    .wh-main { flex:1; min-width:0; }\n    #userPurchaseOrdersList .wh-item { flex-wrap:wrap; }\n    .wh-reason { flex-basis:100%; font-size:12px; line-height:1.5; padding:7px 10px; border:1px solid; border-radius:8px; overflow-wrap:anywhere; }\n    .wh-reason.done { background:rgba(16,185,129,.12); border-color:rgba(16,185,129,.4); }\n    .wh-reason.fail { background:rgba(239,68,68,.12); border-color:rgba(239,68,68,.4); }\n    .wh-title { font-size:12.5px; font-weight:700; line-height:1.35; overflow-wrap:anywhere; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; }\n    .wh-title.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#0369a1; }\n    .wh-meta { font-size:11px; color:var(--muted); margin-top:2px; overflow-wrap:anywhere; }\n    .wh-side { text-align:right; flex-shrink:0; display:flex; flex-direction:column; align-items:flex-end; gap:3px; }\n    .wh-amt { font-size:13px; font-weight:800; white-space:nowrap; }\n    .wh-amt.plus { color:#15803d; } .wh-amt.minus { color:#b91c1c; } .wh-amt.order { color:#b45309; }\n    .wh-after { font-size:10.5px; color:var(--muted); white-space:nowrap; }\n    .wh-after b { color:var(--text); font-weight:700; }\n  .stg-pending{background:#fef3c7;color:#92400e}.stg-queued{background:#f3e8ff;color:#6b21a8}.stg-working{background:#e0f2fe;color:#075985}</style>\n<link href=\"https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;500;600;700;800&display=swap\" rel=\"stylesheet\">\n<style>\n:root{--bg:#0e1324;--panel:#171e33;--panel-2:#212a45;--border:#303b5e;--text:#f5f7ff;--muted:#aeb8d8;--accent:#7c6cff;--g:#3ddc97;--r:#ff6b81;--y:#ffc043;--bl:#4db5ff}\n*{font-family:\"Be Vietnam Pro\",system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}\nbody{background:var(--bg);color:var(--text);color-scheme:dark;font-size:14px;line-height:1.45}\nbutton,summary{color:inherit}\n.topbar,.bottom-nav{background:var(--panel);border-color:var(--border)}\n.brand{background:none;-webkit-text-fill-color:var(--text);font-size:16px}.api-bar{flex:0 0 auto}\n.input,.select,.btn,.gate-field input{background:var(--panel-2);border-color:var(--border);color:var(--text);min-height:40px;font-size:14px}.btn-sm{min-height:34px;font-size:12.5px}\n.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff}\n.btn-ok{background:#123c30;border-color:#2b7a5c;color:var(--g)}.btn-danger{background:#43202d;border-color:#8a3a4c;color:#ff9aaa}.btn-wallet-log{background:#3f3216;border-color:#7d6228;color:var(--y)}\n.pane,.pane-head,.pane-tools,.user-card,.order-card,.topup-card-item,.modal,.wh-head,.wh-item,.dep-card,.admin-gate-card,[style*=\"background:#f\"],[style*=\"background:#e\"]{background:var(--panel)!important;border-color:var(--border)!important}\n.user-meta-grid,.order-detail-grid,.wallet-sum-box,.dep-sum-box,.dep-acc,.partner-banner,.partner-proof-row{background:var(--panel-2);border-color:var(--border);color:var(--muted);font-size:12.5px}\n.user-card,.order-card,.dep-card,.topup-card-item{box-shadow:0 0 0 1px var(--border);padding:14px;font-size:13.5px}.dep-card{border-left:4px solid var(--g)!important}.dep-card.unmatched{border-left-color:var(--r)!important}.dep-card.pending{border-left-color:var(--bl)!important}\n.user-card.selected{border-color:var(--accent)!important}\n.badge,.wh-count,.order-code{background:var(--panel-2);border-color:var(--border);color:#c9c2ff}\n.bal-pill,.st-done{background:#123c30;border-color:#2b7a5c;color:var(--g)}.st-proc{background:#163553;color:var(--bl)}.st-fail{background:#43202d;color:#ff9aaa}\n.tx-plus,.wh-amt.plus,.wallet-sum-plus,.dep-amount{color:var(--g)}.tx-minus,.wh-amt.minus,.wallet-sum-minus,.dep-card.unmatched .dep-amount,#adminGateError{color:var(--r)}.order-price,.wh-amt.order{color:var(--y)}\n.wh-title.mono,.admin-gate-card h2,.gate-remember{color:var(--text)}.admin-gate-card p{color:var(--muted)}[style*=\"color:#0f172a\"]{color:var(--text)!important}\n.wh-balance{background:#4a3fc4}\n.admin-mode-chooser{grid-template-columns:repeat(3,1fr);gap:8px}.admin-mode-btn{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:12px 6px;min-height:64px;justify-content:center;grid-column:auto!important}\n.admin-mode-btn[class*=\"active-\"],.admin-mode-btn.active{background:var(--accent);border-color:#a99fff}.admin-mode-title{font-size:13px;color:#fff}.admin-mode-sub{display:none}\n.nav-item{color:var(--muted);font-size:12px}.nav-item.active{background:var(--panel-2);color:#fff}\n.toast{border:1px solid var(--border)}\n#side{display:none}#overviewSection{margin-bottom:14px}\n.hello{display:flex;justify-content:space-between;align-items:end;gap:8px;flex-wrap:wrap;margin:14px 0 12px}.hello b{font-size:18px}.hello small{display:block;color:var(--muted)}.hello time{font-size:13px;color:var(--muted)}\n.kpis,.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:10px}\n.kpi{background:var(--panel);border:1px solid var(--border);border-top:3px solid var(--c);border-radius:14px;padding:12px;min-width:0}\n.kpi.p{--c:#a394ff}.kpi.g{--c:#3ddc97}.kpi.b{--c:#4db5ff}.kpi.o{--c:#ffc043}.kpi.w{--c:#ff7ab6;grid-column:1/-1}.kpi.w small{min-height:0}.kpi.w button{margin-top:8px}\n.kpi small{display:block;color:var(--muted);font-size:12.5px;min-height:36px}.kpi>b{display:block;font-size:23px;font-weight:800}.kpi i{display:block;font-style:normal;font-size:12px;color:var(--muted)}.kpi i span{display:block;font-weight:700}\n.up{color:var(--g)}.down{color:var(--r)}.kpi svg{width:100%;height:30px;margin-top:6px}\npolyline{fill:none;stroke:var(--c,#a394ff);stroke-width:2.5;vector-effect:non-scaling-stroke}\n.pn{grid-column:1/-1;background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:14px;min-width:0}.pn h3{font-size:15px;margin-bottom:12px}\n.seg{display:grid;grid-template-columns:repeat(4,1fr);gap:4px;background:var(--bg);padding:4px;border-radius:10px;margin-bottom:10px}.seg button{border:0;background:none;color:var(--muted);padding:8px 2px;border-radius:8px;font-weight:600}.seg .on{background:var(--accent);color:#fff}\n.sum{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-bottom:12px}.sum div,.quick div{background:var(--panel-2);border-radius:10px;padding:8px;font-size:11.5px;color:var(--muted)}.sum b,.quick b{display:block;font-size:14px;color:var(--text)}\n.plot{display:flex;gap:6px}.yax{display:flex;flex-direction:column;justify-content:space-between;font-size:11px;color:var(--muted);text-align:right;height:190px}\n#ovChart svg{flex:1;min-width:0;height:190px;touch-action:pan-y}#ovChart .r{stroke:#a394ff}#ovChart .l{stroke:#3ddc97}#ovChart polygon{fill:#7c6cff30}\n.gl{stroke:var(--border);vector-effect:non-scaling-stroke}#ovG{stroke:#fff;stroke-dasharray:4 4}\n.ax{display:flex;justify-content:space-between;font-size:11px;color:var(--muted);margin:4px 0 0 34px}\n#ovTip{margin-top:10px;background:var(--panel-2);border-radius:10px;padding:10px;font-size:13px}\n.rw{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid var(--border);overflow-wrap:anywhere;font-size:13px}.rw:last-child{border:0}.rw>span:last-child{flex-shrink:0;text-align:right;font-weight:600}\n.rw small{display:block;color:var(--muted);font-size:12px}.rw a{cursor:pointer;background:var(--accent);color:#fff;border-radius:8px;padding:6px 12px;white-space:nowrap}\n.tag{padding:3px 9px;border-radius:99px;font-size:11.5px}.tag.done{background:#123c30;color:var(--g)}.tag.proc{background:#163553;color:var(--bl)}.tag.fail{background:#43202d;color:#ff9aaa}.ok{color:var(--g)}\n.bar{display:block;height:5px;border-radius:5px;background:var(--y);margin-top:5px}.top>span:first-child{flex:1}\n.dw{position:relative;width:160px;margin:0 auto 10px}.donut{width:160px;height:160px;border-radius:50%;-webkit-mask:radial-gradient(circle,#0000 58%,#000 59%);mask:radial-gradient(circle,#0000 58%,#000 59%)}.dw>span{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--muted);font-size:12px}.dw b{font-size:20px;color:var(--text)}\n.quick{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}\n@media(min-width:1000px){body{padding-left:220px}#adminModeChooser,.bottom-nav{display:none!important}\n#side{display:flex;flex-direction:column;gap:6px;position:fixed;inset:0 auto 0 0;width:220px;padding:18px 12px;background:var(--panel);border-right:1px solid var(--border);z-index:30;overflow:auto}#side b{font-size:18px;margin-bottom:14px}#side small{display:block;font-size:12px;color:var(--muted)}#side button{text-align:left;background:none;border:0;padding:12px;border-radius:10px;cursor:pointer}#side button.on{background:var(--accent)}\n.kpis{grid-template-columns:repeat(4,minmax(0,1fr))}.grid{grid-template-columns:repeat(3,minmax(0,1fr))}.pn{grid-column:auto}.w2{grid-column:span 2}.w3{grid-column:1/-1}.quick{grid-template-columns:repeat(4,1fr)}}\n.nav-item{font-size:11px;white-space:nowrap;padding:8px 0}.kpi>b{color:var(--text)}\n.money{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px}.money div{background:var(--panel-2);border-radius:10px;padding:8px;font-size:11.5px;color:var(--muted)}.money b{display:block;font-size:14.5px;color:var(--text)}\n.money .gain,.money .gain b{background:#123c30;color:#3ddc97}.money .loss,.money .loss b{background:#43202d;color:#ff9aaa}.money.none{display:block;font-size:12.5px;color:var(--muted)}\n#pfSeg{grid-template-columns:repeat(4,1fr)}.pf{padding:12px 0;border-top:1px solid var(--border)}.pf p{font-size:13px;margin-bottom:6px;overflow-wrap:anywhere}.pf p span,.note{color:var(--muted);font-size:12px}.note{margin:8px 0}#pfMore{width:100%}\n#pfType{grid-template-columns:repeat(3,1fr);margin-top:12px}.pft{width:100%;border-collapse:collapse;table-layout:fixed;font-size:12.5px}.pft th,.pft td{padding:9px 3px;text-align:right;border-bottom:1px solid var(--border)}.pft th{color:var(--muted);font-weight:500;font-size:11.5px}.pft th:first-child,.pft td:first-child{text-align:left;width:29%}.pft small{display:block;color:var(--muted);font-size:11px}.pft .g{color:var(--g);font-weight:700}.pft .tt td{font-weight:800;border:0;background:var(--panel-2)}\n#pfCost{margin-top:12px}#pfCost summary{cursor:pointer;padding:8px 0;font-weight:600}#pfCost label{display:flex;justify-content:space-between;align-items:center;gap:8px;margin:8px 0;font-size:13px}#pfCost input{width:105px;flex-shrink:0}#pfSave{width:100%}\n.prc{background:var(--panel-2);border-radius:12px;padding:12px;margin-bottom:12px}.prc h4{font-size:16px;margin-bottom:8px}.prs{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px;align-items:start}.prs>b{grid-column:1/-1;font-size:13.5px}.prs>b span{font-weight:400;color:var(--muted);font-size:12px}.prs label{font-size:12px;color:var(--muted);min-width:0}.prs .input{width:100%;margin:4px 0;background:var(--panel);font-weight:700;font-size:16px}.prs small{display:block;font-size:11px;min-height:32px}.prs .ok{color:var(--g)}.prs .bad{color:var(--r);font-weight:700}#prSave{width:100%}.prt,.prv{min-width:0}.prv label{display:block}.prt>span{display:block;font-size:12.5px;font-weight:700;margin-bottom:4px}.prt label{display:block}.prs .prm{grid-column:1/-1}\n</style>\n<style>\n:root[data-theme=\"light\"]{--bg:#f2f4fb;--panel:#fff;--panel-2:#eceffa;--border:#cfd6ea;--text:#141a2e;--muted:#515b7a;--accent:#5b47f0;--g:#0b7a50;--r:#c81e3f;--y:#8a5d00;--bl:#1463c4}\n[data-theme=\"light\"] body{color-scheme:light}\n[data-theme=\"light\"] :is(.btn-ok,.bal-pill,.st-done,.tag.done,.money .gain,.money .gain b){background:#dcfce7;border-color:#86efac;color:#0b6b46}\n[data-theme=\"light\"] :is(.btn-danger,.st-fail,.tag.fail,.money .loss,.money .loss b){background:#ffe4e6;border-color:#fda4af;color:#b0123a}\n[data-theme=\"light\"] .btn-wallet-log{background:#fef3c7;border-color:#fcd34d;color:#7c5200}\n[data-theme=\"light\"] :is(.st-proc,.tag.proc){background:#dbeafe;color:#1453a8}\n[data-theme=\"light\"] :is(.badge,.wh-count,.order-code){color:#4230c4}\n[data-theme=\"light\"] .admin-mode-title{color:var(--text)}\n[data-theme=\"light\"] :is(.admin-mode-btn[class*=\"active\"],.admin-mode-btn[class*=\"active\"] *,#side button.on){color:#fff}\n.prc h4{display:flex;justify-content:space-between;align-items:center;gap:8px}\n.svc{flex:none;font-size:12.5px;font-weight:800;padding:8px 12px;border-radius:10px;border:1.5px solid var(--r);background:transparent;color:var(--r);cursor:pointer}\n.svc.off{background:var(--r);color:var(--panel)}\n@media(max-width:999px){body{padding-bottom:110px}\n.bottom-nav{gap:6px;padding:8px 8px calc(8px + env(safe-area-inset-bottom))}\n.bottom-nav .nav-item{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:5px;min-height:66px;padding:6px 1px;border-radius:18px;background:var(--panel-2);color:var(--muted);font-size:11.5px;font-weight:700}\n.bottom-nav .nav-item i{font-style:normal;font-size:25px;line-height:1}\n.bottom-nav .nav-item.active,.bottom-nav .nav-item:active{background:var(--accent);color:#fff}}\n</style>\n<script>try{document.documentElement.dataset.theme=localStorage.getItem(\"adminTheme\")||\"dark\"}catch(e){}</script>\n</head>\n<body><aside id=\"side\"><b>Robux Shop 👑<small>Admin Panel</small></b><button type=\"button\" data-mode=\"overview\" onclick=\"selectAdminMode('overview')\">🏠 Tổng quan</button><button type=\"button\" data-mode=\"price\" onclick=\"selectAdminMode('price')\">💲 Giá bán</button><button type=\"button\" data-mode=\"orders\" onclick=\"selectAdminMode('orders')\">📋 Đơn hàng</button><button type=\"button\" data-mode=\"sepay\" onclick=\"selectAdminMode('sepay')\">💰 Giao dịch nạp</button><button type=\"button\" data-mode=\"users\" onclick=\"selectAdminMode('users')\">👤 Khách hàng</button><button type=\"button\" data-mode=\"cards\" onclick=\"selectAdminMode('cards')\">💳 Duyệt card</button><button type=\"button\" data-mode=\"blox\" onclick=\"selectAdminMode('blox')\">🍈 Kho sản phẩm</button><button type=\"button\" data-mode=\"agent\" onclick=\"selectAdminMode('agent')\">🏦 Ví hệ thống</button></aside>\n\n  <div id=\"adminPasswordGate\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"adminGateTitle\">\n    <div class=\"admin-gate-card\">\n      <div class=\"gate-logo\">🔐</div>\n      <h2 id=\"adminGateTitle\">Xác thực Admin</h2>\n      <p>Nhập mật khẩu quản trị để mở trang Admin.</p>\n      <div class=\"gate-field\">\n        <input id=\"adminGatePassword\" type=\"password\" autocomplete=\"current-password\" placeholder=\"Mật khẩu Admin\" />\n        <button id=\"adminGateToggle\" type=\"button\" aria-label=\"Hiện/ẩn mật khẩu\">👁</button>\n      </div>\n      <label class=\"gate-remember\"><input id=\"adminGateRemember\" type=\"checkbox\" checked /> Ghi nhớ trên thiết bị này — lần sau tự vào</label>\n      <button id=\"adminGateCheck\" type=\"button\">Vào Admin</button>\n      <div id=\"adminGateError\" aria-live=\"polite\"></div>\n    </div>\n  </div>\n\n  <header class=\"topbar\">\n    <div class=\"brand\"><span class=\"brand-dot\"></span><span>Admin Panel • Hirose x Miyano ✨</span></div>\n    <div class=\"api-bar\">\n      <input id=\"workerUrlInput\" class=\"input\" type=\"hidden\" value=\"\" />\n      <button id=\"saveUrlBtn\" class=\"btn btn-primary\" type=\"button\">Lưu &amp; Tải</button>\n      <button id=\"reloadAllBtn\" class=\"btn\" type=\"button\">Làm mới</button>\n      <button id=\"adminLockBtn\" class=\"btn\" type=\"button\" title=\"Đăng xuất & quên mật khẩu đã lưu\">🔒</button>\n<button id=\"themeBtn\" class=\"btn\" type=\"button\" aria-label=\"Đổi giao diện sáng/tối\">🌓</button>\n    </div>\n  </header>\n\n  <main class=\"container\">\n    \n\n    <section class=\"admin-mode-chooser\" id=\"adminModeChooser\"><button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminOverview\" onclick=\"selectAdminMode('overview')\"><span class=\"admin-mode-title\">🏠 Tổng quan</span></button><button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminPrice\" onclick=\"selectAdminMode('price')\"><span class=\"admin-mode-title\">💲 Giá bán</span></button>\n      <button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminUsers\" onclick=\"selectAdminMode('users')\">\n        <span class=\"admin-mode-title\">🔍 Tra cứu tài khoản</span>\n        <span class=\"admin-mode-sub\">Số dư ví, cộng/trừ tiền &amp; lịch sử mua</span>\n      </button>\n      <button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminOrders\" onclick=\"selectAdminMode('orders')\">\n        <span class=\"admin-mode-title\">📋 Tất cả đơn hàng</span>\n        <span class=\"admin-mode-sub\">Robux, VSPhone, acc Blox Fruit &amp; phản hồi hệ thống</span>\n      </button>\n      <button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminCards\" onclick=\"selectAdminMode('cards')\">\n        <span class=\"admin-mode-title\">💳 Duyệt card</span>\n        <span class=\"admin-mode-sub\">Duyệt hoặc từ chối thẻ cào</span>\n      </button>\n      <button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminSepay\" onclick=\"selectAdminMode('sepay')\">\n        <span class=\"admin-mode-title\">💰 Nạp tiền SePay</span>\n        <span class=\"admin-mode-sub\">Ai vừa nạp • thông tin tài khoản web</span>\n      </button>\n      <button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminAgent\" onclick=\"selectAdminMode('agent')\" style=\"grid-column:1/-1\">\n        <span class=\"admin-mode-title\">🏦 Ví hệ thống</span>\n        <span class=\"admin-mode-sub\">Hệ thống đã trừ, hoàn bao nhiêu</span>\n      </button>\n      <button type=\"button\" class=\"admin-mode-btn\" id=\"btnAdminBlox\" onclick=\"selectAdminMode('blox')\" style=\"grid-column:1/-1\">\n        <span class=\"admin-mode-title\">🍈 Kho acc Blox Fruit</span>\n        <span class=\"admin-mode-sub\">Thêm acc • xem kho &amp; số đã bán</span>\n      </button>\n    </section><section id=\"priceSection\" style=\"display:none\"><div class=\"pn\"><h3>💲 Giá bán</h3><p class=\"note\">Robux: mỗi mức gồm giá (đ) và số Robux bán, vd 13000đ = 55 R$. VSPhone: giá mỗi mã. Để trống ô nào thì ô đó dùng mặc định.</p><div id=\"prBox\">Đang tải…</div></div></section><section id=\"overviewSection\"><div class=\"hello\"><div><b>Chào mừng trở lại, Gia Bình! 👋</b><small>Số liệu thật của shop</small></div><time id=\"ovClock\"></time></div><div class=\"kpis\"><div class=\"kpi p\"><small>Doanh thu hôm nay (SePay)</small><b id=\"statBalance\">0</b><i id=\"kRev\"></i><svg id=\"kRevS\" viewBox=\"0 0 100 30\" preserveAspectRatio=\"none\"></svg></div><div class=\"kpi g\"><small>Lãi hôm nay (mọi đơn)</small><b id=\"kProfitV\">0</b><i id=\"kProfit\"></i><svg id=\"kProfitS\" viewBox=\"0 0 100 30\" preserveAspectRatio=\"none\"></svg></div><div class=\"kpi b\"><small>Đơn hàng hôm nay</small><b id=\"kOrdersV\">0</b><i id=\"kOrders\"></i><svg id=\"kOrdersS\" viewBox=\"0 0 100 30\" preserveAspectRatio=\"none\"></svg></div><div class=\"kpi o\"><small>Khách hàng mới</small><b id=\"kNewV\">0</b><i id=\"kNew\"></i><svg id=\"kNewS\" viewBox=\"0 0 100 30\" preserveAspectRatio=\"none\"></svg></div><div class=\"kpi w\"><small>Tổng số dư của khách</small><b id=\"kWalletV\">…</b><i id=\"kWallet\">Đang tải…</i><button type=\"button\" class=\"btn btn-sm\" onclick=\"document.querySelector('#userSeg [data-u=top]').click();selectAdminMode('users')\">Xem ai còn tiền</button></div></div><div class=\"grid\">\n<div class=\"pn w3\"><h3>💵 Lãi đơn hàng</h3><div class=\"seg\" id=\"pfSeg\"><button data-p=\"1\">Hôm nay</button><button data-p=\"-1\">Hôm qua</button><button data-p=\"7\">7 ngày</button><button data-p=\"0\" class=\"on\">Tất cả</button></div><div id=\"pfBox\">Đang tải…</div><details id=\"pfCost\"><summary>⚙️ Nhập giá vốn VSPhone và acc</summary><div id=\"pfInputs\"></div><button type=\"button\" class=\"btn btn-primary\" id=\"pfSave\">Lưu giá vốn</button></details></div><div class=\"pn w2\"><h3>Biểu đồ doanh thu</h3><div class=\"seg\" id=\"ovSeg\"><button data-r=\"7\" class=\"on\">7 ngày</button><button data-r=\"30\">30 ngày</button><button data-r=\"m\">Tháng</button><button data-r=\"y\">Năm</button></div><div id=\"ovChart\"></div><p id=\"ovTip\"></p></div><div class=\"pn \"><h3>Trạng thái hệ thống</h3><div id=\"ovSys\"></div></div><div class=\"pn w2\"><h3>Đơn hàng gần đây</h3><div id=\"ovRecent\"></div></div><div class=\"pn \"><h3>Đơn hoàn tất theo nguồn</h3><div id=\"ovSrc\"></div></div><div class=\"pn w2\"><h3>Cảnh báo &amp; thông báo</h3><div id=\"ovAlerts\"></div></div><div class=\"pn \"><h3>🏆 Top khách nạp</h3><div id=\"ovTop\"></div></div><div class=\"pn w3 quick\"><div>Tổng đơn<b id=\"statOrders\">0</b></div><div>Tiền đơn hoàn tất<b id=\"statRevenue\">0đ</b></div><div>Khách hàng<b id=\"statUsers\">0</b></div><div>Số dư &amp; đơn nguồn<b id=\"statPartner\">0đ</b></div></div></div></section>\n\n    <section id=\"usersSection\" style=\"display:none;margin-bottom:14px;\">\n      <div class=\"pane\">\n        <div class=\"pane-head\">\n          <div class=\"pane-title\"><span>🔍 Tra cứu tài khoản</span><span id=\"userCountBadge\" class=\"badge\">0</span></div>\n          <button id=\"filterBySelectedUserBtn\" class=\"btn btn-sm\" type=\"button\" style=\"display:none;\">Hiện tất cả đơn hàng</button>\n        </div>\n        <div class=\"seg\" id=\"userSeg\" style=\"grid-template-columns:1fr 1fr;margin:10px 14px 0\"><button type=\"button\" data-u=\"all\" class=\"on\">🔍 Tra cứu</button><button type=\"button\" data-u=\"top\">🏆 Số dư cao nhất</button></div>\n        <div class=\"pane-tools\">\n          <input id=\"userSearchInput\" class=\"input\" type=\"text\" placeholder=\"Tìm @username, Gmail, ID...\" />\n        </div>\n        <div id=\"usersList\" class=\"scroll-box\"><div class=\"empty\">Đang tải danh sách tài khoản...</div></div>\n      </div>\n    </section>\n\n    <section id=\"ordersSection\" style=\"display:none;margin-bottom:14px;\">\n      <div class=\"pane\">\n        <div class=\"pane-head\">\n          <div class=\"pane-title\"><span>📋 Tất cả đơn hàng</span><span id=\"orderCountBadge\" class=\"badge\">0</span></div>\n          <div style=\"display:flex;align-items:center;gap:8px;flex-wrap:wrap;\">\n            <span id=\"activeFilterLabel\" style=\"font-size:11.5px;color:var(--muted);\">Toàn bộ đơn hàng</span>\n            <button id=\"syncAllCodesBtn\" class=\"btn btn-sm btn-ok\" type=\"button\">🔑 Đồng bộ hệ thống</button>\n            <button id=\"reloadOrdersBtn\" class=\"btn btn-sm btn-primary\" type=\"button\">🔄 Tải lại</button>\n          </div>\n        </div>\n        <div class=\"pane-tools\">\n          <input id=\"orderSearchInput\" class=\"input\" type=\"text\" placeholder=\"Tìm mã đơn, tài khoản web, Roblox, phản hồi...\" />\n          <select id=\"orderTypeFilter\" class=\"select\">\n            <option value=\"all\">Mọi loại đơn</option>\n            <option value=\"120h\">Robux 120H</option>\n            <option value=\"plus\">Robux 1s (Plus)</option>\n            <option value=\"gamepass\">Gamepass</option>\n            <option value=\"vsphone\">VSPhone</option>\n            <option value=\"blox\">Acc Blox Fruit</option>\n          </select>\n          <select id=\"orderStatusFilter\" class=\"select\">\n            <option value=\"all\">Mọi trạng thái</option>\n            <option value=\"done\">🟢 Hoàn thành</option>\n            <option value=\"proc\">Tất cả đơn đang xử lý</option><option value=\"pending\">🟡 Đang chờ xử lý</option><option value=\"queued\">🟣 Đang xếp hàng</option><option value=\"working\">🔵 Đang làm</option>\n            <option value=\"fail\">🔴 Huỷ / Hoàn</option>\n          </select>\n        </div>\n        <div id=\"ordersList\" class=\"scroll-box\"><div class=\"empty\">Đang tải toàn bộ đơn hàng...</div></div>\n      </div>\n    </section>\n\n    <section id=\"cardsApprovalSection\" style=\"display:none;\">\n      <div class=\"pane\">\n        <div class=\"pane-head\">\n          <div class=\"pane-title\">\n            <span>💳 Duyệt thẻ cào</span>\n            <span id=\"cardPendingBadge\" class=\"badge\">0 chờ duyệt</span>\n            <span id=\"cardTotalBadge\" class=\"badge\">0</span>\n          </div>\n          <button id=\"reloadCardsBtn\" class=\"btn btn-sm btn-primary\" type=\"button\">🔄 Tải lại thẻ</button>\n        </div>\n        <div class=\"pane-tools\">\n          <input id=\"cardSearchInput\" class=\"input\" type=\"text\" placeholder=\"Tìm @username, nhà mạng, seri, mã thẻ...\" />\n          <select id=\"cardStatusFilter\" class=\"select\">\n            <option value=\"all\">Tất cả trạng thái</option>\n            <option value=\"pending\" selected>Chờ duyệt</option>\n            <option value=\"approved\">Đã duyệt</option>\n            <option value=\"rejected\">Từ chối</option>\n          </select>\n        </div>\n        <div id=\"cardsList\" class=\"card-grid\"><div class=\"empty\" style=\"grid-column:1/-1;\">Đang tải danh sách thẻ cào...</div></div>\n      </div>\n    </section>\n\n    <section id=\"agentSection\" style=\"display:none;margin-bottom:14px;\">\n      <div class=\"pane\">\n        <div class=\"pane-head\">\n          <div class=\"pane-title\"><span>🏦 Ví hệ thống</span><span id=\"agentPageLabel\" class=\"badge\"></span></div>\n          <div style=\"display:flex;gap:8px;\">\n            <button id=\"agentPrevBtn\" class=\"btn btn-sm btn-primary\" type=\"button\">Trang trước</button>\n            <button id=\"agentNextBtn\" class=\"btn btn-sm btn-primary\" type=\"button\">Trang sau</button>\n          </div>\n        </div>\n        <div id=\"agentLimits\" style=\"padding:10px 14px 0;font-size:13px;line-height:1.7;color:var(--text);\"></div>\n        <div id=\"agentList\" class=\"scroll-box\"><div class=\"empty\">Đang tải giao dịch...</div></div>\n      </div>\n    </section>\n    <section id=\"sepaySection\" style=\"display:none;margin-bottom:14px;\">\n      <div class=\"pane\">\n        <div class=\"pane-head\">\n          <div class=\"pane-title\"><span>💰 Nạp tiền SePay</span><span id=\"depCountBadge\" class=\"badge\">0</span><span id=\"depUnmatchedBadge\" class=\"badge\" style=\"background:#fee2e2;color:#b91c1c;display:none;\">0 chưa khớp</span></div>\n          <div style=\"display:flex;align-items:center;gap:8px;flex-wrap:wrap;\">\n            <span id=\"depUpdatedLabel\" style=\"font-size:11.5px;color:var(--muted);\">Tự cập nhật mỗi 60 giây</span>\n            <button id=\"reloadDepositsBtn\" class=\"btn btn-sm btn-primary\" type=\"button\">🔄 Tải lại</button>\n          </div>\n        </div>\n        <div id=\"depSummary\" class=\"dep-summary\"></div>\n        <div class=\"pane-tools\">\n          <input id=\"depSearchInput\" class=\"input\" type=\"text\" placeholder=\"Tìm @username, email, mã GD, nội dung chuyển khoản...\" />\n          <select id=\"depStatusFilter\" class=\"select\">\n            <option value=\"all\">Mọi trạng thái</option>\n            <option value=\"credited\">Đã cộng ví</option>\n            <option value=\"unmatched\">Chưa khớp tài khoản</option>\n            <option value=\"pending\">Đang xử lý</option>\n          </select>\n        </div>\n        <div id=\"depositsList\" class=\"scroll-box\"><div class=\"empty\">Đang tải danh sách nạp tiền...</div></div>\n      </div>\n    </section>\n  <section id=\"bloxSection\" style=\"display:none;margin-bottom:14px;background:var(--panel);border:1px solid var(--border);border-radius:18px;padding:14px\">\n<div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px\"><b style=\"font-size:15px\">🍈 Kho acc Blox Fruit</b><button id=\"bloxReload\" type=\"button\" class=\"btn btn-sm btn-primary\">🔄 Tải lại</button></div>\n<div style=\"display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:12px 0\"><div style=\"background:rgba(61,220,151,.14);border-radius:12px;padding:10px\">📦 Trong kho<br><b id=\"bloxStockN\" style=\"font-size:22px\">—</b> <small id=\"bloxHeldN\"></small><div style=\"display:flex;gap:6px;margin-top:6px\"><button type=\"button\" class=\"btn\" style=\"flex:1\" data-adj=\"stock\" data-s=\"-1\">−</button><button type=\"button\" class=\"btn\" style=\"flex:1\" data-adj=\"stock\" data-s=\"1\">+</button></div></div><div style=\"background:rgba(255,192,67,.14);border-radius:12px;padding:10px\">🛒 Đã bán<br><b id=\"bloxSoldN\" style=\"font-size:22px\">—</b><div style=\"display:flex;gap:6px;margin-top:6px\"><button type=\"button\" class=\"btn\" style=\"flex:1\" data-adj=\"sold\" data-s=\"-1\">−</button><button type=\"button\" class=\"btn\" style=\"flex:1\" data-adj=\"sold\" data-s=\"1\">+</button></div></div></div>\n<div style=\"display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px\"><label for=\"bloxPrice\">💰 Giá 1 acc (đ)</label><input id=\"bloxPrice\" type=\"number\" inputmode=\"numeric\" min=\"1000\" max=\"10000000\" class=\"input\" style=\"flex:1;min-width:120px\"><button id=\"bloxPriceSave\" type=\"button\" class=\"btn btn-sm btn-primary\">Lưu giá</button></div>\n<label style=\"display:block;margin-bottom:10px\">Mỗi lần bấm: <input id=\"bloxStep\" type=\"number\" min=\"1\" value=\"1\" class=\"input\" style=\"width:90px\"></label>\n<div style=\"display:grid;gap:8px\">\n<input id=\"bloxU\" class=\"input\" placeholder=\"Tài khoản\" autocomplete=\"off\">\n<input id=\"bloxP\" class=\"input\" placeholder=\"Mật khẩu\" autocomplete=\"off\">\n<input id=\"bloxC\" class=\"input\" placeholder=\"Cookie\" autocomplete=\"off\">\n<input id=\"bloxI\" class=\"input\" placeholder=\"Thông tin acc (trái, melee, beli…)\">\n<details><summary style=\"cursor:pointer;font-weight:700\">Thêm nhiều acc một lần</summary><textarea id=\"bloxBulk\" class=\"input\" rows=\"5\" style=\"width:100%;margin-top:8px\" placeholder=\"Mỗi dòng: taikhoan|matkhau|thông tin|cookie\"></textarea></details>\n<button id=\"bloxAdd\" type=\"button\" class=\"btn btn-primary\">➕ Thêm vào kho</button></div>\n<div id=\"bloxList\" style=\"max-height:320px;overflow:auto;margin-top:10px;word-break:break-all\"></div>\n</section>\n<script>\n(function(){\nconst $=(id)=>document.getElementById(id);\nasync function call(path,body){\n  try{\n    const r=await fetch(getBaseUrl()+path,{method:body?\"POST\":\"GET\",headers:getAuthHeaders(),body:body?JSON.stringify(body):undefined});\n    const j=await r.json();\n    if(!j.status){showToast(j.message||\"Lỗi\",true);return null;}\n    if(document.activeElement!==$(\"bloxPrice\"))$(\"bloxPrice\").value=j.price;\n    $(\"bloxStockN\").textContent=j.stock;$(\"bloxSoldN\").textContent=j.sold;$(\"bloxHeldN\").textContent=j.held?\"(ẩn \"+j.held+\")\":\"\";\n    $(\"bloxList\").innerHTML=j.items.map((a)=>'<div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 0;border-top:1px solid var(--border)\"><span><b>'+escapeHtml(a.username)+'</b>'+(a.held?' <small>(đang ẩn)</small>':'')+'<br><small>'+escapeHtml(a.info)+'</small></span><button type=\"button\" class=\"btn btn-sm btn-danger\" data-id=\"'+a.id+'\">Xóa</button></div>').join(\"\")||\"<small>Kho đang trống. Thêm acc ở trên.</small>\";\n    return j;\n  }catch(e){showToast(\"Không kết nối được máy chủ\",true);return null;}\n}\nwindow.loadBlox=()=>call(\"/api/admin/blox\");\ndocument.querySelectorAll(\"#bloxSection [data-adj]\").forEach((b)=>b.onclick=async()=>{\n  b.disabled=true;\n  await call(\"/api/admin/blox/adjust\",{type:b.dataset.adj,delta:Number(b.dataset.s)*Math.max(1,Math.floor(Number($(\"bloxStep\").value))||1)});\n  b.disabled=false;\n});\n$(\"bloxPriceSave\").onclick=async()=>{\nconst p=Number($(\"bloxPrice\").value);\nif(!Number.isInteger(p)||p<1000||p>10000000)return showToast(\"Giá phải từ 1.000đ đến 10.000.000đ\",true);\nif(!confirm(\"Đổi giá thành \"+p.toLocaleString(\"vi-VN\")+\"đ / acc?\"))return;\n$(\"bloxPriceSave\").disabled=true;\nconst j=await call(\"/api/admin/blox/price\",{price:p});\n$(\"bloxPriceSave\").disabled=false;\nif(j)showToast(\"Đã lưu giá \"+j.price.toLocaleString(\"vi-VN\")+\"đ / acc\");\n};\n$(\"bloxReload\").onclick=window.loadBlox;\n$(\"bloxList\").onclick=(e)=>{const id=e.target.dataset.id;if(id&&confirm(\"Xóa acc này khỏi kho?\"))call(\"/api/admin/blox/delete\",{id});};\n$(\"bloxAdd\").onclick=async()=>{\n  const list=$(\"bloxBulk\").value.split(\"\\n\").filter((l)=>l.trim()).map((l)=>{const i=l.indexOf(\"_|WARNING\"),p=(i<0?l:l.slice(0,i).replace(/\\|\\s*$/,\"\")).split(\"|\");return{username:p[0],password:p[1],info:p.slice(2).join(\"|\"),cookie:i<0?\"\":l.slice(i)};});\n  if($(\"bloxU\").value.trim()||$(\"bloxP\").value.trim())list.push({username:$(\"bloxU\").value,password:$(\"bloxP\").value,info:$(\"bloxI\").value,cookie:$(\"bloxC\").value});\n  if(!list.length)return showToast(\"Chưa nhập acc\",true);\n  if(list.length>200||list.some((a)=>!(a.username||\"\").trim()||!(a.password||\"\").trim()))return showToast(\"Mỗi acc cần tài khoản và mật khẩu, tối đa 200 acc\",true);\n  $(\"bloxAdd\").disabled=true;\n  const j=await call(\"/api/admin/blox\",{accounts:list});\n  $(\"bloxAdd\").disabled=false;\n  if(j){[\"bloxU\",\"bloxP\",\"bloxC\",\"bloxI\",\"bloxBulk\"].forEach((i)=>$(i).value=\"\");showToast(\"Đã thêm \"+j.added+\" acc\"+(j.skipped?\", bỏ qua \"+j.skipped+\" acc trùng\":\"\"));}\n};\n})();\n</script>\n</main>\n\n  <!-- Modal Cộng / Trừ ví thủ công -->\n  <div id=\"walletModal\" class=\"modal-backdrop\">\n    <div class=\"modal\">\n      <div id=\"walletModalTitle\" class=\"modal-title\">Cộng / Trừ ví</div>\n      <div id=\"walletModalSub\" class=\"modal-sub\">@user • Số dư: 0đ</div>\n      <div class=\"modal-field\">\n        <label for=\"walletAmountInput\">Số tiền VNĐ (nhập số dương để cộng, số âm để trừ)</label>\n        <input id=\"walletAmountInput\" class=\"input\" type=\"number\" step=\"500\" placeholder=\"vd: 20000 hoặc -10000\" />\n      </div>\n      <div class=\"modal-field\">\n        <label for=\"walletReasonInput\">Lý do / Ghi chú</label>\n        <input id=\"walletReasonInput\" class=\"input\" type=\"text\" placeholder=\"vd: Nạp tay / Hoàn tiền / Trừ lỗi\" />\n      </div>\n      <div class=\"modal-actions\">\n        <button id=\"closeWalletModalBtn\" class=\"btn\" type=\"button\">Hủy</button>\n        <button id=\"confirmWalletBtn\" class=\"btn btn-ok\" type=\"button\">Xác nhận cập nhật</button>\n      </div>\n    </div>\n  </div>\n\n  <!-- Modal Lịch sử nạp & mua hàng của khách -->\n  <div id=\"walletHistoryModal\" class=\"modal-backdrop\">\n    <div class=\"modal\">\n      <div class=\"wh-head\">\n        <div class=\"wh-user\"><span id=\"walletHistoryTitle\">Lịch sử mua hàng &amp; ví</span><small id=\"walletHistorySub\">@user</small></div>\n        <button id=\"closeWalletHistoryBtn\" class=\"btn btn-sm\" type=\"button\">✕</button>\n      </div>\n      <div class=\"wh-body\">\n        <div class=\"wh-balance\">\n          <div class=\"wh-balance-label\">Số dư hiện tại</div>\n          <div id=\"walletHistoryBalance\" class=\"wh-balance-val\">0đ</div>\n          <div class=\"wh-chips\">\n            <div class=\"wh-chip\">Đã nạp SePay (+)<b id=\"walletTotalPlus\">+0đ</b></div>\n            <div class=\"wh-chip\">Đã chi · <span id=\"walletSentCount\">0</span> đơn gửi<b id=\"walletTotalMinus\">-0đ</b></div>\n          </div>\n        </div>\n        <div>\n          <div class=\"wh-section-title\"><span>📦 Đơn hàng đã mua</span><span id=\"userPurchaseCount\" class=\"wh-count\">0</span></div>\n          <div id=\"userPurchaseOrdersList\" class=\"wh-list\"><div class=\"empty\">Đang tải...</div></div>\n        </div>\n        <div>\n          <div class=\"wh-section-title\"><span>💳 Biến động ví</span><span id=\"walletTxCount\" class=\"wh-count\">0</span></div>\n          <div id=\"walletTxList\" class=\"wh-list\"><div class=\"empty\">Đang tải...</div></div>\n        </div>\n      </div>\n    </div>\n  </div>\n\n  <div id=\"adminLightbox\" class=\"modal-backdrop\" onclick=\"if(event.target.id==='adminLightbox'){this.classList.remove('open');}\">\n    <div class=\"modal\" style=\"text-align:center;\" onclick=\"event.stopPropagation()\">\n      <div class=\"modal-head\"><div class=\"modal-title\">🖼️ Ảnh bằng chứng hệ thống</div><button class=\"btn btn-sm\" type=\"button\" onclick=\"document.getElementById('adminLightbox').classList.remove('open');\">✕</button></div>\n      <img id=\"adminLightboxImg\" src=\"\" alt=\"Ảnh hệ thống\" style=\"max-width:100%;max-height:70vh;border-radius:10px;\" />\n    </div>\n  </div>\n\n  <div id=\"toast\" class=\"toast\"></div>\n\n  <nav class=\"bottom-nav\">\n    <div class=\"nav-item\" onclick=\"location.href='index.html'\"><i>🏠</i>Trang chủ</div>\n    <div class=\"nav-item\" id=\"navOrdersItem\" onclick=\"clearUserFilterAndScrollOrders()\"><i>📦</i>Đơn hàng</div>\n    <div class=\"nav-item\" id=\"navCardsItem\" onclick=\"selectAdminMode('cards')\"><i>💳</i>Duyệt thẻ</div>\n    <div class=\"nav-item\" id=\"navSepayItem\" onclick=\"selectAdminMode('sepay')\"><i>💰</i>Nạp tiền</div>\n    <div class=\"nav-item\" id=\"navUsersItem\" onclick=\"selectAdminMode('users')\"><i>👤</i>Tài khoản</div>\n  </nav>\n\n  <script>\n    const FIXED_DEFAULT_WORKER = location.origin;\n    // Bỏ qua URL worker cũ đã lưu trong trình duyệt (tự chuyển sang worker mới)\n    const storedWorkerUrl = (function () { try { const v = (localStorage.getItem(\"admin_worker_url\") || \"\").trim(); return /nguyengiabinh136\\.workers\\.dev/i.test(v) ? \"\" : v; } catch (e) { return \"\"; } })();\n    const DEFAULT_WORKER = (storedWorkerUrl || FIXED_DEFAULT_WORKER).trim().replace(/\\/+$/, \"\") || FIXED_DEFAULT_WORKER;\n    const urlInput = document.getElementById(\"workerUrlInput\");\n    urlInput.value = DEFAULT_WORKER + \"/\";\n\n    let allUsers = [];\n    let userView = \"all\";\n    let glbOrders = [];\n    let allCards = [];\n    let allDeposits = [];\n    let depositsError = \"\";\n    let depositsLoadedAt = 0;\n    let selectedAccountFilter = \"\";\n    let walletTargetUser = null;\n    let partnerInfo = null;\n    let activeAdminMode = \"users\";\n\n    function fmtVnd(n) { return Math.round(Number(n || 0)).toLocaleString(\"vi-VN\") + \"đ\"; }\n    function fmtDate(iso) {\n      if (!iso) return \"-\";\n      const d = new Date(iso);\n      return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString(\"vi-VN\");\n    }\n    function showToast(msg, isErr = false) {\n      const el = document.getElementById(\"toast\");\n      el.textContent = msg;\n      el.style.background = isErr ? \"#991b1b\" : \"#0f172a\";\n      el.classList.add(\"show\");\n      clearTimeout(window.__toastTimer);\n      window.__toastTimer = setTimeout(() => el.classList.remove(\"show\"), 3000);\n    }\n    function getBaseUrl() { return location.origin; }\n    // Mật khẩu Admin: nếu bật \"Ghi nhớ\" thì lưu trên thiết bị (localStorage) để lần sau tự vào; nếu không thì chỉ giữ trong phiên tab.\n    const PW_SAVED_KEY = \"miyano_admin_password_saved\";\n    const PW_SESSION_KEY = \"miyano_admin_password_session\";\n    function readStored(store, key) { try { return store.getItem(key) || \"\"; } catch (e) { return \"\"; } }\n    function writeStored(store, key, val) { try { if (val) store.setItem(key, val); else store.removeItem(key); } catch (e) {} }\n    let adminPassword = readStored(localStorage, PW_SAVED_KEY) || readStored(sessionStorage, PW_SESSION_KEY);\n    function getAuthHeaders() {\n      const token = localStorage.getItem(\"auth_token\") || localStorage.getItem(\"token\") || \"\";\n      const h = { \"Content-Type\": \"application/json\" };\n      if (token) h[\"Authorization\"] = \"Bearer \" + token;\n      if (adminPassword) h[\"X-Admin-Password\"] = adminPassword;\n      return h;\n    }\n    function escapeHtml(s) { return String(s ?? \"\").replace(/[&<>\"']/g, c => ({ \"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\",'\"':\"&quot;\",\"'\":\"&#39;\" }[c])); }\n    function escapeAttr(s) { return escapeHtml(String(s ?? \"\").replace(/\\\\/g, \"\\\\\\\\\").replace(/'/g, \"\\\\'\")); }\n\n    function extractListFromPayload(data, keys) {\n      for (const k of keys) {\n        let cur = data;\n        for (const p of k.split(\".\")) cur = cur && typeof cur === \"object\" ? cur[p] : undefined;\n        if (Array.isArray(cur)) return cur;\n      }\n      return [];\n    }\n\n    function statusCategory(st) {\n      const s = String(st || \"\").toLowerCase();\n      if ([\"completed\", \"done\", \"success\", \"hoàn thành\", \"hoàn tất\", \"thành công\"].some(k => s.includes(k))) return \"done\";\n      if ([\"failed\", \"fail\", \"cancel\", \"refund\", \"hủy\", \"lỗi\", \"thất bại\", \"hoàn tiền\"].some(k => s.includes(k))) return \"fail\";\n      return \"proc\";\n    }\n\n    function formatStatusVi(st) {\n      const s = String(st || \"\").toLowerCase();\n      if ([\"completed\", \"done\", \"success\", \"hoàn thành\", \"hoàn tất\", \"thành công\"].some(k => s.includes(k))) return \"Hoàn tất\";\n      if ([\"refund\", \"hoàn tiền\"].some(k => s.includes(k))) return \"Đã hoàn tiền\";\n      if ([\"cancel\", \"hủy\"].some(k => s.includes(k))) return \"Đã hủy\";\n      if ([\"failed\", \"fail\", \"lỗi\", \"thất bại\"].some(k => s.includes(k))) return \"Thất bại\";\n      if (s.includes(\"not_received\") || s.includes(\"agent_not_received\")) return \"Hệ thống chưa nhận đơn\";\n      if ([\"pending\", \"chờ\"].some(k => s.includes(k))) return \"Chờ hệ thống xử lý\";\n      return \"Đang xử lý\";\n    }\n\n    // Đọc lý do hủy + ảnh bằng chứng từ phản hồi hệ thống đã lưu (raw_response) — dự phòng khi dữ liệu cũ chưa được Worker sửa.\n    function agentRawInfo(ord) {\n      const empty = { content: \"\", image: \"\", failed: false };\n      let raw = ord && ord.raw_response;\n      if (typeof raw === \"string\" && raw.trim()) { try { raw = JSON.parse(raw); } catch { raw = null; } }\n      if (!raw || typeof raw !== \"object\") return empty;\n      let d = raw;\n      for (let i = 0; i < 5; i++) { const n = d.order || d.data; if (!n || typeof n !== \"object\" || n === d) break; d = n; }\n      const st = String(d.raw_status || d.status || raw.status || \"\").toLowerCase();\n      const failed = /cancel|fail|reject|refund|huy|hủy/.test(st);\n      const pickImg = (...cands) => {\n        for (const v of cands) {\n          if (Array.isArray(v)) { for (const x of v) { const u = pickImg(x); if (u) return u; } continue; }\n          let s = v && typeof v === \"object\" ? (v.url || v.src || v.href || v.image_url || v.path) : v;\n          s = String(s || \"\").trim();\n          if (/^https?:\\/\\//i.test(s)) return s;\n          if (s.startsWith(\"//\")) return \"https:\" + s;\n        }\n        return \"\";\n      };\n      const reason = String(d.cancel_reason || d.reject_reason || d.refund_reason || d.failure_reason || \"\").trim();\n      const image = failed ? pickImg(d.cancel_image, d.cancel_images, d.done_image, d.done_files) : pickImg(d.done_image, d.done_files, d.cancel_image, d.cancel_images);\n      return { content: failed ? reason : \"\", image, failed };\n    }\n\n    // Ảnh bằng chứng của hệ thống: done_image, hoặc ảnh hủy (cancel_image/cancel_images), hoặc đọc từ phản hồi hệ thống đã lưu.\n    function getAgentProofImage(o) {\n      for (const c of [o.done_image, o.cancel_image, o.evidence_image, o.proof_image, o.image_url]) {\n        if (typeof c === \"string\" && c.trim()) return c.trim();\n      }\n      for (const arr of [o.cancel_images, o.done_files]) {\n        if (Array.isArray(arr)) for (const x of arr) {\n          const u = typeof x === \"string\" ? x : (x && (x.url || x.src || x.href));\n          if (typeof u === \"string\" && u.trim()) return u.trim();\n        }\n      }\n      return agentRawInfo(o).image;\n    }\n\n    // Nội dung HỆ THỐNG trả về: đơn hủy lấy đúng lý do hủy (cancel_reason) của hệ thống.\n    function getAgentContent(o) {\n      const info = agentRawInfo(o);\n      if (info.failed && info.content) return info.content;\n      return o.supplier_content || o.partner_note || o.display_content || \"\";\n    }\n\n    // Kết quả đơn (hoàn tất / hủy kèm lý do) hiện dưới giờ mua trong \"Lịch sử mua hàng\".\n    function orderOutcomeHtml(o) {\n      const cat = o.order_type === \"blox\" ? \"done\" : statusCategory(o.status);\n      if (cat === \"proc\") return \"\";\n      const done = cat === \"done\";\n      let reason;\n      if (o.admin_decision) reason = done ? \"Shop duyệt đơn thủ công\" : \"Shop hủy đơn thủ công\";\n      else if (o.order_type === \"blox\") reason = \"Đã giao acc cho khách\";\n      else if (done) reason = isVsphoneOrder(o) ? (o.partner_note || \"Đã giao mã cho khách\") : (o.supplier_content || o.partner_note || \"Hệ thống xác nhận hoàn tất\");\n      else reason = agentRawInfo(o).content || o.partner_note || o.display_content || o.supplier_content || \"Hệ thống không gửi lý do\";\n      return `<div class=\"wh-reason ${cat}\"><b>${done ? \"✅ Hoàn tất\" : \"✖ Lý do hủy\"}:</b> ${escapeHtml(reason)}</div>`;\n    }\n\n    function isVsphoneOrder(o) { return String((o && (o.order_type || o.service_type)) || \"\").toLowerCase().includes(\"vsphone\"); }\n    function orderKind(o) {\n      if (o && o.order_type === \"blox\") return \"blox\";\n      if (o && o.service_type === \"bf_gamepass\") return \"gamepass\";\n      if (isVsphoneOrder(o)) return \"vsphone\";\n      return String((o && (o.order_type || o.service_type)) || \"\").toLowerCase().includes(\"plus\") ? \"plus\" : \"120h\";\n    }\n\n    function getOrderShopPriceVnd(o) {\n      const explicit = o.shop_price_vnd ?? o.price_vnd ?? o.total_vnd ?? 0;\n      if (Number(explicit) > 0) return Math.round(Number(explicit));\n      const robux = Number(o.robux_amount || o.robux || 0);\n      if (robux > 0) return String(o.order_type || \"\").includes(\"120\") ? Math.round((robux / 70) * 11000) : Math.round((robux / 50) * 14000);\n      return 0;\n    }\n\n    function orderMoney(o) {\n      const t = o.order_type, fixed = t === \"vsphone\" || t === \"blox\";\n      const unit = t === \"vsphone\" ? pfCosts[\"vsp:\" + o.plan_id] : t === \"blox\" ? pfCosts.blox : Number(o.unit_cost_vnd) || null;\n      const n = Number(fixed ? o.quantity : o.robux_amount);\n      if (unit == null || !(n > 0)) return null;\n      const paid = getOrderShopPriceVnd(o), cost = Math.round(unit * n);\n      return { paid, cost, gain: paid - cost };\n    }\n    function moneyHtml(m, estimate) {\n      return `<div class=\"money\"><div>Khách trả<b>${fmtVnd(m.paid)}</b></div><div>Mình trả<b>${fmtVnd(m.cost)}</b></div><div class=\"${m.gain < 0 ? \"loss\" : \"gain\"}\">${estimate ? \"Dự kiến \" : \"\"}${m.gain < 0 ? \"lỗ\" : estimate ? \"lời\" : \"Lời\"}<b>${fmtVnd(Math.abs(m.gain))}</b></div></div>`;\n    }\n    function partialBox(o, code) {\n      const m = [o.supplier_content, o.display_content, o.partner_note].join(\" \").match(/(?:đã giao|giao được)\\s*([\\d.,]+)\\s*\\/\\s*([\\d.,]+)\\s*R/i);\n      const held = !Number(o.refunded) && !o.admin_decision && String(o.display_content || \"\").includes(\"sẽ hoàn phần chưa giao\");\n      const [d, t] = m ? [m[1], m[2]].map(v => Number(v.replace(/[.,]/g, \"\"))) : [0, 0];\n      if (!held && !(Number(o.refunded) && d > 0)) return \"\";\n      const price = getOrderShopPriceVnd(o), back = d ? Math.round(price * Math.max(0, t - d) / t) : 0;\n      if (!held) return `<div class=\"partner-banner\">⚠️ <span>Đã giao ${d}/${t} R$ nhưng đã hoàn đủ ${fmtVnd(price)}. Đúng ra chỉ hoàn ${fmtVnd(back)}, <b>hoàn dư ${fmtVnd(price - back)}</b></span></div>`;\n      return `<div class=\"partner-banner\"><span>💰 ${d ? `Đã giao ${d}/${t} R$. <b>Cần hoàn ${fmtVnd(back)}</b> (shop giữ ${fmtVnd(price - back)})` : \"Giao một phần, chưa rõ số lượng\"}</span><button class=\"btn btn-sm btn-ok\" type=\"button\" onclick=\"adminPartialRefund('${escapeAttr(code)}',${back},this)\">💸 Hoàn tiền</button></div>`;\n    }\n    window.adminPartialRefund = async function (code, suggested, btn) {\n      const v = prompt(`Số tiền hoàn cho đơn ${code} (đ):`, suggested || \"\");\n      if (v === null) return;\n      const amount = Number(v.replace(/\\D/g, \"\"));\n      if (!amount || !confirm(`Hoàn ${fmtVnd(amount)} vào ví khách?`)) return;\n      btn.disabled = true;\n      try {\n        const res = await fetch(`${getBaseUrl()}/api/admin/orders/manual`, { method: \"POST\", headers: Object.assign({ \"Content-Type\": \"application/json\" }, getAuthHeaders()), body: JSON.stringify({ order_code: code, action: \"partial\", amount }) });\n        const data = await res.json().catch(() => ({}));\n        alert(data.message || \"Không xử lý được đơn.\");\n        glbOrders = await fetchGlbOrders();\n        renderOrders();\n      } catch { alert(\"Lỗi mạng, hãy tải lại và kiểm tra.\"); }\n      btn.disabled = false;\n    };\n\n    function moneyBox(o) {\n      const st = statusCategory(o.status), m = orderMoney(o);\n      if (Number(o.refunded) || st === \"fail\") return `<div class=\"money none\">Đơn lỗi hoặc đã hoàn tiền nên không tính lời</div>`;\n      return m ? moneyHtml(m, st !== \"done\") : `<div class=\"money none\">Chưa có giá vốn cho đơn này</div>`;\n    }\n\n    function getUserGlbSummary(username) {\n      const target = String(username || \"\").toLowerCase();\n      let count = 0, spent = 0;\n      for (const o of glbOrders) {\n        const webU = String(o.web_username || o.account_username || \"\").toLowerCase();\n        const rbxU = String(o.username || \"\").toLowerCase();\n        if (webU === target || rbxU === target) {\n          count++;\n          if (!Number(o.refunded) && statusCategory(o.status) !== \"fail\") spent += getOrderShopPriceVnd(o);\n        }\n      }\n      return { count, spent };\n    }\n\n    async function fetchUsers() {\n      const res = await fetch(`${getBaseUrl()}/api/admin/users?limit=2000`, { headers: getAuthHeaders() });\n      const data = await res.json();\n      if (!res.ok || data?.status === false) throw new Error(data?.message || `HTTP ${res.status}`);\n      return extractListFromPayload(data, [\"users\", \"data.users\", \"data\"]);\n    }\n\n    async function fetchGlbOrders(forceSync = false) {\n      // Admin order list is read-only from Shop Miyano D1/KV; never import partner-wide transactions.\n      const res = await fetch(`${getBaseUrl()}/api/admin/orders?limit=500`, { headers: getAuthHeaders() });\n      const data = await res.json();\n      if (!res.ok || data?.status === false) throw new Error(data?.message || `HTTP ${res.status}`);\n      const rows = extractListFromPayload(data, [\"orders\", \"data.orders\", \"data\"]);\n      // Defensive UI filter in case an older Worker/KV response still contains partner-feed artifacts.\n      return rows.filter(o => {\n        const owners = [o.web_username, o.account_username, o.owner_username, o.username, o.customer_username]\n          .map(v => String(v ?? \"\").replace(/^@+/, \"\").trim().toLowerCase());\n        const code = String(o.order_code || o.partner_order_code || o.code || \"\").trim();\n        const robux = Number(o.robux_amount ?? o.robux ?? o.amount ?? 0);\n        const price = Number(o.shop_price_vnd ?? o.price_vnd ?? o.total_vnd ?? 0);\n        const type = String(o.service_type || o.order_type || o.type || \"\").toLowerCase();\n        const primaryOwner = String(o.web_username || o.account_username || o.owner_username || \"\").replace(/^@+/, \"\").trim().toLowerCase();\n        if (owners.includes(\"partner_sync\") || [\"\", \"guest\", \"undefined\", \"null\"].includes(primaryOwner)) return false;\n        if (/^TX[0-9A-F]{8}$/i.test(code) || /^err_/i.test(code)) return false;\n        if (robux < 0 || price <= 0) return false;\n        if (/deposit|topup|nap|transaction/.test(type)) return false;\n        return true;\n      });\n    }\n\n    async function fetchCards() {\n      const res = await fetch(`${getBaseUrl()}/api/admin/cards`, { headers: getAuthHeaders() });\n      const data = await res.json();\n      if (!res.ok || data?.status === false) return [];\n      return extractListFromPayload(data, [\"cards\", \"data.cards\", \"data\"]);\n    }\n\n    async function fetchDeposits() {\n      const res = await fetch(`${getBaseUrl()}/api/admin/sepay/deposits?limit=200`, { headers: getAuthHeaders() });\n      const data = await res.json().catch(() => ({}));\n      if (!res.ok || data?.status === false) throw new Error(data?.message || `HTTP ${res.status} — hãy deploy bản Worker mới`);\n      return extractListFromPayload(data, [\"deposits\", \"data.deposits\"]);\n    }\n\n    async function refreshDeposits() {\n      try {\n        allDeposits = await fetchDeposits();\n        depositsError = \"\";\n        depositsLoadedAt = Date.now();\n      } catch (e) {\n        depositsError = e?.message || \"Lỗi kết nối\";\n      }\n      renderDeposits();\n    }\n\n    async function fetchPartnerMe() {\n      try {\n        const res = await fetch(`${getBaseUrl()}/api/admin/partner/me`, { headers: getAuthHeaders() });\n        if (!res.ok) return null;\n        const data = await res.json();\n        return data?.data || null;\n      } catch { return null; }\n    }\n\n    // Doanh thu trong ngày theo giờ Việt Nam, tự về 0đ lúc 00:00\n    let revenueDay = \"\";\n    const vnToday = () => new Date(Date.now() + 7 * 3600000).toISOString().slice(0, 10);\n    // ===== TỔNG QUAN =====\n    let dash = [], dashMs = null, range = \"7\";\n    const dayOf = (t) => { const n = Date.parse(t); return Number.isFinite(n) ? new Date(n + 7 * 3600000).toISOString().slice(0, 10) : \"\"; };\n    const ago = (i) => dayOf(Date.now() - i * 86400000 > 0 ? new Date(Date.now() - i * 86400000).toISOString() : \"\");\n    const dm = (d) => d.slice(8) + \"/\" + d.slice(5, 7);\n    const $id = (i) => document.getElementById(i);\n    const line = (v, w, h, max) => v.map((x, i) => `${(i * w / Math.max(v.length - 1, 1)).toFixed(1)},${(h - 2 - Math.max(x, 0) / max * (h - 6)).toFixed(1)}`).join(\" \");\n    function kpi(id, values, money) {\n      const t = values[6], y = values[5], f = (v) => money ? fmtVnd(v) : v;\n      $id(id === \"kRev\" ? \"statBalance\" : id + \"V\").textContent = f(t);\n      $id(id).innerHTML = (y > 0 ? `<span class=\"${t >= y ? \"up\" : \"down\"}\">${t >= y ? \"▲\" : \"▼\"} ${Math.abs((t - y) / y * 100).toFixed(1)}%</span>` : \"\") + `Cả hôm qua: ${f(y)}`;\n      $id(id + \"S\").innerHTML = `<polyline points=\"${line(values, 100, 30, Math.max(...values, 1))}\"/>`;\n    }\n    const short = (v) => v >= 1e6 ? +(v / 1e6).toFixed(1) + \"tr\" : v >= 1e3 ? Math.round(v / 1e3) + \"k\" : String(Math.round(v));\n    function renderChart() {\n      const today = ago(0), by = Object.fromEntries(dash.map((r) => [r.d, r]));\n      let keys;\n      if (range === \"y\") keys = Array.from({ length: 12 }, (_, i) => { const d = new Date(today.slice(0, 7) + \"-15\"); d.setUTCMonth(d.getUTCMonth() - 11 + i); return d.toISOString().slice(0, 7); });\n      else { const n = range === \"m\" ? Number(today.slice(8)) : Number(range); keys = Array.from({ length: n }, (_, i) => ago(n - 1 - i)); }\n      const sum = (k, f) => range === \"y\" ? dash.filter((r) => r.d.startsWith(k)).reduce((s, r) => s + r[f], 0) : (by[k]?.[f] || 0);\n      const a = keys.map((k) => sum(k, \"rev\")), b = keys.map((k) => sum(k, \"profit\")), max = Math.max(...a, ...b, 1);\n      const label = (k) => range === \"y\" ? `${k.slice(5)}/${k.slice(0, 4)}` : dm(k);\n      const n = keys.length, ta = a.reduce((s, x) => s + x, 0), tb = b.reduce((s, x) => s + x, 0);\n      const box = (t, v) => `<div>${t}<b>${fmtVnd(v)}</b></div>`;\n      const ticks = [...new Set([0, 1, 2, 3].map((i) => Math.round(i * (n - 1) / 3)))];\n      $id(\"ovChart\").innerHTML = `<div class=\"sum\">${box(\"Tổng doanh thu\", ta)}${box(\"Tổng lãi\", tb)}${box(range === \"y\" ? \"TB mỗi tháng\" : \"TB mỗi ngày\", Math.round(ta / n))}</div><div class=\"plot\"><div class=\"yax\"><span>${short(max)}</span><span>${short(max / 2)}</span><span>0</span></div><svg viewBox=\"0 0 600 180\" preserveAspectRatio=\"none\">${[4, 91, 178].map((y) => `<line class=\"gl\" x1=\"0\" x2=\"600\" y1=\"${y}\" y2=\"${y}\"/>`).join(\"\")}<polygon points=\"0,180 ${line(a, 600, 180, max)} 600,180\"/><polyline class=\"r\" points=\"${line(a, 600, 180, max)}\"/><polyline class=\"l\" points=\"${line(b, 600, 180, max)}\"/><line id=\"ovG\" class=\"gl\" y1=\"0\" y2=\"180\"/></svg></div><div class=\"ax\">${ticks.map((i) => `<span>${label(keys[i])}</span>`).join(\"\")}</div>`;\n      const show = (i) => {\n        const x = i * 600 / Math.max(n - 1, 1);\n        $id(\"ovG\").setAttribute(\"x1\", x); $id(\"ovG\").setAttribute(\"x2\", x);\n        $id(\"ovTip\").innerHTML = `<b>${label(keys[i])}</b><br><span style=\"color:#a394ff\">● Doanh thu ${fmtVnd(a[i])}</span><br><span style=\"color:#3ddc97\">● Lãi ${fmtVnd(b[i])}</span>`;\n      };\n      $id(\"ovChart\").querySelector(\"svg\").onpointerdown = (e) => { const r = e.currentTarget.getBoundingClientRect(); show(Math.max(0, Math.min(n - 1, Math.round((e.clientX - r.left) / r.width * (n - 1))))); };\n      show(n - 1);\n    }\n    var pfData = null, pfCosts = {}, pfPlans = [], pfDays = 0, pfType = \"robux\", pfShow = 5;\n    const PF_NAMES = { robux: \"Robux\", vsp: \"VSPhone\", blox: \"Acc Roblox\" };\n    let prDirty = false, prPct = 25, prFollow = false;\n    function prTop(d) {\n      prFollow = Boolean(d.follow);\n      const mode = `<div class=\"seg\" style=\"grid-template-columns:1fr 1fr;margin-bottom:10px\"><button type=\"button\" data-follow=\"0\" class=\"${prFollow ? \"\" : \"on\"}\">Admin set giá</button><button type=\"button\" data-follow=\"1\" class=\"${prFollow ? \"on\" : \"\"}\">Tự set giá</button></div>`;\n      const note = d.stale ? \"⚠️ Chưa dò được giá mới từ hệ thống.\" : \"✅ Giá hệ thống dò lúc \" + new Date(d.rates_at).toLocaleTimeString(\"vi-VN\") + \".\";\n      return mode + (prFollow ? `<p class=\"note\">${note} Robux đang tự set, lời từ 2.000đ mỗi 50 R$.</p>` : prTopManual(d));\n    }\n    async function setFollow(on) {\n      if (on && !confirm(\"Bật tự set giá? Giá Robux sẽ đổi ngay theo giá hệ thống, lời từ 2.000đ mỗi 50 R$.\")) return;\n      try {\n        const res = await fetch(`${getBaseUrl()}/api/admin/prices`, { method: \"POST\", headers: getAuthHeaders(), body: JSON.stringify({ follow: on }) });\n        const data = await res.json();\n        if (!data.status) return showToast(data.message || \"Lưu lỗi\", true);\n        showToast(on ? \"✅ Đã bật tự set giá\" : \"✅ Đã chuyển sang admin set giá\");\n        prDirty = false; loadPrices();\n      } catch { showToast(\"Lưu lỗi, thử lại.\", true); }\n    }\n    function prTopManual(d) {\n      const at = d.rates_at ? new Date(d.rates_at).toLocaleTimeString(\"vi-VN\") : \"\";\n      return `<p class=\"note\">${d.stale ? \"⚠️ Chưa dò được giá mới từ hệ thống \" + at : \"✅ Giá vốn hệ thống dò lúc \" + at}</p><div class=\"seg\" style=\"grid-template-columns:repeat(3,1fr)\">${[[15, \"Rẻ\"], [25, \"Vừa\"], [35, \"Lời cao\"]].map(([v, t]) => `<button type=\"button\" data-pct=\"${v}\" class=\"${v === prPct ? \"on\" : \"\"}\">${t} ${v}%</button>`).join(\"\")}</div><button type=\"button\" class=\"btn\" id=\"prAll\" style=\"width:100%;margin-bottom:12px\">✨ Áp dụng tất cả giá đề cử</button>`;\n    }\n    setInterval(() => { if (activeAdminMode === \"price\" && !document.hidden && document.activeElement?.tagName !== \"INPUT\") loadPrices(); }, 60000);\n    function svcBtn(key, off) {\nreturn `<button type=\"button\" class=\"svc${off ? \" off\" : \"\"}\" data-svc=\"${key}\" data-off=\"${off ? 1 : 0}\">${off ? \"▶ Mở lại (đang đóng)\" : \"⏸ Tạm đóng\"}</button>`;\n}\ndocument.addEventListener(\"click\", async (e) => {\nconst b = e.target.closest(\".svc\"); if (!b) return;\nconst on = b.dataset.off !== \"1\";\nif (!confirm(on ? \"Tạm đóng dịch vụ này? Khách sẽ không mua được.\" : \"Mở lại dịch vụ này cho khách mua?\")) return;\nb.disabled = true;\ntry {\nconst d = await (await fetch(`${getBaseUrl()}/api/admin/prices`, { method: \"POST\", headers: { ...getAuthHeaders(), \"Content-Type\": \"application/json\" }, body: JSON.stringify({ close: { key: b.dataset.svc, on } }) })).json();\nif (!d.status) throw new Error(d.message);\nb.outerHTML = svcBtn(b.dataset.svc, on);\n} catch (err) { b.disabled = false; alert(\"Chưa lưu được: \" + (err.message || \"lỗi mạng\")); }\n});\nasync function loadPrices() {\n      if (prDirty) return;\n      try {\n        const d = await (await fetch(`${getBaseUrl()}/api/admin/prices`, { headers: getAuthHeaders() })).json();\n        if (!d.status) throw 0;\n        const th = d.threshold.toLocaleString(\"vi-VN\");\n        $id(\"prBox\").innerHTML = prTop(d) + [[\"plus\", \"⚡ Robux 1s\"], [\"120h\", \"⏳ Robux 120h\"]].map(([key, name]) => `<div class=\"prc\"><h4>${name}${svcBtn(key, d.closed?.[key])}</h4>` +\n          Object.entries(d.rows[key]).map(([n, r]) => `<div class=\"prs\" data-cost=\"${r.cost50}\"><b>Nguồn ${n} <span>vốn ${r.cost50.toLocaleString(\"vi-VN\")}đ / 50</span></b>` +\n            [[\"s\", `Đơn dưới ${th} R$`, \"\"], [\"b\", `Đơn từ ${th} R$`, d.threshold]].map(([t, label, from]) =>\n              `<div class=\"prt\" data-from=\"${from}\"><span>${label}</span><label>Giá (đ)<input class=\"input\" type=\"number\" inputmode=\"numeric\" data-k=\"${key}:${n}:${t}\" value=\"${r[t].set ?? \"\"}\" placeholder=\"${r[t].auto}\"></label><label>Số Robux bán<input class=\"input\" type=\"number\" inputmode=\"numeric\" data-k=\"${key}:${n}:${t}q\" value=\"${r[t].qty ?? \"\"}\" placeholder=\"50\"></label><small></small></div>`).join(\"\") +\n            `<label class=\"prm\">Số Robux mua tối thiểu<input class=\"input\" type=\"number\" inputmode=\"numeric\" data-k=\"${key}:${n}:min\" value=\"${r.min ?? \"\"}\" placeholder=\"${d.min[key]}\"></label></div>`).join(\"\") + `</div>`).join(\"\") +\n          `<div class=\"prc\"><h4>📱 VSPhone${svcBtn(\"vsp\", d.closed?.vsp)}</h4><div class=\"prs\">` +\n          Object.entries(d.vsp).map(([id, p]) => `<div class=\"prv\" data-cost=\"${p.cost ?? \"\"}\"><label>${p.label}<input class=\"input\" type=\"number\" inputmode=\"numeric\" data-k=\"vsp:${id}\" value=\"${p.set ?? \"\"}\" placeholder=\"${p.auto}\"></label><small></small></div>`).join(\"\") + `</div></div>` +\n          `<button type=\"button\" class=\"btn btn-primary\" id=\"prSave\">Lưu giá bán</button><p class=\"note\" id=\"prMsg\"></p>`;\n        document.querySelectorAll(\"#prBox .prt, #prBox .prv\").forEach(prHint);\n      } catch { $id(\"prBox\").textContent = \"Không tải được giá. Bấm lại mục Giá bán để thử.\"; }\n    }\n    function prHint(box) {\n      if (box.classList.contains(\"prv\")) return vspHint(box);\n      const row = box.closest(\".prs\"), [pi, qi] = box.querySelectorAll(\"input\"), mi = row.querySelector(\".prm input\");\n      const fm = (v) => Math.round(v).toLocaleString(\"vi-VN\");\n      const qty = Number(qi.value || qi.placeholder);\n      if (prFollow) { pi.disabled = true; pi.value = Math.ceil((Number(row.dataset.cost) + 2000) * qty / 50 / 500 - 1e-9) * 500; }\n      const price = Number(pi.value || pi.placeholder), min = Number(mi.value || mi.placeholder);\n      const sample = Math.max(Number(box.dataset.from), min), gain = price - Number(row.dataset.cost) * qty / 50;\n      const out = box.querySelector(\"small\");\n      out.className = gain < 0 ? \"bad\" : \"ok\";\n      out.innerHTML = `${prFollow ? \"Tự set\" : pi.value || qi.value ? \"Bạn đặt\" : \"Tự động\"}: ${fm(qty)} R$ = ${fm(price)}đ<br>Mua ${fm(sample)} R$ = ${fm(Math.ceil(price / qty * sample - 1e-6))}đ<br>${gain < 0 ? \"LỖ\" : \"Lời\"} ${fm(Math.abs(gain))}đ mỗi ${fm(qty)}`;\n      if (prFollow) return;\n      const cost = Number(row.dataset.cost) * qty / 50, pct = Number(box.dataset.from) ? prPct - 5 : prPct;\n      const sug = Math.ceil(cost * (1 + pct / 100) / 500 - 1e-9) * 500;\n      out.innerHTML += `<br><button type=\"button\" class=\"btn btn-sm prsug\" data-v=\"${sug}\" style=\"width:100%;margin-top:4px\">💡 Dùng ${fm(sug)}đ<br>lời ${fm(sug - cost)}đ</button>`;\n    }\n    function vspHint(box) {\n      const input = box.querySelector(\"input\"), price = Number(input.value || input.placeholder);\n      const gain = box.dataset.cost === \"\" ? null : price - Number(box.dataset.cost), fm = (v) => Math.round(v).toLocaleString(\"vi-VN\");\n      const out = box.querySelector(\"small\");\n      out.className = gain < 0 ? \"bad\" : \"ok\";\n      out.innerHTML = `${input.value ? \"Bạn đặt\" : \"Mặc định\"}: ${fm(price)}đ / mã<br>${gain === null ? \"Chưa nhập giá vốn\" : `${gain < 0 ? \"LỖ\" : \"Lời\"} ${fm(Math.abs(gain))}đ mỗi mã`}`;\n      if (box.dataset.cost === \"\") { out.innerHTML += \"<br>Nhập giá vốn ở Tổng quan để có đề cử\"; return; }\n      const cost = Number(box.dataset.cost), sug = Math.ceil(cost * (1 + prPct / 100) / 500 - 1e-9) * 500;\n      out.innerHTML += `<br><button type=\"button\" class=\"btn btn-sm prsug\" data-v=\"${sug}\" style=\"width:100%;margin-top:4px\">💡 Dùng ${fm(sug)}đ<br>lời ${fm(sug - cost)}đ</button>`;\n    }\n    document.addEventListener(\"input\", (e) => {\n      if (!e.target.closest(\"#prBox\")) return;\n      prDirty = true; e.target.closest(\".prs\").querySelectorAll(\".prt, .prv\").forEach(prHint);\n      const s = $id(\"prSave\"); s.dataset.sure = \"\"; s.textContent = \"Lưu giá bán\";\n    });\n    document.addEventListener(\"click\", (e) => {\n      const b = e.target.closest(\"#prBox button\");\n      if (!b) return;\n      if (b.dataset.follow !== undefined) {\n        setFollow(b.dataset.follow === \"1\");\n      } else if (b.dataset.pct) {\n        prPct = Number(b.dataset.pct);\n        b.parentNode.querySelectorAll(\"button\").forEach((x) => x.classList.toggle(\"on\", x === b));\n        document.querySelectorAll(\"#prBox .prt, #prBox .prv\").forEach(prHint);\n      } else if (b.id === \"prAll\" || b.classList.contains(\"prsug\")) {\n        const all = b.id === \"prAll\";\n        if (all && !confirm(\"Lưu luôn giá đề cử cho tất cả Robux và VSPhone?\")) return;\n        const list = all ? [...document.querySelectorAll(\"#prBox .prsug\")] : [b];\n        list.map((x) => [x.closest(\".prt, .prv\").querySelector(\"input\"), x.dataset.v]).forEach(([i, v]) => { i.value = v; i.dispatchEvent(new Event(\"input\", { bubbles: true })); });\n        if (all) $id(\"prSave\").click(); else showToast(\"Đã điền giá đề cử, bấm Lưu giá bán để áp dụng\");\n      }\n    });\n    document.addEventListener(\"click\", async (e) => {\n      if (e.target.id !== \"prSave\") return;\n      const btn = e.target, prices = {}, loss = Boolean(document.querySelector(\"#prBox small.bad\"));\n      document.querySelectorAll(\"#prBox input:not(:disabled)\").forEach((i) => { prices[i.dataset.k] = i.value; });\n      if (loss && btn.dataset.sure !== \"1\") { btn.dataset.sure = \"1\"; btn.textContent = \"Có giá thấp hơn vốn! Bấm lần nữa để vẫn lưu\"; return; }\n      try {\n        const d = await (await fetch(`${getBaseUrl()}/api/admin/prices`, { method: \"POST\", headers: { ...getAuthHeaders(), \"Content-Type\": \"application/json\" }, body: JSON.stringify({ prices }) })).json();\n        if (!d.status) { $id(\"prMsg\").textContent = d.message || \"Lưu lỗi.\"; showToast(d.message || \"Lưu lỗi.\", true); return; }\n        prDirty = false; await loadPrices(); $id(\"prMsg\").textContent = \"✅ Đã lưu. Đơn mới tính theo cài đặt này ngay.\"; showToast(\"✅ Đã lưu giá bán\");\n      } catch { $id(\"prMsg\").textContent = \"Lưu lỗi, thử lại.\"; showToast(\"Lưu lỗi, thử lại.\", true); }\n    });\n    function renderProfit() {\n      if (!pfData) return;\n      const yest = pfDays < 0 ? ago(1) : \"\", from = pfDays > 0 ? ago(pfDays - 1) : \"\", list = pfData.filter((o) => yest ? dayOf(o.t) === yest : dayOf(o.t) >= from);\n      const fm = (v) => v.toLocaleString(\"vi-VN\"), all = { p: 0, c: 0 };\n      const when = (t) => new Date(t).toLocaleString(\"vi-VN\", { hour: \"2-digit\", minute: \"2-digit\", day: \"2-digit\", month: \"2-digit\" });\n      let miss = 0;\n      const trs = Object.keys(PF_NAMES).map((y) => {\n        const mine = list.filter((o) => o.y === y), known = mine.filter((o) => o.c !== null);\n        const p = known.reduce((s, o) => s + o.p, 0), c = known.reduce((s, o) => s + o.c, 0);\n        all.p += p; all.c += c; miss += mine.length - known.length;\n        const cells = mine.length && !known.length ? `<td colspan=\"3\">chưa có giá vốn</td>` : `<td>${fm(p)}</td><td>${fm(c)}</td><td class=\"g\">${fm(p - c)}</td>`;\n        return `<tr><td>${PF_NAMES[y]}<small>${mine.length} đơn</small></td>${cells}</tr>`;\n      }).join(\"\");\n      const rows = list.filter((o) => o.y === pfType);\n      $id(\"pfBox\").innerHTML = `<table class=\"pft\"><tr><th>Loại (đ)</th><th>Khách trả</th><th>Mình trả</th><th>Lời</th></tr>${trs}<tr class=\"tt\"><td>Tổng</td><td>${fm(all.p)}</td><td>${fm(all.c)}</td><td class=\"g\">${fm(all.p - all.c)}</td></tr></table>` +\n        (miss ? `<p class=\"note\">${miss} đơn chưa có giá vốn nên chưa cộng vào bảng</p>` : \"\") +\n        `<div class=\"seg\" id=\"pfType\">${Object.keys(PF_NAMES).map((y) => `<button type=\"button\" data-y=\"${y}\" class=\"${y === pfType ? \"on\" : \"\"}\">${PF_NAMES[y]}</button>`).join(\"\")}</div>` +\n        (rows.slice(0, pfShow).map((o) => `<div class=\"pf\"><p><b>${escapeHtml(o.l)}</b> @${escapeHtml(o.u || \"\")} <span>${when(o.t)}</span></p>${o.c === null ? `<div class=\"money none\">Khách trả ${fmtVnd(o.p)}, chưa có giá vốn</div>` : moneyHtml({ paid: o.p, cost: o.c, gain: o.p - o.c })}</div>`).join(\"\") || `<p class=\"note\">Chưa có đơn hoàn tất.</p>`) +\n        (rows.length > pfShow ? `<button type=\"button\" class=\"btn\" id=\"pfMore\">Xem thêm đơn</button>` : \"\");\n    }\n    function pfForm() {\n      const fields = [...pfPlans.map((p) => [\"vsp:\" + p.id, `VSPhone ${p.label} (mỗi gói)`]), [\"blox\", \"Acc Roblox (mỗi acc)\"]];\n      $id(\"pfInputs\").innerHTML = fields.map(([k, t]) => `<label>${escapeHtml(t)}<input class=\"input\" type=\"number\" inputmode=\"numeric\" min=\"0\" data-k=\"${k}\" value=\"${pfCosts[k] ?? \"\"}\" placeholder=\"đ\"></label>`).join(\"\");\n      if (!Object.keys(pfCosts).length) $id(\"pfCost\").open = true;\n    }\n    function mergeProfit() {\n      const day = {};\n      pfData.forEach((o) => { if (o.c !== null) { const d = dayOf(o.t); day[d] = (day[d] || 0) + o.p - o.c; } });\n      dash.forEach((r) => { r.profit = day[r.d] || 0; delete day[r.d]; });\n      Object.entries(day).forEach(([d, v]) => dash.push({ d, rev: 0, profit: v }));\n    }\n    document.addEventListener(\"click\", async (e) => {\n      const b = e.target.closest(\"#pfSeg button, #pfType button\");\n      if (b) {\n        if (b.dataset.y) pfType = b.dataset.y;\n        else { pfDays = Number(b.dataset.p); b.parentNode.querySelectorAll(\"button\").forEach((x) => x.classList.toggle(\"on\", x === b)); }\n        pfShow = 5; renderProfit();\n      } else if (e.target.id === \"pfMore\") { pfShow += 10; renderProfit(); }\n      else if (e.target.id === \"pfSave\") {\n        const btn = e.target, costs = {};\n        document.querySelectorAll(\"#pfInputs input\").forEach((i) => { costs[i.dataset.k] = i.value; });\n        try {\n          const r = await fetch(`${getBaseUrl()}/api/admin/profit`, { method: \"POST\", headers: { ...getAuthHeaders(), \"Content-Type\": \"application/json\" }, body: JSON.stringify({ costs }) });\n          if (!(await r.json()).status) throw 0;\n          btn.textContent = \"Lưu giá vốn\"; $id(\"pfCost\").open = false; await loadRevenue();\n        } catch { btn.textContent = \"Lưu lỗi, bấm thử lại\"; }\n      }\n    });\n    function renderOverview() {\n      renderProfit();\n      const week = [6, 5, 4, 3, 2, 1, 0].map(ago), by = Object.fromEntries(dash.map((r) => [r.d, r]));\n      kpi(\"kRev\", week.map((d) => by[d]?.rev || 0), true);\n      kpi(\"kProfit\", week.map((d) => by[d]?.profit || 0), true);\n      kpi(\"kOrders\", week.map((d) => glbOrders.filter((o) => dayOf(o.created_at) === d).length));\n      kpi(\"kNew\", week.map((d) => allUsers.filter((u) => dayOf(u.created_at) === d).length));\n      renderChart();\n      const rows = (list, empty) => list.join(\"\") || `<p>${empty}</p>`;\n      const row = (a, b, c = \"\") => `<div class=\"rw\"><span>${a}</span><span class=\"${c}\">${b}</span></div>`;\n      $id(\"ovSys\").innerHTML = row(\"API Worker\", dashMs === null ? \"Đang kiểm tra\" : `● Trực tuyến ${dashMs}ms`, \"ok\") + row(\"Database\", dashMs === null ? \"…\" : \"● Đọc được\", \"ok\") +\n        row(\"Nạp SePay gần nhất\", allDeposits[0] ? new Date(allDeposits[0].created_at).toLocaleString(\"vi-VN\") : \"Chưa tải\") + row(\"Nguồn hệ thống\", escapeHtml($id(\"statPartner\").textContent));\n      const newest = [...glbOrders].sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 8);\n      const kind = (o) => { const t = String(o.order_type || o.service_type || \"\"); return t === \"blox\" ? \"Acc Blox\" : /vsp/i.test(t) ? \"VSPhone\" : /gamepass/.test(t) ? \"Gamepass\" : /120/.test(t) ? \"Robux 120H\" : \"Robux Plus\"; };\n      $id(\"ovRecent\").innerHTML = rows(newest.map((o) => { const c = o.order_type === \"blox\" ? \"done\" : statusCategory(o.status); return row(`${escapeHtml(o.order_code)}<small>${escapeHtml(o.web_username || \"\")} • ${fmtVnd(getOrderShopPriceVnd(o))}</small><small>${kind(o)} • ${new Date(o.created_at).toLocaleString(\"vi-VN\", { hour: \"2-digit\", minute: \"2-digit\", day: \"2-digit\", month: \"2-digit\" })}</small>`, c === \"done\" ? \"Thành công\" : c === \"fail\" ? \"Thất bại\" : \"Đang xử lý\", \"tag \" + c); }), \"Chưa có đơn.\");\n      const src = { \"Robux Plus\": 0, \"Robux 120H\": 0, \"VSPhone\": 0, \"Acc Blox\": 0 };\n      glbOrders.forEach((o) => { const t = String(o.order_type || o.service_type || \"\"); if (t !== \"blox\" && statusCategory(o.status) !== \"done\") return; src[t === \"blox\" ? \"Acc Blox\" : /vsp/i.test(t) ? \"VSPhone\" : /gamepass/.test(t) ? \"Gamepass\" : /120/.test(t) ? \"Robux 120H\" : \"Robux Plus\"] += getOrderShopPriceVnd(o); });\n      const total = Object.values(src).reduce((s, x) => s + x, 0) || 1, col = [\"#8b5cf6\", \"#3b82f6\", \"#f59e0b\", \"#22c55e\"];\n      let at = 0;\n      const stops = Object.values(src).map((v, i) => `${col[i]} ${at}% ${at += v / total * 100}%`).join(\",\");\n      $id(\"ovSrc\").innerHTML = `<div class=\"dw\"><div class=\"donut\" style=\"background:conic-gradient(${stops})\"></div><span><b>${short(Object.values(src).reduce((s, x) => s + x, 0))}</b>tổng tiền đơn</span></div>` + Object.entries(src).map(([k, v], i) => row(`<em style=\"color:${col[i]}\">●</em> ${k}`, `${Math.round(v / total * 100)}%<small>${fmtVnd(v)}</small>`)).join(\"\");\n      const top = [...allUsers].sort((a, b) => Number(b.total_deposited || 0) - Number(a.total_deposited || 0)).slice(0, 5), best = Number(top[0]?.total_deposited) || 1;\n      $id(\"ovTop\").innerHTML = rows(top.map((u, i) => row(`${[\"🥇\", \"🥈\", \"🥉\"][i] || i + 1 + \".\"} ${escapeHtml(u.username)}<i class=\"bar\" style=\"width:${Math.round(Number(u.total_deposited || 0) / best * 100)}%\"></i>`, fmtVnd(u.total_deposited)).replace('class=\"rw\"', 'class=\"rw top\"')), \"Chưa có khách.\");\n      const al = [];\n      glbOrders.filter((o) => o.order_type !== \"blox\" && statusCategory(o.status) === \"proc\" && Date.now() - Date.parse(o.created_at) > 600000).slice(0, 4).forEach((o) => al.push(row(`🟡 Đơn ${escapeHtml(o.order_code)} đang xử lý quá 10 phút<small>${escapeHtml(o.web_username || \"\")} • đã chờ ${Math.floor((Date.now() - Date.parse(o.created_at)) / 60000)} phút</small>`, `<a onclick=\"selectAdminMode('orders')\">Xem</a>`)));\n      const un = allDeposits.filter((d) => String(d.status).toLowerCase() === \"unmatched\").length;\n      const cards = allCards.filter((c) => String(c.status || \"pending\").toLowerCase() === \"pending\").length;\n      if (un) al.push(row(`🔴 ${un} giao dịch nạp chưa được cộng`, `<a onclick=\"selectAdminMode('sepay')\">Xem</a>`));\n      if (cards) al.push(row(`🔵 ${cards} thẻ cào chờ duyệt`, `<a onclick=\"selectAdminMode('cards')\">Duyệt</a>`));\n      $id(\"ovAlerts\").innerHTML = rows(al, \"✅ Không có việc cần xử lý.\");\n    }\n    setInterval(() => { const c = $id(\"ovClock\"); if (c) c.textContent = new Date().toLocaleString(\"vi-VN\"); }, 1000);\n    document.addEventListener(\"click\", (e) => { const b = e.target.closest(\"#ovSeg button\"); if (!b) return; range = b.dataset.r; b.parentNode.querySelectorAll(\"button\").forEach((x) => x.classList.toggle(\"on\", x === b)); renderChart(); });\n    async function loadRevenue() {\n      try {\n        const t0 = Date.now();\n        const res = await fetch(`${getBaseUrl()}/api/admin/dashboard`, { headers: getAuthHeaders() });\n        const d = await res.json();\n        if (!d.status) return;\n        dashMs = Date.now() - t0; dash = d.data.days; revenueDay = d.data.today;\n        const w = d.data.wallet;\n        $id(\"kWalletV\").textContent = w ? fmtVnd(w.total) : \"Chưa tải được\";\n        $id(\"kWallet\").textContent = w ? `${w.holders} tài khoản còn tiền` : \"Bấm Làm mới để thử lại\";\n        try {\n          const pf = await (await fetch(`${getBaseUrl()}/api/admin/profit`, { headers: getAuthHeaders() })).json();\n          if (pf.status) { pfData = pf.orders; pfCosts = pf.costs; pfPlans = pf.plans; pfForm(); mergeProfit(); renderOrders(); }\n        } catch {}\n        renderOverview();\n      } catch {}\n    }\n    setInterval(() => {\n      if (!revenueDay || revenueDay === vnToday()) return;\n      revenueDay = \"\";\n      document.getElementById(\"statBalance\").textContent = fmtVnd(0);\n      loadRevenue();\n    }, 30000);\n\n    function updateStats() {\n      setTimeout(renderOverview, 0);\n      document.getElementById(\"statUsers\").textContent = allUsers.length;\n      loadRevenue();\n      document.getElementById(\"statOrders\").textContent = glbOrders.length;\n      document.getElementById(\"statRevenue\").textContent = fmtVnd(glbOrders.filter(o => o.order_type === \"blox\" || statusCategory(o.status) === \"done\").reduce((s, o) => s + getOrderShopPriceVnd(o), 0));\n      const pCount = glbOrders.filter(o => o.order_type !== \"blox\" && (o.order_code || o.partner_order_code)).length;\n      const pBal = partnerInfo && partnerInfo.balance !== undefined ? Number(partnerInfo.balance) : null;\n      document.getElementById(\"statPartner\").textContent = pBal !== null && Number.isFinite(pBal) ? `${fmtVnd(pBal)} (${pCount})` : `${pCount} đơn`;\n    }\n\n    window.deleteAllDobiOrders = async function() {\n      const typed = prompt(\"XÓA THẬT toàn bộ đơn của @dobinhl trong D1/KV. Tài khoản và sổ giao dịch ví vẫn được giữ. Nhập chính xác dobinhl để xác nhận:\");\n      if (typed !== \"dobinhl\") { if (typed !== null) showToast(\"Tên xác nhận không khớp; chưa xóa gì.\", true); return; }\n      if (!confirm(\"Xác nhận lần cuối: xóa vĩnh viễn lịch sử đơn Robux, VSPhone và acc Blox Fruit của @dobinhl?\")) return;\n      try {\n        const res = await fetch(`${getBaseUrl()}/api/admin/orders/delete-all`, { method: \"POST\", headers: getAuthHeaders(), body: JSON.stringify({ confirm_username: \"dobinhl\" }) });\n        const data = await res.json().catch(() => ({}));\n        if (!res.ok || data?.status !== true) { showToast(data?.message || `Không xóa được (HTTP ${res.status})`, true); return; }\n        selectedAccountFilter = \"\";\n        showToast(data.message || \"Đã xóa đơn thật của dobinhl.\");\n        await loadAll(false);\n      } catch (e) { showToast(\"Lỗi kết nối; chưa thể xác nhận kết quả xóa.\", true); }\n    };\n\n    function renderUsers() {\n      const q = (document.getElementById(\"userSearchInput\").value || \"\").trim().toLowerCase();\n      const base = userView === \"top\" ? allUsers.filter(u => Number(u.balance) > 0).sort((a, b) => Number(b.balance) - Number(a.balance)) : allUsers;\n      const filtered = base.filter(u => !q || String(u.username || \"\").toLowerCase().includes(q) || String(u.email || \"\").toLowerCase().includes(q) || String(u.id || \"\").includes(q));\n      document.getElementById(\"userCountBadge\").textContent = filtered.length;\n      const box = document.getElementById(\"usersList\");\n      if (!filtered.length) { box.innerHTML = `<div class=\"empty\">Không tìm thấy tài khoản nào.</div>`; return; }\n      box.innerHTML = filtered.map(u => {\n        const uname = String(u.username || \"\");\n        const sum = getUserGlbSummary(uname);\n        const isSel = selectedAccountFilter && selectedAccountFilter.toLowerCase() === uname.toLowerCase();\n        return `\n          <div class=\"user-card ${isSel ? \"selected\" : \"\"}\">\n            <div class=\"user-top\">\n              <div>${userView === \"top\" ? `<b>${[\"🥇\", \"🥈\", \"🥉\"][base.indexOf(u)] || \"#\" + (base.indexOf(u) + 1)}</b> ` : \"\"}<strong>@${escapeHtml(uname)}</strong> ${u.id ? `<span style=\"color:var(--muted);font-size:11px;\">#${escapeHtml(u.id)}</span>` : \"\"}</div>\n              <div style=\"display:flex;align-items:center;gap:5px;flex-wrap:wrap;\">\n                <span class=\"bal-pill\">Số dư: ${fmtVnd(u.balance)}</span>\n                <button class=\"btn btn-sm\" type=\"button\" onclick=\"selectUserOrders('${escapeAttr(uname)}')\">Đơn (${sum.count})</button>\n                <button class=\"btn btn-sm btn-ok\" type=\"button\" onclick=\"openWalletModal('${escapeAttr(uname)}', ${Number(u.balance || 0)})\">+/- Ví</button>\n                <button class=\"btn btn-sm btn-wallet-log\" type=\"button\" onclick=\"openWalletHistory('${escapeAttr(uname)}', ${Number(u.balance || 0)})\">LS mua &amp; ví</button>\n                ${uname.replace(/^@+/, \"\").toLowerCase() === \"dobinhl\" ? `<button class=\"btn btn-sm btn-danger\" type=\"button\" onclick=\"deleteAllDobiOrders()\">🗑 Xóa toàn bộ đơn</button>` : \"\"}\n              </div>\n            </div>\n            <div class=\"user-meta-grid\">\n              <div><strong>Email:</strong> ${escapeHtml(u.email || \"Chưa có\")}</div>\n              <div><strong>Đã nạp:</strong> ${fmtVnd(u.total_deposited || 0)} • <strong>Đã mua:</strong> ${fmtVnd(sum.spent)}</div>\n            </div>\n          </div>\n        `;\n      }).join(\"\");\n    }\n\n    window.adminDecide = async function (code, action, btn) {\n      if (!confirm(action === \"cancel\" ? `Hủy đơn ${code} và hoàn tiền cho khách?\\nHãy kiểm tra chắc hệ thống không giao đơn này.` : `Duyệt hoàn tất đơn ${code}?`)) return;\n      btn.disabled = true;\n      try {\n        const send = async (force) => (await fetch(`${getBaseUrl()}/api/admin/orders/manual`, { method: \"POST\", headers: Object.assign({ \"Content-Type\": \"application/json\" }, getAuthHeaders()), body: JSON.stringify({ order_code: code, action, force }) })).json().catch(() => ({}));\n        let data = await send(false);\n        if (data.needForce && confirm(data.message + \"\\n\\nBạn đã kiểm tra và thấy đơn này ĐÃ HOÀN TIỀN chưa? Chỉ bấm OK nếu chắc chắn, shop sẽ hoàn tiền cho khách.\")) data = await send(true);\n        alert(data.message || \"Không xử lý được đơn.\");\n        glbOrders = await fetchGlbOrders();\n        renderOrders();\n        loadRevenue();\n      } catch (e) { alert(\"Lỗi mạng: \" + e.message); }\n      btn.disabled = false;\n    };\n\n    window.adminDeleteOrder = async function (code, btn) {\n      if (!confirm(`Xoá vĩnh viễn đơn ${code}?\\nXoá đơn KHÔNG hoàn tiền cho khách.`)) return;\n      btn.disabled = true;\n      try {\n        const res = await fetch(`${getBaseUrl()}/api/admin/orders/delete`, { method: \"POST\", headers: getAuthHeaders(), body: JSON.stringify({ order_code: code }) });\n        const data = await res.json().catch(() => ({}));\n        if (!res.ok || data.status !== true) { showToast(data.message || \"Không xoá được đơn\", true); btn.disabled = false; return; }\n        glbOrders = glbOrders.filter(o => String(o.order_code || o.partner_order_code || `#${o.id}`) !== code);\n        renderOrders(); renderUsers(); updateStats();\n        showToast(data.message);\n      } catch (e) { showToast(\"Lỗi mạng, hãy tải lại để kiểm tra\", true); btn.disabled = false; }\n    };\n\n    function stageLabel(k) { return { pending: \"Đang chờ xử lý\", queued: \"Đang xếp hàng\", working: \"Đang làm\" }[k] || \"\"; }\nfunction stageOf(o) { return statusCategory(o.status) === \"proc\" && stageLabel(o.partner_status) ? o.partner_status : \"\"; }\nfunction renderOrders() {\n      const q = (document.getElementById(\"orderSearchInput\").value || \"\").trim().toLowerCase();\n      const stFilter = document.getElementById(\"orderStatusFilter\").value;\n      const typeFilter = document.getElementById(\"orderTypeFilter\").value;\n      const filtered = glbOrders.filter(o => {\n        if (selectedAccountFilter) {\n          const webU = String(o.web_username || o.account_username || \"\").toLowerCase();\n          const rbxU = String(o.username || \"\").toLowerCase();\n          if (webU !== selectedAccountFilter.toLowerCase() && rbxU !== selectedAccountFilter.toLowerCase()) return false;\n        }\n        if (stFilter !== \"all\" && statusCategory(o.status) !== stFilter && stageOf(o) !== stFilter) return false;\n        if (typeFilter !== \"all\" && orderKind(o) !== typeFilter) return false;\n        if (!q) return true;\n        return [o.order_code, o.partner_order_code, o.supplier_trans_id, o.supplier_name, o.supplier_product_name, (o.vsphone_codes || []).join(\" \"), o.web_username, o.username, o.partner_note, o.supplier_content, o.status, ...(o.accounts || []).flatMap(x => [\"blox fruit\", x.username, x.info])].some(v => String(v || \"\").toLowerCase().includes(q));\n      });\n\n      document.getElementById(\"orderCountBadge\").textContent = filtered.length;\n      document.getElementById(\"activeFilterLabel\").textContent = selectedAccountFilter ? `Đơn của @${selectedAccountFilter}` : \"Toàn bộ đơn hàng\";\n      document.getElementById(\"filterBySelectedUserBtn\").style.display = selectedAccountFilter ? \"inline-block\" : \"none\";\n\n      const box = document.getElementById(\"ordersList\");\n      if (!filtered.length) { box.innerHTML = `<div class=\"empty\">Không có đơn hàng nào khớp bộ lọc.</div>`; return; }\n      box.innerHTML = filtered.map(o => {\n        if (o.order_type === \"blox\") return `\n          <div class=\"order-card\" style=\"border-left:4px solid #10b981;\">\n            <div class=\"order-top\">\n              <div style=\"font-size:12.5px;font-weight:700;\"><span class=\"order-code\">${escapeHtml(o.order_code)}</span> • 🍈 ${Number(o.quantity || 0)} acc Blox Fruit</div>\n              <div style=\"display:flex;align-items:center;gap:7px;\"><span class=\"order-price\">${fmtVnd(o.price_vnd)}</span><span class=\"status-tag st-done\">Đã giao</span></div>\n            </div>\n            <div class=\"order-detail-grid\">\n              <div><strong>Khách web:</strong> @${escapeHtml(o.web_username)}</div>\n              <div><strong>Mua lúc:</strong> ${escapeHtml(fmtDate(o.created_at))}</div>\n              ${(o.accounts || []).map((x, i) => `<div style=\"grid-column:1/-1;overflow-wrap:anywhere;\"><strong>Acc #${i + 1}:</strong> ${escapeHtml(x.username)}${x.info ? \" — \" + escapeHtml(x.info) : \"\"}</div>`).join(\"\")}\n            </div>\n            <button class=\"btn btn-sm btn-danger\" type=\"button\" onclick=\"adminDeleteOrder('${escapeAttr(o.order_code)}',this)\">🗑 Xoá đơn</button>\n          </div>`;\n        const code = o.order_code || o.partner_order_code || `#${o.id}`;\n        const cat = statusCategory(o.status);\n        const tagClass = cat === \"done\" ? \"st-done\" : cat === \"fail\" ? \"st-fail\" : \"st-proc\";\n        const note = (cat === \"fail\" ? getAgentContent(o) : \"\") || o.partner_note || \"Chờ phản hồi từ hệ thống\";\n        const imgUrl = getAgentProofImage(o);\n        return `\n          <div class=\"order-card\">\n            <div class=\"order-top\">\n              <div style=\"display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12.5px;font-weight:700;\">\n                <span class=\"order-code\">${escapeHtml(code)}</span>\n                <span>• ${String(o.order_type || \"\").toLowerCase().includes(\"vsphone\") ? `${Number(o.quantity || o.robux_amount || 0)} mã` : `${Number(o.robux_amount || 0)} R$`}</span>\n                <span style=\"color:var(--muted);\">(${orderKind(o) === \"vsphone\" ? \"VSPhone\" : orderKind(o) === \"plus\" ? \"Robux 1s\" : orderKind(o) === \"gamepass\" ? \"Gamepass Blox Fruit\" : \"Robux 120H\"})</span>\n              </div>\n              <div style=\"display:flex;align-items:center;gap:7px;\">\n                <span class=\"order-price\">${fmtVnd(getOrderShopPriceVnd(o))}</span>\n                <span class=\"status-tag ${stageOf(o) ? \"stg-\" + stageOf(o) : tagClass}\">${escapeHtml(stageLabel(stageOf(o)) || formatStatusVi(o.status))}</span>\n              </div>\n            </div>\n            ${moneyBox(o)}\n            ${partialBox(o, code)}\n            <div class=\"order-detail-grid\">\n              <div><strong>Khách web:</strong> @${escapeHtml(o.web_username || o.account_username || \"guest\")}</div>\n              <div><strong>${String(o.order_type || \"\").toLowerCase().includes(\"vsphone\") ? \"Dịch vụ\" : \"Roblox\"}:</strong> ${escapeHtml(String(o.order_type || \"\").toLowerCase().includes(\"vsphone\") ? (o.supplier_product_name || \"VSPhone MS Code\") : (o.roblox_username || o.username || \"-\"))}</div>\n              <div><strong>Hệ thống:</strong> ${escapeHtml(o.supplier_name || o.supplier || \"-\")}</div>${o.service_type === \"bf_gamepass\" ? `<div><strong>Gói:</strong> ${escapeHtml(o.item_name || \"-\")}</div>` : \"\"}\n              <div><strong>Mã đơn hệ thống:</strong> ${escapeHtml(o.partner_order_code || o.supplier_trans_id || o.agency_order_code || o.external_id || (o.service_type === \"bf_gamepass\" ? \"Đơn duyệt tay\" : \"Chưa được hệ thống cấp\"))}</div>\n              ${String(o.order_type || \"\").toLowerCase().includes(\"vsphone\") ? `<div><strong>Mã GD hệ thống:</strong> ${escapeHtml(o.supplier_trans_id || o.partner_order_code || \"Đang chờ\")}</div><div><strong>Gói:</strong> ${escapeHtml(o.supplier_plan_name || \"VSPhone\")}</div><div style=\"grid-column:1/-1;\"><strong>Mã VSPhone:</strong> ${escapeHtml((o.vsphone_codes || []).join(\" | \") || o.supplier_content || \"Đang chờ giao mã\")}</div>` : \"\"}\n              <div><strong>Tạo lúc:</strong> ${escapeHtml(fmtDate(o.created_at))}</div>\n              <div><strong>Cập nhật:</strong> ${escapeHtml(fmtDate(o.updated_at))}</div>\n            </div>\n            <div class=\"partner-banner\">\n              <span>📌 <strong>${o.service_type === \"bf_gamepass\" ? \"Ghi chú đơn\" : `Phản hồi hệ thống (${escapeHtml(o.status || \"pending\")})`}:</strong> ${escapeHtml(note)}</span>\n              ${o.service_type === \"bf_gamepass\" && !(cat === \"proc\" && o.partner_order_code) ? \"\" : `<button class=\"btn btn-sm\" type=\"button\" onclick=\"syncSingleOrderFromPartner('${escapeAttr(code)}')\">🔄 Đồng bộ</button>`}\n${cat === \"proc\" && !Number(o.refunded) ? `${o.service_type === \"bf_gamepass\" ? \"\" : `<button class=\"btn btn-sm btn-ok\" type=\"button\" onclick=\"adminDecide('${escapeAttr(code)}','approve',this)\">✅ Duyệt đơn</button>`}\n<button class=\"btn btn-sm\" style=\"background:#dc2626;color:#fff;\" type=\"button\" onclick=\"adminDecide('${escapeAttr(code)}','cancel',this)\">✖ Hủy đơn</button>` : \"\"}\n<button class=\"btn btn-sm btn-danger\" type=\"button\" onclick=\"adminDeleteOrder('${escapeAttr(code)}',this)\">🗑 Xoá đơn</button>\n            </div>\n            ${imgUrl ? `<div class=\"partner-proof-row\"><img src=\"${escapeAttr(imgUrl)}\" class=\"partner-proof-thumb\" onclick=\"openImageLightbox('${escapeAttr(imgUrl)}')\" /><a href=\"${escapeAttr(imgUrl)}\" target=\"_blank\" rel=\"noopener\" style=\"font-size:12px;font-weight:600;color:var(--accent);\">Xem ảnh bằng chứng ↗</a></div>` : o.service_type === \"bf_gamepass\" ? \"\" : `<div class=\"partner-proof-row\" style=\"font-size:12px;color:var(--muted);\">📷 Hệ thống chưa gửi ảnh bằng chứng.</div>`}\n            <details ${o.service_type === \"bf_gamepass\" ? \"hidden\" : \"\"} style=\"margin-top:9px;border:1px solid var(--border);border-radius:10px;padding:9px 11px;\">\n              <summary style=\"cursor:pointer;font-size:12px;font-weight:700;\">Xem toàn bộ dữ liệu hệ thống trả về</summary>\n              <div style=\"margin-top:8px;font-size:12px;line-height:1.6;\">\n                <div><strong>Mã đơn hệ thống:</strong> ${escapeHtml(o.partner_order_code || o.supplier_trans_id || \"Chưa có\")}</div>\n                <div><strong>Trạng thái hệ thống:</strong> ${escapeHtml(o.partner_status || o.status || \"Chưa có\")}</div>\n                <div><strong>Nội dung hệ thống:</strong> ${escapeHtml(getAgentContent(o) || \"Chưa có nội dung\")}</div>\n                <div><strong>Ảnh bằng chứng:</strong> ${imgUrl ? `<a href=\"${escapeAttr(imgUrl)}\" target=\"_blank\" rel=\"noopener\">Mở ảnh</a>` : \"Không có\"}</div>\n                <pre style=\"white-space:pre-wrap;overflow-wrap:anywhere;max-height:260px;overflow:auto;background:var(--panel);padding:8px;border-radius:7px;\">${escapeHtml(typeof o.raw_response === \"string\" ? o.raw_response : (o.raw_response ? JSON.stringify(o.raw_response, null, 2) : \"Hệ thống chưa trả dữ liệu thô.\"))}</pre>\n              </div>\n            </details>\n          </div>\n        `;\n      }).join(\"\");\n    }\n\n    function fmtAgo(iso) {\n      const t = new Date(iso).getTime();\n      if (!Number.isFinite(t)) return \"\";\n      const m = Math.max(0, Math.round((Date.now() - t) / 60000));\n      if (m < 1) return \"vừa xong\";\n      if (m < 60) return `${m} phút trước`;\n      const h = Math.round(m / 60);\n      if (h < 24) return `${h} giờ trước`;\n      return `${Math.round(h / 24)} ngày trước`;\n    }\n\n    function depStatusInfo(st) {\nif (String(st || \"\").toLowerCase() === \"below_min\") return { cls: \"st-fail\", label: \"Dưới 10k, không cộng\", card: \"unmatched\" };\n      const s = String(st || \"\").toLowerCase();\n      if (s === \"credited\") return { cls: \"st-done\", label: \"Đã cộng ví\", card: \"\" };\n      if (s === \"unmatched\") return { cls: \"st-fail\", label: \"Chưa khớp tài khoản\", card: \"unmatched\" };\n      return { cls: \"st-proc\", label: \"Đang xử lý\", card: \"pending\" };\n    }\n\n    function renderDeposits() {\n      const q = (document.getElementById(\"depSearchInput\").value || \"\").trim().toLowerCase();\n      const stFilter = document.getElementById(\"depStatusFilter\").value;\n      const box = document.getElementById(\"depositsList\");\n      const startOfToday = new Date(); startOfToday.setHours(0, 0, 0, 0);\n      const todayRows = allDeposits.filter(d => String(d.status).toLowerCase() === \"credited\" && new Date(d.created_at).getTime() >= startOfToday.getTime());\n      const todaySum = todayRows.reduce((s, d) => s + Number(d.credited_amount || d.transfer_amount || 0), 0);\n      const unmatched = allDeposits.filter(d => String(d.status).toLowerCase() === \"unmatched\");\n      const unmatchedSum = unmatched.reduce((s, d) => s + Number(d.transfer_amount || 0), 0);\n      document.getElementById(\"depSummary\").innerHTML = `\n        <div class=\"dep-sum-box\"><small>Hôm nay đã cộng</small><b style=\"color:#15803d;\">+${fmtVnd(todaySum)}</b> <small>• ${todayRows.length} giao dịch</small></div>\n        <div class=\"dep-sum-box\"><small>Tổng ${allDeposits.length} GD gần nhất</small><b>${fmtVnd(allDeposits.reduce((s, d) => s + Number(d.credited_amount || 0), 0))}</b> <small>đã cộng</small></div>\n        <div class=\"dep-sum-box\"><small>Chưa khớp tài khoản</small><b style=\"color:${unmatched.length ? \"#b91c1c\" : \"inherit\"};\">${unmatched.length}</b> <small>• ${fmtVnd(unmatchedSum)}</small></div>`;\n      const unBadge = document.getElementById(\"depUnmatchedBadge\");\n      unBadge.textContent = `${unmatched.length} chưa khớp`;\n      unBadge.style.display = unmatched.length ? \"inline-block\" : \"none\";\n      document.getElementById(\"depUpdatedLabel\").textContent = depositsLoadedAt ? `Cập nhật ${new Date(depositsLoadedAt).toLocaleTimeString(\"vi-VN\")} • tự làm mới 60 giây` : \"Tự cập nhật mỗi 60 giây\";\n\n      if (depositsError && !allDeposits.length) {\n        document.getElementById(\"depCountBadge\").textContent = \"0\";\n        box.innerHTML = `<div class=\"empty\">Không tải được danh sách nạp tiền: ${escapeHtml(depositsError)}</div>`;\n        return;\n      }\n      const filtered = allDeposits.filter(d => {\n        if (stFilter !== \"all\" && String(d.status).toLowerCase() !== stFilter) return false;\n        if (!q) return true;\n        const a = d.account || {};\n        return [d.matched_username, a.username, a.email, a.id, d.sepay_tx_id, d.reference_code, d.content, d.gateway, d.transfer_amount].some(v => String(v ?? \"\").toLowerCase().includes(q));\n      });\n      document.getElementById(\"depCountBadge\").textContent = filtered.length;\n      if (!filtered.length) { box.innerHTML = `<div class=\"empty\">Chưa có giao dịch nạp tiền nào khớp bộ lọc.</div>`; return; }\n      box.innerHTML = filtered.map(d => {\n        const st = depStatusInfo(d.status);\n        const amount = Number(d.credited_amount || 0) > 0 ? Number(d.credited_amount) : Number(d.transfer_amount || 0);\n        const isNew = Date.now() - new Date(d.created_at).getTime() < 10 * 60000;\n        const a = d.account;\n        const acc = a ? `\n          <div class=\"dep-acc\">\n            <div class=\"dep-acc-head\">\n              <div><strong>@${escapeHtml(a.username)}</strong> <span style=\"color:var(--muted);font-size:11px;\">#${escapeHtml(a.id)}</span></div>\n              <div style=\"display:flex;gap:5px;flex-wrap:wrap;\">\n                <button class=\"btn btn-sm btn-ok\" type=\"button\" onclick=\"openWalletModal('${escapeAttr(a.username)}', ${Number(a.balance || 0)})\">+/- Ví</button>\n                <button class=\"btn btn-sm btn-wallet-log\" type=\"button\" onclick=\"openWalletHistory('${escapeAttr(a.username)}', ${Number(a.balance || 0)})\">LS mua &amp; ví</button>\n              </div>\n            </div>\n            <div class=\"order-detail-grid\" style=\"background:#fff;\">\n              <div><strong>Email:</strong> ${escapeHtml(a.email || \"Chưa có\")}</div>\n              <div><strong>Số dư hiện tại:</strong> ${fmtVnd(a.balance)}</div>\n              <div><strong>Số dư sau lần nạp này:</strong> ${d.balance_after === null || d.balance_after === undefined ? \"-\" : fmtVnd(d.balance_after)}</div>\n              <div><strong>Tổng đã nạp:</strong> ${fmtVnd(a.total_deposited)}</div>\n              <div><strong>Số đơn:</strong> ${Number(a.orders_count || 0)} • <strong>Đã mua:</strong> ${fmtVnd(a.spent_vnd)}</div>\n              <div><strong>Tạo tài khoản:</strong> ${escapeHtml(fmtDate(a.created_at))}</div>\n            </div>\n          </div>` : `\n          <div class=\"dep-acc none\">⚠️ Chưa khớp tài khoản web${d.matched_username ? ` (gợi ý từ nội dung: @${escapeHtml(d.matched_username)} — không có tài khoản này)` : \"\"}. Tiền chưa được cộng vào ví ai.</div>`;\n        return `\n          <div class=\"dep-card ${st.card}\">\n            <div class=\"dep-top\">\n              <div><span class=\"dep-amount\">${st.card === \"unmatched\" ? \"\" : \"+\"}${fmtVnd(amount)}</span>${isNew ? '<span class=\"dep-new\">MỚI</span>' : \"\"}</div>\n              <div style=\"display:flex;align-items:center;gap:7px;flex-wrap:wrap;\">\n                <span class=\"status-tag ${st.cls}\">${st.label}</span>\n                <span class=\"dep-time\">${escapeHtml(fmtDate(d.created_at))} • ${escapeHtml(fmtAgo(d.created_at))}</span>\n              </div>\n            </div>\n            ${acc}\n            <div class=\"order-detail-grid\">\n              <div><strong>Ngân hàng:</strong> ${escapeHtml(d.gateway || \"SePay\")}</div>\n              <div><strong>Số tiền chuyển:</strong> ${fmtVnd(d.transfer_amount)}</div>\n              <div><strong>Mã GD:</strong> <span style=\"font-family:monospace;overflow-wrap:anywhere;\">${escapeHtml(d.sepay_tx_id)}</span></div>\n              <div><strong>Mã tham chiếu:</strong> <span style=\"font-family:monospace;overflow-wrap:anywhere;\">${escapeHtml(d.reference_code || \"-\")}</span></div>\n              <div class=\"dep-content\"><strong>Nội dung CK:</strong> ${escapeHtml(d.content || \"-\")}</div>\n            </div>\n          </div>`;\n      }).join(\"\");\n    }\n\n    function renderCards() {\n      const q = (document.getElementById(\"cardSearchInput\").value || \"\").trim().toLowerCase();\n      const stFilter = document.getElementById(\"cardStatusFilter\").value;\n      const pendingCount = allCards.filter(c => String(c.status || \"pending\").toLowerCase() === \"pending\").length;\n      document.getElementById(\"cardPendingBadge\").textContent = `${pendingCount} chờ duyệt`;\n      document.getElementById(\"cardTotalBadge\").textContent = allCards.length;\n      const filtered = allCards.filter(c => {\n        const st = String(c.status || \"pending\").toLowerCase();\n        if (stFilter !== \"all\" && st !== stFilter) return false;\n        if (!q) return true;\n        return [c.username, c.telco, c.serial, c.code, c.id].some(v => String(v || \"\").toLowerCase().includes(q));\n      });\n      const box = document.getElementById(\"cardsList\");\n      if (!filtered.length) { box.innerHTML = `<div class=\"empty\" style=\"grid-column:1/-1;\">Không có thẻ cào nào.</div>`; return; }\n      box.innerHTML = filtered.map(c => {\n        const recv = Number(c.receive_amount || c.amount || 0);\n        return `\n          <div class=\"topup-card-item\">\n            <div class=\"order-top\"><strong>${escapeHtml(c.telco || \"CARD\")} • ${fmtVnd(c.amount)}</strong><span class=\"status-tag st-proc\">${escapeHtml(c.status || \"pending\")}</span></div>\n            <div style=\"font-size:12px;color:var(--muted);\">Khách: <strong>@${escapeHtml(c.username)}</strong> • Thực nhận: <strong style=\"color:#15803d;\">${fmtVnd(recv)}</strong></div>\n            <div style=\"font-size:11.5px;font-family:monospace;\">Seri: ${escapeHtml(c.serial)} | Mã: ${escapeHtml(c.code)}</div>\n            <div style=\"display:flex;justify-content:flex-end;gap:6px;\">\n              <button class=\"btn btn-sm btn-ok\" type=\"button\" onclick=\"handleCardDecision('${escapeAttr(c.id)}','approve','${escapeAttr(c.username)}',${recv})\">✅ Duyệt</button>\n              <button class=\"btn btn-sm btn-danger\" type=\"button\" onclick=\"handleCardDecision('${escapeAttr(c.id)}','reject','${escapeAttr(c.username)}',0)\">❌ Từ chối</button>\n            </div>\n          </div>\n        `;\n      }).join(\"\");\n    }\n\n    const ADMIN_MODES = {\n      users:  { section: \"usersSection\",        btn: \"btnAdminUsers\",  nav: \"navUsersItem\",  cls: \"active-users\",  render: () => renderUsers() },\n      orders: { section: \"ordersSection\",       btn: \"btnAdminOrders\", nav: \"navOrdersItem\", cls: \"active-orders\", render: () => renderOrders() },\n      cards:  { section: \"cardsApprovalSection\", btn: \"btnAdminCards\", nav: \"navCardsItem\",  cls: \"active-cards\",  render: () => renderCards() },\n      sepay:  { section: \"sepaySection\",        btn: \"btnAdminSepay\",  nav: \"navSepayItem\",  cls: \"active-sepay\",  render: () => renderDeposits() },\n      blox:   { section: \"bloxSection\", btn: \"btnAdminBlox\", nav: \"navBloxItem\", cls: \"active-users\", render: () => window.loadBlox() }\n    };\n\n    ADMIN_MODES.overview = { section: \"overviewSection\", btn: \"btnAdminOverview\", nav: \"navOverview\", cls: \"active\", render: () => renderOverview() };\n    ADMIN_MODES.price = { section: \"priceSection\", btn: \"btnAdminPrice\", nav: \"navPrice\", cls: \"active\", render: () => loadPrices() };\n    ADMIN_MODES.agent = { section: \"agentSection\", btn: \"btnAdminAgent\", nav: \"navAgent\", cls: \"active\", render: () => loadAgent(1) };\n    let agentPage = 1, agentPages = 1;\n    const AGENT_TX = { buy: \"Hệ thống trừ\", refund: \"Hệ thống hoàn\", deposit: \"Nạp ví\" };\n    async function loadAgent(page) {\n      const list = document.getElementById(\"agentList\");\n      list.innerHTML = '<div class=\"empty\">Đang tải giao dịch...</div>';\n      try {\n        const res = await fetch(`${getBaseUrl()}/api/admin/partner/transactions?page=${page}`, { headers: getAuthHeaders() });\n        const data = await res.json();\n        if (!res.ok || !data.status) throw new Error(data.message || \"Không tải được giao dịch\");\n        agentPage = data.page; agentPages = data.total_pages;\n        document.getElementById(\"agentPageLabel\").textContent = `${agentPage}/${agentPages}`;\n        if (data.limits.length) document.getElementById(\"agentLimits\").innerHTML = '<div style=\"display:grid;grid-template-columns:1fr 1fr;gap:6px\">' + data.limits.map(l =>\n          `<div style=\"padding:8px 10px;border-radius:10px;background:rgba(99,102,241,.09)\"><div style=\"font-size:11px;color:var(--muted)\">${l.kind === \"plus\" ? \"Robux 1s\" : \"Robux 120h\"} nguồn ${l.source}, tối đa/đơn</div><b style=\"font-size:14px\">${l.max ? l.max.toLocaleString(\"vi-VN\") + \" R$\" : \"chưa rõ\"}</b></div>`).join(\"\") + '</div>';\n        list.innerHTML = data.transactions.map(t => {\n          const o = t.order, up = Number(t.amount) > 0;\n          const name = ({ purchase: \"Mua hàng\", refund: \"Hệ thống hoàn tiền\" })[t.type] || AGENT_TX[t.type] || t.type;\n          const time = String(t.created_at || \"\").replace(/^\\d{4}-(\\d\\d)-(\\d\\d)[ T](\\d\\d:\\d\\d).*/, \"$3 $2/$1\");\n          return `<div style=\"flex-shrink:0;padding:10px 12px;border:1px solid rgba(128,128,128,.25);border-radius:12px;font-size:12.5px;line-height:1.55;color:var(--text)\">\n            <div style=\"display:flex;justify-content:space-between;gap:8px;font-size:13.5px\"><b>${escapeHtml(name)}</b><b style=\"color:${up ? \"#16a34a\" : \"#e11d48\"}\">${up ? \"+\" : \"\"}${fmtVnd(t.amount)}</b></div>\n            <div>${escapeHtml(t.description)}</div>\n            <div style=\"display:flex;justify-content:space-between;gap:8px;color:var(--muted);font-size:11.5px\"><span>${escapeHtml(time)}</span><span>Còn ${fmtVnd(t.balance_after)}</span></div>\n            ${o ? `<div style=\"margin-top:6px;padding-top:6px;border-top:1px dashed rgba(128,128,128,.35);font-size:11.5px\">@${escapeHtml(o.web_username)} trả <b>${fmtVnd(o.price_vnd)}</b>${Number(o.shop_refunded) ? `, shop đã hoàn <b>${fmtVnd(o.shop_refunded)}</b>` : \"\"} (${escapeHtml(o.order_code)})</div>` : \"\"}\n          </div>`;\n        }).join(\"\") || '<div class=\"empty\">Chưa có giao dịch.</div>';\n      } catch (e) {\n        list.innerHTML = `<div class=\"empty\">${escapeHtml(e.message)}. Chọn lại mục Ví hệ thống để thử lại.</div>`;\n      }\n    }\n    document.getElementById(\"agentPrevBtn\").onclick = () => { if (agentPage > 1) loadAgent(agentPage - 1); };\n    document.getElementById(\"agentNextBtn\").onclick = () => { if (agentPage < agentPages) loadAgent(agentPage + 1); };\nwindow.selectAdminMode = function(mode, shouldScroll = true) {\n      document.querySelectorAll(\"#side button\").forEach((b) => b.classList.toggle(\"on\", b.dataset.mode === (mode || \"overview\")));\n      if (!ADMIN_MODES[mode]) mode = \"users\";\n      activeAdminMode = mode;\n      for (const [key, m] of Object.entries(ADMIN_MODES)) {\n        document.getElementById(m.section).style.display = key === mode ? \"block\" : \"none\";\n        document.getElementById(m.btn).classList.toggle(m.cls, key === mode);\n        document.getElementById(m.nav)?.classList.toggle(\"active\", key === mode);\n      }\n      ADMIN_MODES[mode].render();\n      if (mode === \"sepay\" && Date.now() - depositsLoadedAt > 15000) refreshDeposits();\n      if (shouldScroll) {\n        const el = document.getElementById(ADMIN_MODES[mode].section);\n        if (el) el.scrollIntoView({ behavior: \"smooth\", block: \"start\" });\n      }\n    };\n\n    window.selectUserOrders = function(username) {\n      selectedAccountFilter = username;\n      renderUsers();\n      renderOrders();\n      window.selectAdminMode(\"orders\", true);\n    };\n\n    window.clearUserFilterAndScrollOrders = function() {\n      selectedAccountFilter = \"\";\n      renderUsers();\n      renderOrders();\n      window.selectAdminMode(\"orders\", true);\n    };\n\n    window.openWalletModal = function(username, balance) {\n      walletTargetUser = username;\n      document.getElementById(\"walletModalTitle\").textContent = `Cộng / Trừ ví @${username}`;\n      document.getElementById(\"walletModalSub\").textContent = `Số dư hiện tại: ${fmtVnd(balance)}`;\n      document.getElementById(\"walletAmountInput\").value = \"\";\n      document.getElementById(\"walletReasonInput\").value = \"\";\n      document.getElementById(\"walletModal\").classList.add(\"open\");\n    };\n    document.getElementById(\"closeWalletModalBtn\").addEventListener(\"click\", () => document.getElementById(\"walletModal\").classList.remove(\"open\"));\n    document.getElementById(\"confirmWalletBtn\").addEventListener(\"click\", async () => {\n      const delta = Math.round(Number(document.getElementById(\"walletAmountInput\").value));\n      const reason = document.getElementById(\"walletReasonInput\").value.trim() || \"Admin điều chỉnh ví thủ công\";\n      if (!walletTargetUser || !Number.isFinite(delta) || delta === 0) { showToast(\"Nhập số tiền khác 0\", true); return; }\n      const res = await fetch(`${getBaseUrl()}/api/admin/wallet/adjust`, {\n        method: \"POST\", headers: getAuthHeaders(), body: JSON.stringify({ username: walletTargetUser, delta, reason })\n      });\n      const data = await res.json();\n      if (!res.ok || data?.status === false) { showToast(data?.message || \"Cập nhật ví thất bại\", true); return; }\n      document.getElementById(\"walletModal\").classList.remove(\"open\");\n      showToast(`Đã cập nhật ví @${walletTargetUser} (${delta >= 0 ? \"+\" : \"\"}${fmtVnd(delta)})`);\n      await loadAll(false);\n    });\n\n    function walletTxIcon(tx, d) {\n      const t = `${tx.kind || \"\"} ${tx.note || \"\"}`.toLowerCase();\n      if (/hoàn|refund/.test(t)) return \"↩️\";\n      if (/admin|điều chỉnh|adjust/.test(t)) return \"🛠️\";\n      if (/thẻ|nạp|topup|deposit|card/.test(t)) return \"💳\";\n      if (/thanh toán|trừ tiền|mua|purchase|order|đơn/.test(t)) return \"🛒\";\n      return d >= 0 ? \"⬆️\" : \"⬇️\";\n    }\n\n    window.openWalletHistory = async function(username, balance) {\n      document.getElementById(\"walletHistoryTitle\").textContent = \"Lịch sử mua hàng & ví\";\n      document.getElementById(\"walletHistorySub\").textContent = `@${username}`;\n      document.getElementById(\"walletHistoryBalance\").textContent = fmtVnd(balance);\n      document.getElementById(\"walletTotalPlus\").textContent = \"+0đ\";\n      document.getElementById(\"walletTotalMinus\").textContent = \"-0đ\";\n      document.getElementById(\"walletSentCount\").textContent = \"0\";\n      document.getElementById(\"walletTxCount\").textContent = \"0\";\n      document.getElementById(\"userPurchaseCount\").textContent = \"0\";\n      document.getElementById(\"walletTxList\").innerHTML = `<div class=\"empty\">Đang tải...</div>`;\n      document.getElementById(\"userPurchaseOrdersList\").innerHTML = `<div class=\"empty\">Đang tải...</div>`;\n      document.getElementById(\"walletHistoryModal\").classList.add(\"open\");\n      const [hRes, pRes] = await Promise.allSettled([\n        fetch(`${getBaseUrl()}/api/admin/wallet/history?username=${encodeURIComponent(username)}`, { headers: getAuthHeaders() }).then(r => r.json()),\n        fetch(`${getBaseUrl()}/api/admin/user-purchases?username=${encodeURIComponent(username)}`, { headers: getAuthHeaders() }).then(r => r.json())\n      ]);\n      const txFailed = hRes.status !== \"fulfilled\";\n      const ordFailed = pRes.status !== \"fulfilled\";\n      const txs = txFailed ? [] : extractListFromPayload(hRes.value, [\"transactions\", \"data.transactions\"]);\n      const orders = ordFailed ? [] : extractListFromPayload(pRes.value, [\"data.orders\", \"orders\"]);\n\n      const summary = ordFailed ? null : (pRes.value?.summary || null);\n      let plus = 0;\n      document.getElementById(\"walletTxList\").innerHTML = txs.length ? txs.map(tx => {\n        const d = Number(tx.delta || 0);\n        if (tx.kind === \"sepay\") plus += d;\n        const dir = d >= 0 ? \"plus\" : \"minus\";\n        const hasAfter = tx.balance_after !== null && tx.balance_after !== undefined && tx.balance_after !== \"\" && Number.isFinite(Number(tx.balance_after));\n        const afterHtml = hasAfter ? `<div class=\"wh-after\">Số dư sau: <b>${fmtVnd(Number(tx.balance_after))}</b></div>` : \"\";\n        return `<div class=\"wh-item\">\n          <div class=\"wh-ico ${dir}\">${walletTxIcon(tx, d)}</div>\n          <div class=\"wh-main\"><div class=\"wh-title\">${escapeHtml(tx.note || tx.kind || \"Biến động ví\")}</div><div class=\"wh-meta\">${escapeHtml(fmtDate(tx.created_at))}</div></div>\n          <div class=\"wh-side\"><div class=\"wh-amt ${dir}\">${d >= 0 ? \"+\" : \"-\"}${fmtVnd(Math.abs(d))}</div>${afterHtml}</div>\n        </div>`;\n      }).join(\"\") : `<div class=\"empty\">${txFailed ? \"Không tải được lịch sử ví.\" : \"Chưa có giao dịch ví.\"}</div>`;\n      document.getElementById(\"walletTotalPlus\").textContent = `+${fmtVnd(summary ? summary.sepay_total : plus)}`;\n      // Đã chi lấy từ đơn (server tính), không cộng trừ từ lịch sử ví nữa\n      document.getElementById(\"walletTotalMinus\").textContent = summary ? `-${fmtVnd(summary.spent_total)}` : \"—\";\n      document.getElementById(\"walletSentCount\").textContent = summary ? String(summary.sent_count) : \"?\";\n      document.getElementById(\"walletTxCount\").textContent = String(txs.length);\n\n      document.getElementById(\"userPurchaseCount\").textContent = String(orders.length);\n      document.getElementById(\"userPurchaseOrdersList\").innerHTML = orders.length ? orders.map(o => {\n        const isVsp = String(o.order_type || \"\").toLowerCase().includes(\"vsphone\");\n        const cat = statusCategory(o.status);\n        const tagClass = cat === \"done\" ? \"st-done\" : cat === \"fail\" ? \"st-fail\" : \"st-proc\";\n        if (o.order_type === \"blox\") return `<div class=\"wh-item\">\n          <div class=\"wh-ico order\">🍈</div>\n          <div class=\"wh-main\"><div class=\"wh-title mono\">${escapeHtml(o.order_code)}</div><div class=\"wh-meta\"><b>${Number(o.quantity || 0)} acc Blox Fruit</b> • ${escapeHtml((o.accounts || []).map(x => x.username).join(\", \"))}</div><div class=\"wh-meta\">${escapeHtml(fmtDate(o.created_at))}</div></div>\n          <div class=\"wh-side\"><div class=\"wh-amt order\">${fmtVnd(o.price_vnd)}</div><span class=\"status-tag st-done\">Đã giao</span></div>\n          ${orderOutcomeHtml(o)}\n        </div>`;\n        const what = isVsp ? `${Number(o.quantity || o.robux_amount || 0)} mã VSPhone` : `${Number(o.robux_amount || 0)} R$`;\n        const sub = isVsp\n          ? `Hệ thống: ${escapeHtml(o.supplier_name || \"-\")} • Mã GD: ${escapeHtml(o.supplier_trans_id || o.partner_order_code || \"Đang chờ\")}`\n          : `Roblox: ${escapeHtml(o.roblox_username || \"-\")}`;\n        return `<div class=\"wh-item\">\n          <div class=\"wh-ico order\">${isVsp ? \"📱\" : \"🎮\"}</div>\n          <div class=\"wh-main\"><div class=\"wh-title mono\">${escapeHtml(o.order_code || \"#\" + o.id)}</div><div class=\"wh-meta\"><b>${what}</b> • ${sub}</div><div class=\"wh-meta\">${escapeHtml(fmtDate(o.created_at))}</div></div>\n          <div class=\"wh-side\"><div class=\"wh-amt order\">${fmtVnd(o.price_vnd || 0)}</div><span class=\"status-tag ${stageOf(o) ? \"stg-\" + stageOf(o) : tagClass}\">${escapeHtml(stageLabel(stageOf(o)) || formatStatusVi(o.status))}</span></div>\n          ${orderOutcomeHtml(o)}\n        </div>`;\n      }).join(\"\") : `<div class=\"empty\">${ordFailed ? \"Không tải được đơn hàng.\" : \"Chưa có đơn hàng nào.\"}</div>`;\n    };\n    document.getElementById(\"closeWalletHistoryBtn\").addEventListener(\"click\", () => document.getElementById(\"walletHistoryModal\").classList.remove(\"open\"));\n\n    window.syncSingleOrderFromPartner = async function(code) {\n      const clean = String(code || \"\").replace(/^#/, \"\").trim();\n      if (!clean) return;\n      showToast(`Đang đồng bộ #${clean}...`);\n      let data = {};\n      let res;\n      if (/^(vsp-|vsphone_|vs_)/i.test(clean)) {\n        res = await fetch(`${getBaseUrl()}/api/admin/vsphone/sync-one`, {\n          method: \"POST\",\n          headers: getAuthHeaders(),\n          body: JSON.stringify({ order_code: clean })\n        });\n        data = await res.json().catch(() => ({}));\n      } else if (/^(myn-|miyano_|rbx_|gamepass_)/i.test(clean)) {\n        res = await fetch(`${getBaseUrl()}/api/admin/orders/sync-one`, {\n          method: \"POST\",\n          headers: Object.assign({ \"Content-Type\": \"application/json\" }, getAuthHeaders()),\n          body: JSON.stringify({ order_code: clean })\n        });\n        data = await res.json().catch(() => ({}));\n      } else {\n        res = await fetch(`${getBaseUrl()}/api/orders/status?order_code=${encodeURIComponent(clean)}`, { headers: getAuthHeaders() });\n        data = await res.json().catch(() => ({}));\n      }\n      if (!res.ok || data?.status === false) {\n        showToast(data?.message || \"Không thể đồng bộ đơn. Đơn của khách chỉ tự đồng bộ khi khách đăng nhập.\");\n        return;\n      }\n      const order = data?.order || data?.data?.order || data?.data || {};\n      const st = order?.status || data?.status;\n      const note = order?.partner_note || order?.note || data?.message || \"\";\n      const mappedSt = st ? (\n        [\"completed\",\"done\",\"success\",\"hoàn tất\",\"hoàn thành\"].some(k => String(st).toLowerCase().includes(k)) ? \"completed\" :\n        [\"refund\",\"hoàn tiền\"].some(k => String(st).toLowerCase().includes(k)) ? \"refunded\" :\n        [\"cancel\",\"hủy\",\"fail\",\"lỗi\",\"thất bại\"].some(k => String(st).toLowerCase().includes(k)) ? \"cancelled\" : st\n      ) : \"\";\n      glbOrders = glbOrders.map(o => {\n        const matchCode = [o.order_code, o.partner_order_code, o.id].some(v => String(v || \"\").replace(/^#/, \"\").toLowerCase() === clean.toLowerCase());\n        if (!matchCode) return o;\n        return Object.assign({}, o, {\n          status: mappedSt || o.status,\n          refunded: Number(order.refunded ?? o.refunded ?? 0),\n          partner_order_code: order.partner_order_code || order.agency_order_code || order.supplier_order_code || order.external_id || o.partner_order_code,\n          ...(isVsphoneOrder(o) ? {\n            supplier_trans_id: order.partner_order_code || o.supplier_trans_id,\n            vsphone_codes: Array.isArray(order.codes) && order.codes.length\n              ? order.codes.map(c => typeof c === \"string\" ? c : String((c && (c.code || c.key || c.value || c.serial)) || JSON.stringify(c)))\n              : o.vsphone_codes\n          } : {}),\n          partner_status: order.partner_status || order.status || o.partner_status,\n          partner_note: note || o.partner_note,\n          supplier_content: order.supplier_content || order.delivery_content || order.content || order.result || note || o.supplier_content,\n          display_content: order.display_content || order.supplier_content || order.content || note || o.display_content,\n          done_image: order.done_image || order.cancel_image || order.proof_image || order.evidence_image || order.screenshot_url || order.proof_url || order.image_url || o.done_image,\n          raw_response: order.raw_response || data.raw_response || (data.sync && data.sync.raw_response) || o.raw_response,\n          updated_at: order.updated_at || new Date().toISOString()\n        });\n      });\n      renderOrders();\n      updateStats();\n      showToast(`Đã đồng bộ đơn #${clean}`);\n    };\n\n    window.handleCardDecision = async function(cardId, action, username, creditAmount) {\n      if (!confirm(`${action === \"approve\" ? \"DUYỆT\" : \"TỪ CHỐI\"} thẻ #${cardId} của @${username}?`)) return;\n      const endpoint = action === \"approve\" ? \"/api/admin/cards/approve\" : \"/api/admin/cards/reject\";\n      const res = await fetch(`${getBaseUrl()}${endpoint}`, {\n        method: \"POST\", headers: getAuthHeaders(), body: JSON.stringify({ id: cardId, username, credit_amount: creditAmount })\n      });\n      const data = await res.json().catch(() => ({}));\n      if (!res.ok || data?.status === false) { showToast(data?.message || \"Lỗi duyệt thẻ\", true); return; }\n      showToast(action === \"approve\" ? `Đã duyệt thẻ #${cardId}` : `Đã từ chối thẻ #${cardId}`);\n      await loadAll(false);\n    };\n\n    window.openImageLightbox = function(url) {\n      document.getElementById(\"adminLightboxImg\").src = url;\n      document.getElementById(\"adminLightbox\").classList.add(\"open\");\n    };\n\n    async function loadAll(forceSync = false) {\n      localStorage.setItem(\"admin_worker_url\", getBaseUrl());\n      const [uRes, oRes, cRes, pRes, dRes] = await Promise.allSettled([fetchUsers(), fetchGlbOrders(forceSync), fetchCards(), fetchPartnerMe(), fetchDeposits()]);\n      allUsers = uRes.status === \"fulfilled\" ? uRes.value : [];\n      glbOrders = oRes.status === \"fulfilled\" ? oRes.value : [];\n      allCards = cRes.status === \"fulfilled\" ? cRes.value : [];\n      partnerInfo = pRes.status === \"fulfilled\" ? pRes.value : null;\n      if (dRes.status === \"fulfilled\") { allDeposits = dRes.value; depositsError = \"\"; depositsLoadedAt = Date.now(); }\n      else { depositsError = dRes.reason?.message || \"Lỗi kết nối\"; }\n      updateStats();\n      renderUsers();\n      renderOrders();\n      renderCards();\n      renderDeposits();\n      const errors = [uRes, oRes].filter(x => x.status === \"rejected\").map(x => x.reason?.message || \"Lỗi kết nối\");\n      if (errors.length) showToast(\"Không tải được dữ liệu: \" + errors.join(\" | \"), true);\n    }\n\n    document.getElementById(\"saveUrlBtn\").addEventListener(\"click\", () => loadAll(false));\n    document.getElementById(\"reloadAllBtn\").addEventListener(\"click\", () => loadAll(true));\n    document.getElementById(\"reloadOrdersBtn\").addEventListener(\"click\", () => loadAll(true));\n    document.getElementById(\"syncAllCodesBtn\").addEventListener(\"click\", () => loadAll(true));\n    document.getElementById(\"reloadCardsBtn\").addEventListener(\"click\", () => loadAll(false));\n    document.getElementById(\"filterBySelectedUserBtn\").addEventListener(\"click\", () => { selectedAccountFilter = \"\"; renderUsers(); renderOrders(); });\n    document.getElementById(\"userSearchInput\").addEventListener(\"input\", renderUsers);\n    document.getElementById(\"userSeg\").addEventListener(\"click\", (e) => {\n      const b = e.target.closest(\"button\");\n      if (!b) return;\n      userView = b.dataset.u;\n      b.parentNode.querySelectorAll(\"button\").forEach(x => x.classList.toggle(\"on\", x === b));\n      renderUsers();\n    });\n    document.getElementById(\"orderSearchInput\").addEventListener(\"input\", renderOrders);\n    document.getElementById(\"orderStatusFilter\").addEventListener(\"change\", renderOrders);\n    document.getElementById(\"orderTypeFilter\").addEventListener(\"change\", renderOrders);\n    document.getElementById(\"reloadDepositsBtn\").addEventListener(\"click\", refreshDeposits);\n    document.getElementById(\"depSearchInput\").addEventListener(\"input\", renderDeposits);\n    document.getElementById(\"depStatusFilter\").addEventListener(\"change\", renderDeposits);\n    document.getElementById(\"cardSearchInput\").addEventListener(\"input\", renderCards);\n    document.getElementById(\"cardStatusFilter\").addEventListener(\"change\", renderCards);\n\n    // Authenticate against the Worker. The Worker remains the source of truth.\n    const gate = document.getElementById(\"adminPasswordGate\");\n    const gateInput = document.getElementById(\"adminGatePassword\");\n    const gateError = document.getElementById(\"adminGateError\");\n    const checkButton = document.getElementById(\"adminGateCheck\");\n    const rememberBox = document.getElementById(\"adminGateRemember\");\n    const toggleBtn = document.getElementById(\"adminGateToggle\");\n    let adminPageStarted = false;\n\n    // Mặc định bật \"Ghi nhớ\"; chỉ tắt nếu lần trước người dùng chọn không ghi nhớ (mật khẩu chỉ nằm trong phiên).\n    rememberBox.checked = !(readStored(sessionStorage, PW_SESSION_KEY) && !readStored(localStorage, PW_SAVED_KEY));\n\n    function setGateMsg(text, info) { gateError.textContent = text; gateError.classList.toggle(\"info\", !!info); }\n    function forgetPassword() {\n      adminPassword = \"\";\n      writeStored(localStorage, PW_SAVED_KEY, \"\");\n      writeStored(sessionStorage, PW_SESSION_KEY, \"\");\n    }\n\n    async function enterAdminPage() {\n      if (adminPageStarted) return;\n      adminPageStarted = true;\n      gate.classList.add(\"hidden\");\n      await loadAll(false);\n      window.selectAdminMode(activeAdminMode, false);\n    }\n\n    async function verifyAdminGate(isAuto) {\n      const password = gateInput.value;\n      if (!password) {\n        setGateMsg(\"Vui lòng nhập mật khẩu Admin.\");\n        gateInput.focus();\n        return;\n      }\n\n      checkButton.disabled = true;\n      setGateMsg(isAuto ? \"Đang tự động đăng nhập...\" : \"Đang xác thực...\", true);\n      try {\n        const response = await fetch(`${getBaseUrl()}/api/admin/auth`, {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({ password })\n        });\n        const data = await response.json().catch(() => ({}));\n\n        // Sai mật khẩu -> xóa mật khẩu đã lưu, yêu cầu nhập lại.\n        if (response.status === 401 || (response.ok && data?.status !== true)) {\n          forgetPassword();\n          gateInput.value = \"\";\n          setGateMsg(isAuto ? \"Mật khẩu đã lưu không còn đúng, vui lòng nhập lại.\" : (data?.message || \"Mật khẩu Admin không chính xác.\"));\n          gateInput.focus();\n          return;\n        }\n        // Lỗi phía Worker (5xx...) -> giữ nguyên mật khẩu đã lưu, cho thử lại.\n        if (!response.ok || data?.status !== true) {\n          setGateMsg(data?.message || `Worker trả lỗi ${response.status}. Hãy thử lại sau.`);\n          return;\n        }\n\n        adminPassword = password;\n        if (rememberBox.checked) {\n          writeStored(localStorage, PW_SAVED_KEY, password);\n          writeStored(sessionStorage, PW_SESSION_KEY, \"\");\n        } else {\n          writeStored(localStorage, PW_SAVED_KEY, \"\");\n          writeStored(sessionStorage, PW_SESSION_KEY, password);\n        }\n        setGateMsg(\"\");\n        await enterAdminPage();\n      } catch (error) {\n        setGateMsg(\"Không kết nối được Worker. Hãy kiểm tra URL hoặc mạng, rồi bấm Vào Admin để thử lại.\");\n      } finally {\n        checkButton.disabled = false;\n      }\n    }\n\n    checkButton.addEventListener(\"click\", () => verifyAdminGate(false));\n    gateInput.addEventListener(\"keydown\", e => {\n      if (e.key === \"Enter\") verifyAdminGate(false);\n    });\n    toggleBtn.addEventListener(\"click\", () => {\n      const show = gateInput.type === \"password\";\n      gateInput.type = show ? \"text\" : \"password\";\n      toggleBtn.textContent = show ? \"🙈\" : \"👁\";\n    });\n    document.getElementById(\"adminLockBtn\").addEventListener(\"click\", () => {\n      forgetPassword();\n      location.reload();\n    });\n\n    // Mục Nạp tiền SePay: tự làm mới mỗi 60 giây khi đang mở và tab đang hiển thị.\n    setInterval(() => {\n      if (adminPageStarted && activeAdminMode === \"sepay\" && !document.hidden) refreshDeposits();\n    }, 60000);\n\n    // Có mật khẩu đã lưu -> tự kiểm tra và vào luôn, không cần bấm.\n    if (adminPassword) {\n      gateInput.value = adminPassword;\n      verifyAdminGate(true);\n    } else {\n      gateInput.focus();\n    }\n  \n    window.selectAdminMode(\"overview\", false);\n  </script>\n<script>\n(() => { const r = document.documentElement, b = document.getElementById(\"themeBtn\");\nconst icon = () => b.textContent = r.dataset.theme === \"light\" ? \"🌙\" : \"☀️\";\nb.onclick = () => { r.dataset.theme = r.dataset.theme === \"light\" ? \"dark\" : \"light\"; try { localStorage.setItem(\"adminTheme\", r.dataset.theme); } catch (e) {} icon(); };\nicon(); })();\n</script>\n</body>\n</html>\n";

// Trang admin chỉ trả về sau khi đăng nhập, ở đường dẫn bí mật /api/<ADMIN_PATH>
// Trang admin tự có ô nhập mật khẩu; mọi API /api/admin/* vẫn kiểm mật khẩu ở server.
// Không dùng hộp đăng nhập Basic của trình duyệt vì trình duyệt trong app không hiện nó.
const BF_ADMIN_HTML = `<div class="pn" id="bfPanel"><style>
#bfPanel .bf-seg,#bfPanel .bf-stats{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:10px 0}
#bfPanel .bf-stats{grid-template-columns:repeat(3,1fr)}
#bfPanel button{padding:12px;border-radius:12px;border:2px solid #7c3aed;background:transparent;color:inherit;font-weight:800;font-size:13px}
#bfPanel button.on{background:#7c3aed;color:#fff}
#bfPanel .bf-stats div,#bfPanel .bf-row,#bfTiers span{background:rgba(139,92,246,.09);border:1px solid rgba(139,92,246,.25);border-radius:12px}
#bfPanel .bf-stats div{padding:8px;text-align:center;font-size:11px}
#bfPanel .bf-stats b{display:block;font-size:15px}
#bfTiers{display:flex;flex-wrap:wrap;gap:6px;font-size:11px;margin-bottom:10px}
#bfTiers span{padding:4px 8px}
#bfPanel input{box-sizing:border-box;width:100%;margin:0;padding:10px;border-radius:10px;border:1px solid rgba(139,92,246,.4);background:transparent;color:inherit}
#bfPanel .bf-io{grid-column:1/-1;display:grid;grid-template-columns:1fr 1fr;gap:8px}
#bfAct{grid-template-columns:1fr}
#bfPanel .bf-row{display:grid;grid-template-columns:44px 1fr;gap:10px;align-items:center;padding:10px;margin-top:8px;font-size:12px}
#bfPanel .bf-sg{grid-column:1/-1;border-style:dashed!important}
#bfPanel .bf-row img{width:44px;height:44px;border-radius:10px}
#bfPanel .bf-row b,#bfPanel .bf-row em{display:block;font-style:normal;font-weight:800}
</style><h3>🎮 Giá Gamepass Blox Fruit</h3>
<button type="button" id="bfClose" style="width:100%">⏸️ Tạm đóng</button><button type="button" id="bfMan" class="on" style="width:100%;margin-top:8px">✍️ Admin set giá</button>
<p class="note" id="bfDesc">Đang tải…</p>
<div class="bf-stats"><div>Đang bán<b id="bfOn">-</b></div><div>Lời thấp nhất<b id="bfMin">-</b></div><div>Lời cao nhất<b id="bfMax">-</b></div></div>
<div class="bf-seg" id="bfTabs"><button type="button" data-t="sh" class="on">Should Gamepass</button><button type="button" data-t="atl">Atlantis Gamepass</button></div><input id="bfFind" type="search" placeholder="Tìm gói…"><button type="button" id="bfAll" style="width:100%;margin-top:8px;padding:13px;border:0;border-radius:12px;background:#16a34a;color:#fff;font-weight:800">💡 Dùng tất cả giá gợi ý</button><div id="bfBox"></div>
<div class="bf-seg" id="bfAct"><button type="button" id="bfSave" class="on">Lưu giá</button></div></div>`;
const BF_ADMIN_JS = String.raw`<script>(function(){
var $=function(i){return document.getElementById(i)},D=null,busy=false,tab="sh";
var vnd=function(n){return n.toLocaleString("vi-VN")+"đ"},k=function(n){return n/1000+"k"};
var rows=function(){return Array.from(document.querySelectorAll("#bfBox .bf-row"))};
async function call(body){if(body&&body.prices&&tab==="atl")body={aprices:body.prices};var r=await fetch(getBaseUrl()+"/api/admin/gamepass",{method:body?"POST":"GET",headers:getAuthHeaders(),body:body?JSON.stringify(body):undefined}),d=await r.json();if(!d.status)throw new Error(d.message||"Lỗi");if(d.items&&tab==="atl")d.items.forEach(function(i){i.cost=i.acost||"";i.price=i.aprice||""});return d}
function val(r,c){return r.querySelector(c).value}
/* Gợi ý giá bán: lời 2.000đ + 10% giá gốc, làm tròn lên 1.000đ */
var sug=function(c){return Math.ceil((c*110+200000)/100000)*1000};
var Q=Promise.resolve();
function auto(it,row){Q=Q.then(async function(){var c=val(row,".c"),p=val(row,".p"),costs={},prices={};if(c!==String(it.cost||""))costs[it.id]=c;if(p!==String(it.price||""))prices[it.id]=p;if(!Object.keys(costs).length&&!Object.keys(prices).length)return;try{await call({costs:costs,prices:prices});it.cost=c;it.price=p;row.querySelector("em").textContent+=" • đã lưu"}catch(e){alert(it.name+": "+e.message)}})}
function stats(){var on=[],n=0;rows().forEach(function(r){var e=r.querySelector("em"),p=Number(val(r,".p")),c=Number(val(r,".c")),g=p-c,h=r.querySelector(".bf-sg");h.style.display=c>0&&p!==sug(c)?"":"none";h.textContent="💡 Gợi ý bán "+vnd(sug(c))+" (lời "+vnd(sug(c)-c)+") • bấm để dùng";e.textContent=!p?"Đang ẩn":!c?"⚠️ Chưa nhập giá gốc":g<0?"⛔ Dưới giá gốc":"✅ Lời "+vnd(g);e.style.color=!p?"gray":!c?"#f59e0b":g<0?"#ef4444":"#16a34a";if(p&&g>=0){n++;if(c)on.push(g)}});
$("bfOn").textContent=n+"/"+D.items.length;$("bfMin").textContent=on.length?vnd(Math.min.apply(null,on)):"-";$("bfMax").textContent=on.length?vnd(Math.max.apply(null,on)):"-"}
function find(){var q=$("bfFind").value.trim().toLowerCase();rows().forEach(function(r){r.style.display=r.querySelector("b").textContent.toLowerCase().includes(q)?"":"none"})}
function field(label,cls,v,id){var l=document.createElement("label"),n=document.createElement("input");l.textContent=label;n.type="number";n.inputMode="numeric";n.className=cls;n.value=v||"";n.dataset.id=id;n.oninput=stats;l.appendChild(n);return l}
function draw(){$("bfDesc").textContent=tab==="atl"?"Giá gốc lấy tự động từ Atlantis. Nhập giá bán (để trống = ẩn gói ở Nguồn 2).":D.shLive?"Giá gốc lấy tự động từ Should. Để trống giá bán = ẩn gói.":"Chưa lấy được giá từ Should, tạm nhập giá gốc bằng tay.";
$("bfClose").textContent=D.closed?"▶️ Đang đóng, bấm để mở lại":"⏸️ Tạm đóng dịch vụ";$("bfClose").classList.toggle("on",D.closed);
$("bfBox").textContent="";
D.items.forEach(function(it){var row=document.createElement("div"),img=new Image(),info=document.createElement("div"),b=document.createElement("b"),s=document.createElement("span"),io=document.createElement("div");row.className="bf-row";row.dataset.type=it.type;img.loading="lazy";img.src=it.icon;b.textContent=it.name;s.textContent=it.robux+" R$";info.append(b,s,document.createElement("em"));io.className="bf-io";io.append(field(tab==="atl"?"Giá gốc Atlantis":it.auto?"Giá gốc Should (tự động)":"Giá gốc Should","c",it.cost,it.id),field("Giá bán","p",it.price,it.id));var h=document.createElement("button");h.type="button";h.className="bf-sg";h.onclick=function(){row.querySelector(".p").value=sug(Number(val(row,".c")));stats();auto(it,row)};io.querySelectorAll("input").forEach(function(n){n.onchange=function(){auto(it,row)}});row.append(img,info,io,h);$("bfBox").appendChild(row)});
rows().forEach(function(r,i){var n=r.querySelector(".c"),au=D.items[i].auto;n.readOnly=tab==="atl"||!!au;if(tab==="sh"&&D.shLive&&!au)n.placeholder="Chưa khớp"});find();stats()}
async function load(){busy=true;try{D=await call();draw()}catch(e){D=null;$("bfDesc").textContent=e.message+" (bấm một trong hai nút trên để tải lại)"}busy=false}
$("bfClose").onclick=async function(){if(!D||!confirm(D.closed?"Mở lại gamepass cho khách mua?":"Tạm đóng gamepass?"))return;try{await call({closed:!D.closed});await load()}catch(e){alert(e.message)}};
document.querySelectorAll("#bfTabs button").forEach(function(b){b.onclick=function(){tab=b.dataset.t;document.querySelectorAll("#bfTabs button").forEach(function(x){x.classList.toggle("on",x===b)});load()}});
$("bfMan").onclick=function(){if(!busy&&(!D||confirm("Tải lại giá? Số chưa lưu sẽ mất.")))load()};$("bfFind").oninput=find;
$("bfSave").onclick=async function(){if(!D||busy)return;var costs={},prices={},b=this;rows().forEach(function(r,i){var it=D.items[i],c=val(r,".c"),p=val(r,".p");if(c!==String(it.cost||""))costs[it.id]=c;if(p!==String(it.price||""))prices[it.id]=p});b.disabled=true;try{await call({costs:costs,prices:prices});D.items.forEach(function(it){if(it.id in costs)it.cost=costs[it.id];if(it.id in prices)it.price=prices[it.id]});b.textContent="✅ Đã lưu"}catch(e){alert(e.message)}b.disabled=false;setTimeout(function(){b.textContent="Lưu giá"},3000)};
$("bfAll").onclick=async function(){if(!D||busy)return;var prices={},b=this;rows().forEach(function(r,i){var c=Number(val(r,".c"));if(c>0&&Number(val(r,".p"))!==sug(c))prices[D.items[i].id]=String(sug(c))});var n=Object.keys(prices).length;if(!n)return alert("Không có gói nào cần đổi giá.");if(!confirm("Đặt giá gợi ý cho "+n+" gói? Giá đang bán của các gói này sẽ bị thay."))return;b.disabled=true;try{await call({prices:prices});await load();alert("Đã áp dụng "+n+" gói.")}catch(e){alert(e.message)}b.disabled=false};
new IntersectionObserver(function(x){if(x[0].isIntersecting&&!D&&!busy)load()}).observe($("bfPanel"));
})();</script>`;
const BF_QUEUE_JS = String.raw`<style>
#bfQ{font-size:14px}#bfQ *{box-sizing:border-box}
.q-head{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:14px;border-radius:18px;background:linear-gradient(135deg,#4f46e5,#9333ea);color:#fff}
.q-head b{display:block;font-size:18px}.q-head small{opacity:.85}
.q-head button{border:0;border-radius:10px;padding:9px 11px;margin-left:6px;background:rgba(255,255,255,.2);color:#fff;font-weight:800}
.q-stats{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:10px 0}
.q-stats div{padding:12px;border-radius:14px;background:rgba(124,58,237,.09)}
.q-stats small{opacity:.7}.q-stats b{display:block;font-size:19px}
#bfQ{padding-bottom:130px!important}
.q-tabs{display:flex;gap:6px}
.q-tabs button{flex:1;padding:11px;border:0;border-radius:12px;background:rgba(124,58,237,.1);color:inherit;font-weight:800}
.q-tabs button.on{background:#7c3aed;color:#fff}
.q-card{margin-top:10px;padding:12px;border-radius:16px;border:1px solid rgba(124,58,237,.3);border-left:5px solid var(--c)}
.q-top{display:flex;gap:10px;align-items:center}.q-top img{width:56px;height:56px;border-radius:12px}
.q-name{flex:1;min-width:0}.q-name b{display:block;font-size:16px}
.q-tag{display:inline-block;padding:2px 9px;border-radius:99px;background:var(--c);color:#fff;font-size:11px;font-weight:800}
.q-price{font-weight:800;font-size:16px;color:#7c3aed}
.q-row{display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px dashed rgba(128,128,128,.3)}
.q-row span:first-child{opacity:.65}.q-row span:last-child{font-weight:700;text-align:right;word-break:break-word;min-width:0}
.q-act{display:flex;gap:8px;margin-top:10px}
.q-act button{flex:1;padding:12px;border-radius:12px;border:2px solid #dc2626;background:none;color:#dc2626;font-weight:800}
.q-act button.ok{background:#16a34a;border-color:#16a34a;color:#fff}
.q-src{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:0 0 10px}.q-src button{--c:#2563eb;text-align:left;padding:13px 14px;border-radius:16px;border:2px solid rgba(128,128,128,.25);background:transparent;color:inherit}.q-src .atl{--c:#0891b2}.q-src button.on{border-color:var(--c);background:var(--c);color:#fff}.q-src small,.q-src i{display:block;font-size:12px;font-style:normal;opacity:.8}.q-src b{display:block;font-size:19px}
.q-who{display:flex;gap:10px;align-items:center;margin:10px 0 4px;padding:10px;border-radius:14px;background:rgba(124,58,237,.1);color:inherit;text-decoration:none;word-break:break-word}.q-who img{width:56px;height:56px;border-radius:50%}
.q-empty{text-align:center;padding:40px 12px;opacity:.7}
#bfQ label.q-row{align-items:center;margin-top:8px}#bfQ select{flex:1;max-width:65%;padding:10px;border-radius:10px;border:2px solid #7c3aed;background:transparent;color:inherit;font-weight:800;font-size:14px}#bfQ option{color:#000;background:#fff}
</style>
<div id="bfQ" style="display:none;position:fixed;inset:0;z-index:9999;overflow:auto;padding:12px">
<div class="q-head"><div><b>🎁 Duyệt gamepass</b><small id="bfQTime"></small></div><span><button type="button" id="bfQReload">↻ Tải lại</button><button type="button" id="bfQClose">✕</button></span></div>
<div class="q-stats" id="bfQStats"></div>
<div class="q-tabs"><button type="button" class="on" data-t="wait">Chờ duyệt</button><button type="button" data-t="doing">Đang xử lý</button><button type="button" data-t="old">Lịch sử</button></div>
<div id="bfQList"></div></div><script>(function(){
var $=function(i){return document.getElementById(i)},q=$("bfQ"),D,tab="wait";
function el(g,c,t){var e=document.createElement(g);if(c)e.className=c;if(t!=null)e.textContent=t;return e}
function vnd(n){return Number(n||0).toLocaleString("vi-VN")+"đ"}
async function call(body){var r=await fetch(getBaseUrl()+"/api/admin/gamepass/orders",{method:body?"POST":"GET",headers:getAuthHeaders(),body:body?JSON.stringify(body):undefined}),d=await r.json();if(!d.status)throw new Error(d.message||"Lỗi");return d}
function btn(t,c,fn){var b=el("button",c,t);b.type="button";b.onclick=function(){fn(b)};return b}
async function act(o,action,b,force){if(!confirm(({move:"Chuyển qua Should",approve:"Duyệt đơn",done:"Hoàn tất đơn",cancel:"Huỷ và hoàn tiền"})[action]+": "+o.name+" cho @"+o.roblox_username+"?"))return;if((action==="cancel"||action==="move")&&o.ref&&o.ref!=="FAIL"){if(!confirm("Đơn đã gửi đại lý. Chỉ tiếp tục nếu bên đó CHẮC CHẮN không giao."))return;force=true}b.disabled=true;try{var d=await call({code:o.order_code,action:action,force:force,note:o.draft});alert(d.message)}catch(e){alert(e.message)}load()}
var ST={waiting:["⏳ Chờ duyệt","#d97706"],approved:["🔄 Đang xử lý đơn","#2563eb"],queued:["📥 Đang xếp hàng","#0891b2"],working:["🛠️ Đang làm","#7c3aed"],completed:["✅ Hoàn thành","#16a34a"]};
async function setStatus(o,sel,note){if(!confirm("Đổi đơn "+o.order_code+" sang: "+sel.options[sel.selectedIndex].text+"?")){sel.value=sel.dataset.cur;return}sel.disabled=true;try{var d=await call({code:o.order_code,action:"status",to:sel.value,note:note});alert(d.message)}catch(e){alert(e.message)}load()}
function card(o){var wait=tab!=="old",doing=wait&&o.partner_status!=="waiting",
st=wait?ST[o.partner_status]||ST.approved:o.status==="completed"?ST.completed:Number(o.refunded)?["✖ Đã huỷ, đã hoàn tiền","#dc2626"]:/cancel|refund/.test(o.status)?["✖ Đã huỷ","#dc2626"]:["🚚 Đang xử lý","#2563eb"],
c=el("div","q-card"),top=el("div","q-top"),name=el("div","q-name");c.style.setProperty("--c",st[1]);
if(o.icon){var img=new Image();img.src=o.icon;top.append(img)}
name.append(el("b","",o.name),el("span","q-tag",st[0]));top.append(name,el("span","q-price",vnd(o.price_vnd)));c.append(top);
if(o.who){var wl=el("a","q-who");wl.href="https://www.roblox.com/users/"+o.who.uid+"/profile";wl.target="_blank";wl.rel="noopener";if(o.who.avatar){var av=new Image();av.onerror=function(){av.remove()};av.src=o.who.avatar;wl.append(av)}wl.append(el("b","","✅ "+o.who.display+" (@"+o.who.name+")"));c.append(wl)}
function row(k,v,copy){var r=el("div","q-row"),s=el("span","",v+(copy?" 📋":""));if(copy)s.onclick=function(){navigator.clipboard.writeText(v).then(function(){s.textContent="Đã chép ✓";setTimeout(function(){s.textContent=v+" 📋"},1000)})};r.append(el("span","",k),s);c.append(r)}
row("Tài khoản Roblox",o.roblox_username,true);row("Khách trên web","@"+o.web_username);row("Giá gamepass",o.robux_amount+" R$");row("Mã đơn",o.order_code,true);
if(o.ref&&o.ref!=="FAIL"&&o.ref!=="SENDING")row("Mã đơn "+(o.src==="atl"?"Atlantis":"Should"),o.ref,true);
if(o.info){if(o.info.status)row("Đại lý báo",o.info.status);if(o.info.note)row("Nội dung đại lý",o.info.note);if(o.info.img){var pa=el("a");pa.href=o.info.img;pa.target="_blank";pa.rel="noopener";var pi=new Image();pi.src=o.info.img;pi.style.cssText="width:100%;border-radius:12px;margin-top:8px";pa.append(pi);c.append(pa)}}
var m=Math.max(0,Math.floor((Date.now()-Date.parse(o.created_at))/60000));
row("Đặt lúc",new Date(o.created_at).toLocaleString("vi-VN"));
if(wait)row("Đã chờ",m<60?m+" phút":m<1440?Math.floor(m/60)+" giờ":Math.floor(m/1440)+" ngày");
else if(o.partner_note)row("Ghi chú",o.partner_note);
var t=el("textarea");t.value=o.note;t.placeholder="Ghi nội dung cho đơn (khách sẽ thấy)";t.maxLength=1000;t.style.cssText="width:100%;min-height:60px;margin:8px 0;padding:8px;box-sizing:border-box";c.append(t,btn("💾 Lưu nội dung","",function(){call({code:o.order_code,action:"note",note:t.value}).then(function(d){o.note=t.value;alert(d.message)}).catch(function(e){alert(e.message)})}));
if(wait){var sel=el("select"),lb=el("label","q-row");Object.keys(ST).forEach(function(k){var p=el("option","",ST[k][0]);p.value=k;sel.append(p)});sel.value=sel.dataset.cur=ST[o.partner_status]?o.partner_status:"approved";sel.onchange=function(){setStatus(o,sel,t.value)};lb.append(el("span","","Đổi trạng thái"),sel);c.append(lb);
var a=el("div","q-act"),next=doing?"done":"approve";a.append(btn(doing?"✅ Hoàn tất":"✅ Duyệt","ok",function(b){o.draft=t.value;act(o,next,b)}),btn("✖ Huỷ, hoàn tiền","",function(b){o.draft=t.value;act(o,"cancel",b)}));if(o.src==="atl")a.append(btn("↪ Chuyển qua Should","",function(b){o.draft=t.value;act(o,"move",b)}));c.append(a);if(o.ref==="FAIL")row("Đại lý","⚠️ Gửi lỗi, duyệt lại hoặc huỷ")}
return c}
var S="sh",srcBox=el("div","q-src");[["sh","Nguồn 1","Should"],["atl","Nguồn 2","Atlantis"]].forEach(function(k){var x=btn("",k[0],function(){S=k[0];draw()});x.append(el("small","",k[1]),el("b","",k[2]),el("i"));srcBox.append(x)});document.querySelector("#bfQ .q-tabs").before(srcBox);
function draw(){srcBox.querySelectorAll("button").forEach(function(x){var k=x.classList.contains("sh")?"sh":"atl";x.classList.toggle("on",k===S);x.querySelector("i").textContent=(D?D.orders.filter(function(o){return o.src===k&&o.partner_status==="waiting"}).length:0)+" đơn chờ"});if(!D)return;var mine=function(o){return o.src===S},w=D.orders.filter(mine),list=tab==="old"?(D.history||[]).filter(mine):w.filter(function(o){return(o.partner_status==="waiting")===(tab==="wait")}),done=(D.stats||[]).find(function(s){return s.status==="completed"})||{n:0,v:0};
function sum(k){return w.reduce(function(a,o){return a+Number(o[k]||0)},0)}
$("bfQStats").textContent="";[["Đơn chưa xong",w.length],["Tiền đang chờ",vnd(sum("price_vnd"))],["Robux cần giao",sum("robux_amount")+" R$"],["Đã hoàn thành ("+done.n+" đơn)",vnd(done.v)]].forEach(function(x){var d=el("div");d.append(el("small","",x[0]),el("b","",x[1]));$("bfQStats").append(d)});
var nw=w.filter(function(o){return o.partner_status==="waiting"}).length,tb=document.querySelectorAll("#bfQ .q-tabs button");tb[0].textContent="Chờ duyệt ("+nw+")";tb[1].textContent="Đang xử lý ("+(w.length-nw)+")";var box=$("bfQList");box.textContent="";if(!list.length)box.append(el("div","q-empty",tab==="doing"?"Không có đơn nào đang xử lý.":tab==="wait"?"✅ Không có đơn nào chờ duyệt. Bấm Tải lại để kiểm tra đơn mới.":"Chưa có đơn nào trong lịch sử."));list.forEach(function(o){box.append(card(o))})}
async function load(){var box=$("bfQList");box.textContent="Đang tải…";try{D=await call();$("bfQTime").textContent="Cập nhật lúc "+new Date().toLocaleTimeString("vi-VN");draw()}catch(e){box.textContent=e.message}}
document.querySelectorAll("#bfQ .q-tabs button").forEach(function(b){b.onclick=function(){tab=b.dataset.t;document.querySelectorAll("#bfQ .q-tabs button").forEach(function(x){x.classList.toggle("on",x===b)});draw()}});
$("bfQBtn").onclick=function(){var s=getComputedStyle(document.body);q.style.background=s.backgroundColor==="rgba(0, 0, 0, 0)"?"#fff":s.backgroundColor;q.style.color=s.color;q.style.display="block";load();var n=document.querySelector(".bottom-nav");if(n)n.style.zIndex=10000};
function shut(){q.style.display="none";var n=document.querySelector(".bottom-nav");if(n)n.style.zIndex=""}$("bfQClose").onclick=shut;document.addEventListener("click",function(e){if(e.target.closest(".bottom-nav .nav-item"))shut()});$("bfQReload").onclick=load;
})();</script>`;
// Số dư ví tại các hệ thống (route admin). Key nằm trong Secret, không gửi xuống trình duyệt.
async function supplierBalances(env, origin) {
  const num = (v) => (v === null || v === undefined || v === "" || !Number.isFinite(Number(v)) ? null : Number(v));
  const one = async (name, hasKey, get) => {
    if (!hasKey) return { name, error: "Chưa cấu hình API key" };
    try {
      const d = await withTimeout(get(), 10000);
      const available = num(d?.available ?? d?.balance);
      if (available === null) return { name, error: "Hệ thống không trả về số dư" };
      return { name, available, balance: num(d.balance), hold: num(d.pendingHold), today: num(d.stats?.todaySpent), month: num(d.stats?.monthSpent) };
    } catch { return { name, error: "Không kết nối được hệ thống" }; }
  };
  const suppliers = await Promise.all([
    one("ShouldCare (Robux)", getShouldCareApiKey(env), async () => { const r = await callShouldCare(env, "/partner/me", { method: "GET" }); return r.ok ? r.data?.data || r.data : null; }),
  ]);
  return jsonRes({ status: true, suppliers }, 200, origin);
}
const SUP_JS = String.raw`<script>(function(){
var mark=document.getElementById("statPartner");if(!mark)return;
var box=document.createElement("div"),busy=false,at=0;box.className="pn w3";
box.innerHTML='<div style="display:flex;justify-content:space-between;align-items:center;gap:8px"><h3 style="margin:0">💼 Số dư hệ thống</h3><button type="button" style="border:0;border-radius:10px;padding:9px 12px;background:#5b47e8;color:#fff;font-weight:800">↻ Cập nhật</button></div><div></div><small style="opacity:.6"></small>';
mark.closest(".pn").before(box);
var btn=box.querySelector("button"),list=box.children[1],time=box.children[2];
function el(g,css,t){var e=document.createElement(g);e.style.cssText=css;if(t!=null)e.textContent=t;return e}
function vnd(n){return Number(n).toLocaleString("vi-VN")+"đ"}
function render(items){list.textContent="";items.forEach(function(s){
var low=!s.error&&s.available<50000,color=s.error||low?"#dc2626":"#16a34a",
c=el("div","margin:10px 0;padding:12px;border-radius:14px;background:rgba(124,58,237,.08);border-left:5px solid "+color);
c.append(el("div","font-weight:700",s.name),el("div","font-weight:800;color:"+color+";font-size:"+(s.error?"14px":"24px"),s.error||vnd(s.available)));
if(low)c.append(el("div","color:#dc2626;font-size:12px","⚠️ Sắp hết, nên nạp thêm"));
[["Số dư tổng",s.balance],["Đang tạm giữ",s.hold],["Đã chi hôm nay",s.today],["Đã chi tháng này",s.month]].forEach(function(x){if(s.hold==null&&s.today==null)return;if(x[1]==null)return;var r=el("div","display:flex;justify-content:space-between;padding:6px 0;border-top:1px dashed rgba(128,128,128,.3);font-size:13px");r.append(el("span","opacity:.65",x[0]),el("b","",vnd(x[1])));c.append(r)});
list.append(c)})}
async function load(){if(busy)return;busy=true;btn.disabled=true;if(!list.firstChild)list.textContent="Đang tải…";
try{var r=await fetch(getBaseUrl()+"/api/admin/suppliers/balance",{headers:getAuthHeaders()}),d=await r.json();if(!d.status)throw new Error(d.message||"Lỗi");render(d.suppliers);at=Date.now();time.textContent="Cập nhật lúc "+new Date().toLocaleTimeString("vi-VN")}catch(e){list.textContent="Chưa tải được: "+e.message;time.textContent=""}
busy=false;btn.disabled=false}
btn.onclick=load;
new MutationObserver(function(){if(Date.now()-at>30000)load()}).observe(mark,{childList:true});
})();</script>`;
function bfAdminPage(h) {
  h = h.replace('id="adminModeChooser">', (m) => m + '<button type="button" class="admin-mode-btn" id="bfQBtn"><span class="admin-mode-title">🎁 Duyệt gamepass</span></button>');
  const i = h.lastIndexOf("</body>");
  return (h.slice(0, i) + BF_ADMIN_JS + BF_QUEUE_JS + SUP_JS + h.slice(i)).replace('<div id="prBox">Đang tải…</div></div>', (m) => m + BF_ADMIN_HTML);
}
function serveAdmin(env) {
  if (!String(env.ADMIN_PASSWORD || "").trim()) return new Response("Not found", { status: 404 });
  // Trang chính nằm ở địa chỉ khác Worker: đặt biến SITE_URL (vd https://ten-web-cua-ban.com)
  const site = String(env.SITE_URL || "").trim().replace(/\/+$/, "");
  const html = bfAdminPage(ADMIN_HTML).replaceAll("location.href='index.html'", site ? `location.href=${JSON.stringify(site + "/index.html").replace(/"/g, "&quot;")}` : "history.back()");
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Robots-Tag": "noindex", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer" } });
}

// ===================== LỚP BẢO VỆ NGOÀI CÙNG =====================
const MAX_BODY_BYTES = 64 * 1024;
const IP_LIMIT_PER_MINUTE = 180;
const ipHits = new Map(); // đếm trong RAM từng isolate: chặn spam thô, không tốn lượt ghi D1

function isSpamming(ip) {
  const now = Date.now();
  if (ipHits.size > 5000) ipHits.clear();
  let hit = ipHits.get(ip);
  if (!hit || now > hit.reset) ipHits.set(ip, hit = { n: 0, reset: now + 60000 });
  return ++hit.n > IP_LIMIT_PER_MINUTE;
}

// Biến ALLOWED_ORIGINS, ví dụ: https://shop.com,https://www.shop.com (để trống = CHƯA khóa)
const SEPAY_PATHS = /^\/api\/(webhooks?\/sepay|sepay\/webhooks?)$/;

function allowedOrigins(env) {
  return String(env.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim()).filter(Boolean).map((x) => {
    try { return new URL(x.includes("://") ? x : `https://${x}`).origin.toLowerCase(); } catch { return ""; }
  }).filter(Boolean);
}

// Khóa link worker: chỉ web của shop, trang admin, SePay và proxy tin cậy được vào
function isLocked(request, env, path) {
  const allowed = allowedOrigins(env);
  if (!allowed.length || SEPAY_PATHS.test(path) || path === SC_WEBHOOK_PATH || path === "/api/gamepass/webhook" || isAdminRequest(request, env)) return false;
  if (request.headers.get("Sec-Fetch-Site") === "same-origin") return false;
  const from = String(request.headers.get("Origin") || "").toLowerCase();
  return from !== new URL(request.url).origin.toLowerCase() && !allowed.includes(from);
}

// Cloudflare Turnstile: web sao chép không lấy được mã xác minh hợp lệ cho tên miền của shop
async function turnstileOk(request, env, ip) {
  try {
    const token = String((await request.clone().json())?.turnstile_token || "");
    if (!token || token.length > 2048) return "thieu-ma-xac-minh";
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: new URLSearchParams({ secret: String(env.TURNSTILE_SECRET).trim(), response: token, remoteip: ip })
    });
    const data = await res.json();
    const hosts = allowedOrigins(env).map((o) => new URL(o).hostname);
    if (data.success !== true) return (data["error-codes"] || []).join(",") || "tu-choi";
    return !hosts.length || hosts.includes(data.hostname) ? "" : "sai-ten-mien";
  } catch {
    return "khong-kiem-tra-duoc";
  }
}

async function guardedFetch(request, env) {
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  // Sau proxy thì lấy IP thật của khách, chỉ tin khi đúng PROXY_KEY
  const viaProxy = Boolean(env.PROXY_KEY) && safeEqualStr(request.headers.get("X-Proxy-Key") || "", env.PROXY_KEY);
  const ip = (viaProxy && request.headers.get("X-Real-IP")) || request.headers.get("CF-Connecting-IP") || "unknown";
  const panel = String(env.ADMIN_PATH || "").trim();
  if (panel && path === `/api/${panel}`) return serveAdmin(env);
  const origin = request.headers.get("Origin") || "*";
  const post = request.method === "POST";
  const isLogin = post && /^\/api\/(auth\/|partner\/)?login$/.test(path);
  const isRegister = post && /^\/api\/(auth\/|partner\/)?register$/.test(path);
  const isAdmin = request.method !== "OPTIONS" && (path === "/api/admin/auth" || request.headers.has("X-Admin-Password"));
  const key = isLogin ? `login:${ip}` : (isAdmin ? `admin:${ip}` : "");
  const tooMany = () => jsonRes({ status: false, message: "Thử quá nhiều lần, vui lòng đợi ít phút." }, 429, origin);
  const isWebhook = SEPAY_PATHS.test(path) || path === SC_WEBHOOK_PATH || path === "/api/gamepass/webhook";
  const isAdminPath = path.startsWith("/api/admin/");
  if (!viaProxy && isLocked(request, env, path)) return new Response("Not found", { status: 404 });
  if (!isWebhook && !isAdminRequest(request, env)) {
    if (isSpamming(ip)) return tooMany();
    if (post && !isAdminPath) {
      const tooBig = () => jsonRes({ status: false, message: "Dữ liệu gửi lên quá lớn." }, 413, origin);
      if (Number(request.headers.get("Content-Length") || 0) > MAX_BODY_BYTES) return tooBig();
      if ((await request.clone().arrayBuffer()).byteLength > MAX_BODY_BYTES) return tooBig();
    }
  }
  try {
    // Đặt mua: tối đa 30 lần / 10 phút mỗi IP
    if (post && /^\/api\/(shop\/orders\/create|orders\/vsphone|shouldcare\/orders\/vsphone|blox\/buy|gamepass\/buy)$/.test(normalizeOrderPath(path).replace(/\/+$/, ""))
        && await countLimit(env, `buy:${ip}`, 600, true) > 30) return tooMany();
    if (isRegister && await countLimit(env, `reg:${ip}`, 3600, true) > 10) return tooMany();
    if (key && await countLimit(env, key, 900) >= 10) return tooMany();
  } catch (err) { console.error(err); }
  const botError = (isLogin || isRegister) && env.TURNSTILE_SECRET ? await turnstileOk(request, env, ip) : "";
  if (botError) {
    return jsonRes({ status: false, message: `Xác minh chống bot thất bại (${botError}). Hãy tải lại trang rồi thử lại.` }, 403, origin);
  }
  const res = await handleFetch(request, env);
  if (post && /\/(orders\/(create|vsphone)|blox\/buy)\/?$/.test(path)) recentOrdersMemo.t = 0;
  if (key && res.status === 401) await countLimit(env, key, 900, true).catch(() => {});
  if (!res.body || path.startsWith("/api/admin/") || isAdminRequest(request, env)) return res;
  const data = await res.json();
  return new Response(JSON.stringify(data, (k, v) => PRIVATE_KEYS.has(k) ? undefined : v), { status: res.status, headers: res.headers });
}

function withSecurityHeaders(res) {
  const out = new Response(res.body, res);
  out.headers.set("X-Content-Type-Options", "nosniff");
  out.headers.set("X-Frame-Options", "DENY");
  out.headers.set("Referrer-Policy", "no-referrer");
  out.headers.set("Strict-Transport-Security", "max-age=31536000");
  out.headers.set("Cache-Control", "no-store");
  return out;
}

// ===================== TIẾT KIỆM LƯỢT ĐỌC D1 =====================
// Kiểm tra bảng chỉ chạy 1 lần cho mỗi isolate thay vì mỗi request.
const once = (fn) => { let ok = false; return async (env) => { if (!ok) { await fn(env); ok = true; } }; };
ensureAuthTables = once(ensureAuthTables);
ensureUsersTotalDepositedColumn = once(ensureUsersTotalDepositedColumn);
ensureCardsTable = once(ensureCardsTable);
ensureRefundTable = once(ensureRefundTable);
ensureSepayTable = once(ensureSepayTable);
ensureOrdersTable = once(ensureOrdersTable);
ensureShopWalletOrdersTable = once(ensureShopWalletOrdersTable);
ensureVsphoneWalletOrdersTable = once(ensureVsphoneWalletOrdersTable);
ensureBlox = once(ensureBlox);

// Index đúng theo biểu thức trong câu WHERE (lower/upper) để D1 không quét cả bảng.
const SPEED_INDEXES = [
  ...["shop_wallet_orders", "vsphone_wallet_orders"].flatMap((t) => [
    [`ix_${t}_code`, `${t}(upper(order_code))`],
    [`ix_${t}_user`, `${t}(lower(web_username), created_at)`],
    [`ix_${t}_updated`, `${t}(updated_at)`],
  ]),
  ["ix_wt_ref", "wallet_transactions(ref_code, kind)"],
  ["ix_wt_user", "wallet_transactions(lower(username), id)"],
  ["ix_wt_user_kind", "wallet_transactions(username, kind)"],
  ["ix_users_name", "users(lower(username))"],
  ["ix_users_email", "users(lower(email))"],
  ["ix_sepay_user", "sepay_transactions(lower(matched_username))"],
  ["ix_sepay_status", "sepay_transactions(status)"],
  ["ix_sepay_created", "sepay_transactions(created_at)"],
  ["ix_blox_buyer", "blox_accounts(lower(buyer))"],
  ["ix_blox_order", "blox_accounts(order_code)"],
  ["ix_sc_user", "shouldcare_orders(lower(username))"],
];
let speedIndexesReady = false;
async function ensureSpeedIndexes(env) {
  if (speedIndexesReady || !hasDb(env)) return;
  const res = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='index'").all();
  const have = new Set((res.results || []).map((r) => r.name));
  const missing = SPEED_INDEXES.filter(([n]) => !have.has(n));
  if (missing.length) { // đảm bảo bảng có trước khi tạo index
    for (const ensure of [ensureOrderDiscordLogTable, ensureAuthTables, ensureSepayTable, ensureOrdersTable, ensureBlox]) await ensure(env).catch(() => null);
  }
  for (const [name, on] of missing) {
    try { await env.DB.prepare(`CREATE INDEX IF NOT EXISTS ${name} ON ${on}`).run(); } catch (e) { console.error(name, e?.message); }
  }
  speedIndexesReady = true;
}

// Giãn việc nặng của cron: trả true tối đa 1 lần trong mỗi khoảng ms.
async function claimEvery(env, key, ms) {
  await ensureOrderDiscordLogTable(env);
  const now = Date.now();
  const r = await env.DB.prepare("INSERT INTO order_discord_log (order_code,kind,status,attempts,created_at) VALUES (?1,'meta','meta',0,?2) ON CONFLICT(order_code) DO UPDATE SET created_at=?2 WHERE created_at<?3")
    .bind(key, new Date(now).toISOString(), new Date(now - ms).toISOString()).run();
  return Number(r.meta?.changes || 0) > 0;
}

// Không phụ thuộc cron: khách mở danh sách đơn thì worker tự hỏi hệ thống ở nền, tối đa 5 phút/lần.
let lastLazySyncAt = 0;
function lazySync(request, env, ctx) {
  const path = new URL(request.url).pathname;
  if (request.method === "OPTIONS" || !ctx?.waitUntil || !hasDb(env) || Date.now() - lastLazySyncAt < 300000) return;
  if (path.includes("/admin/") || !/\/(orders|orders\/me|orders\/vsphone\/me)\/?$/.test(path)) return;
  lastLazySyncAt = Date.now();
  ctx.waitUntil((async () => {
    if (!(await claimEvery(env, "__sync__", 270000))) return;
    await Promise.all([syncShopWalletOrders(env, 10), syncVsphoneWalletOrders(env, 10)]);
    await dispatchDoneOrderWebhooks(env);
  })().catch(() => null));
}
const boardCache = new Map(); // bảng xếp hạng công khai, giữ 5 phút

// ===================== DOANH THU NGÀY (giờ Việt Nam) =====================
const VN_OFFSET_MS = 7 * 3600000;
const vnDay = (ms = Date.now()) => new Date(ms + VN_OFFSET_MS).toISOString().slice(0, 10);
const vnd = (n) => `${Number(n || 0).toLocaleString("vi-VN")}đ`;

// Doanh thu = tiền khách nạp qua SePay đã cộng ví trong ngày (khớp ô "Hôm nay đã cộng" ở tab Nạp tiền).
async function getDailyRevenue(env, day = vnDay()) {
  await ensureSepayTable(env);
  const start = Date.parse(`${day}T00:00:00+07:00`);
  const res = await env.DB.prepare("SELECT status, matched_username, transfer_amount, credited_amount, created_at FROM sepay_transactions WHERE created_at>=?1 AND created_at<?2 AND status IN ('credited','unmatched') ORDER BY created_at")
    .bind(new Date(start).toISOString(), new Date(start + 86400000).toISOString()).all();
  const rows = res.results || [];
  const list = rows.filter((r) => r.status === "credited");
  const other = rows.filter((r) => r.status === "unmatched");
  const sum = (a, k) => a.reduce((s, r) => s + Number(r[k] || 0), 0);
  return { day, total: sum(list, "credited_amount"), count: list.length, list, unmatched: { count: other.length, total: sum(other, "transfer_amount") } };
}

// Gửi 1 lần/ngày lúc 23:59. Nếu lỡ giờ hoặc gửi lỗi, lần cron sau gửi bù ngày hôm trước.
async function sendDailyRevenueReport(env, at = Date.now()) {
  const url = String(env.DISCORD_REVENUE_WEBHOOK_URL || env.DISCORD_WEBHOOK_URL || env.SEPAY_DEPOSIT_WEBHOOK_URL || "").trim();
  if (!url || !hasDb(env)) return;
  const vn = new Date(at + VN_OFFSET_MS);
  const day = vn.getUTCHours() === 23 && vn.getUTCMinutes() >= 59 ? vnDay(at) : vnDay(at - 86400000);
  const key = `__revenue__${day}`;
  await ensureOrderDiscordLogTable(env);
  const claim = await env.DB.prepare("INSERT OR IGNORE INTO order_discord_log (order_code,kind,status,attempts,created_at) VALUES (?1,'meta','meta',0,?2)").bind(key, new Date().toISOString()).run();
  if (!claim.meta?.changes) return;
  try {
    const r = await getDailyRevenue(env, day);
    const hhmm = (t) => new Date(Date.parse(t) + VN_OFFSET_MS).toISOString().slice(11, 16);
    const lines = r.list.map((o) => `• ${hhmm(o.created_at)} \`${o.matched_username}\`: +${vnd(o.credited_amount)}`);
    let detail = "";
    for (const [i, line] of lines.entries()) {
      if (detail.length + line.length > 3500) { detail += `… và ${lines.length - i} giao dịch khác`; break; }
      detail += line + "\n";
    }
    const embed = {
      title: `📊 Doanh thu ngày ${day.split("-").reverse().join("/")}`,
      color: 0x0d9488,
      description: `**Tổng nạp SePay: ${vnd(r.total)}** (${r.count} giao dịch)\n\n${detail || "Không có giao dịch nạp."}`,
      fields: [{ name: "Chưa khớp tài khoản", value: `${r.unmatched.count} giao dịch • ${vnd(r.unmatched.total)}` }]
    };
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "Shop Miyano • Doanh thu", allowed_mentions: { parse: [] }, embeds: [embed] }) });
    if (!res.ok) throw new Error(`Discord ${res.status}`);
  } catch (e) {
    await env.DB.prepare("DELETE FROM order_discord_log WHERE order_code=?1").bind(key).run();
    throw e;
  }
}

export default {
  async fetch(request, env, ctx) {
    if (!speedIndexesReady) ctx?.waitUntil?.(ensureSpeedIndexes(env).catch(() => null));
    lazySync(request, env, ctx);
    const url = new URL(request.url);
    const boardKey = request.method === "GET" && /\/leaderboard\/?$/.test(url.pathname) && !isAdminRequest(request, env)
      ? `${url.pathname}|${url.searchParams.get("limit")}|${request.headers.get("Origin")}` : "";
    const hit = boardKey && boardCache.get(boardKey);
    if (hit && Date.now() - hit.at < 300000) return new Response(hit.body, { headers: hit.headers });
    const response = withSecurityHeaders(await guardedFetch(request, env));
    if (boardKey && response.status === 200) {
      if (boardCache.size > 20) boardCache.clear();
      boardCache.set(boardKey, { at: Date.now(), body: await response.clone().text(), headers: [...response.headers] });
    }
    // Sau khi một request có thể làm đơn hoàn tất (đồng bộ đơn...), quét và gửi Discord ở nền.
    // Chống trùng nằm ở khóa D1, nên chạy song song với cron cũng an toàn. Throttle 5s mỗi isolate cho đỡ tốn D1.
    try {
      if (ctx && typeof ctx.waitUntil === "function" && shouldDispatchAfterRequest(request) && Date.now() - lastDoneWebhookDispatchAt > 30000) {
        lastDoneWebhookDispatchAt = Date.now();
        ctx.waitUntil(dispatchDoneOrderWebhooks(env).catch(() => null));
      }
    } catch {}
    return response;
  },

  async scheduled(event, env, ctx) {
    const run = async () => {
      await ensureSpeedIndexes(env).catch(() => null);
      if (await claimEvery(env, "__sync__", 270000)) { // hỏi hệ thống ~5 phút/lần
        await Promise.all([syncShopWalletOrders(env, 20).catch(() => null), syncVsphoneWalletOrders(env, 20).catch(() => null)]);
      }
      await atlSync(env).catch(() => null);
      await dispatchDoneOrderWebhooks(env).catch(() => null);
      await sendDailyRevenueReport(env, event?.scheduledTime || Date.now()).catch((e) => console.error("revenue", e?.message));
      if (await claimEvery(env, "__cleanup__", 86400000)) await cleanupOldOrders(env); // dọn đơn cũ 1 lần/ngày
    };
    const task = run().catch((e) => console.error("cron", e?.message));
    if (ctx?.waitUntil) ctx.waitUntil(task); else await task;
  }
};
