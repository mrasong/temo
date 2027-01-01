export interface Env {
  DB: D1Database;
  TEMO_PUBLIC_KEYS: string;
  TEMO_ADMINS?: string;
  DEFAULT_TTL?: string;
  MAX_TTL?: string;
}

interface PageRow {
  id: string;
  owner: string;
  format: string;
  encoding: string;
  body: ArrayLike<number>;
  raw_body: ArrayLike<number> | null;
  size: number;
  max_views: number;
  views: number;
  sandbox: number;
  expires_at: number;
  created_at: number;
}

interface KeyEntry {
  clientID: string;
  owner: string;
  isAdmin: boolean;
  key: CryptoKey;
}

const ID_RE = /^[a-z0-9][a-z0-9-]{2,31}$/;
const BOT_UA_RE =
  /MicroMessenger|TelegramBot|Slackbot|Discordbot|WhatsApp|Twitterbot|facebookexternalhit|LinkedInBot|Preview|Crawler|Spider|Bot\b/i;

const NO_CACHE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store, no-cache, must-revalidate",
  "X-Robots-Tag": "noindex, nofollow, noarchive",
};

const DEFAULT_ID_LENGTH = 16;
const MAX_D1_PAYLOAD_BYTES = 1_900_000;
const MAX_AUTH_BODY_BYTES = 2_500_000;

const AUTH_SCHEME = "TEMO-Ed25519";
const AUTH_DOMAIN = "temo-v1";
const MAX_CLOCK_SKEW_SEC = 300;
const EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

let cachedRingKey = "";
let cachedKeyRing: Map<string, KeyEntry> | null = null;

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // 1. 管理接口（全部前置 TEMO-Ed25519 签名鉴权，未通过 0 次 D1 查询）
    if (path === "/api/pages" || path.startsWith("/api/pages/") || path === "/api/admin/pages") {
      const auth = await verifyEd25519(request, env.TEMO_PUBLIC_KEYS, env.TEMO_ADMINS);
      if (!auth.ok) {
        if (auth.status === 401) {
          return json({ error: auth.error }, 401, { "WWW-Authenticate": AUTH_SCHEME });
        }
        return json({ error: auth.error }, auth.status);
      }

      if (path === "/api/admin/pages") {
        if (!auth.isAdmin) {
          return json({ error: "forbidden" }, 403);
        }
        if (method === "GET") {
          return handleListAll(env);
        }
        if (method === "DELETE") {
          return handleDeleteAllEveryone(env);
        }
        return json({ error: "method not allowed" }, 405);
      }

      if (path === "/api/pages" && method === "GET") {
        return handleListByOwner(env, auth.owner);
      }
      if (path === "/api/pages" && method === "POST") {
        return handleUpsert(request, env, null, auth);
      }
      if (path === "/api/pages" && method === "DELETE") {
        return handleDeleteAllByOwner(env, auth.owner);
      }

      const id = path.slice("/api/pages/".length);
      if (!ID_RE.test(id)) {
        return json({ error: "invalid id" }, 400);
      }
      if (method === "PUT") {
        return handleUpsert(request, env, id, auth);
      }
      if (method === "DELETE") {
        return handleDeleteOne(env, id, auth);
      }
      return json({ error: "method not allowed" }, 405);
    }

    // 2. 公开访问接口（只允许 GET / HEAD）
    if (method !== "GET" && method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405, headers: NO_CACHE_HEADERS });
    }

    if (path === "/") {
      return new Response(method === "HEAD" ? null : "temo", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", ...NO_CACHE_HEADERS },
      });
    }

    // 预筛路径：拦截 /favicon.ico、/.env、/wp-admin 等无效扫描，不碰 D1
    let rawMode = false;
    let id = path.slice(1);
    if (id.endsWith(".raw")) {
      rawMode = true;
      id = id.slice(0, -4);
    }
    if (!ID_RE.test(id)) {
      return new Response("Not Found", { status: 404, headers: NO_CACHE_HEADERS });
    }

    return handleGetPage(request, env, ctx, id, rawMode);
  },

  // Cron Trigger：定时物理抹除过期记录（跳过 expires_at = -1 的永久页面）
  async scheduled(_event: ScheduledEvent, env: Env): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare("DELETE FROM pages WHERE expires_at >= 0 AND expires_at <= ?").bind(now).run();
  },
};

// ---------------- 管理端处理器 ----------------

async function handleListByOwner(env: Env, owner: string): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const { results } = await env.DB.prepare(
    `SELECT id, format, size, max_views, views, sandbox, expires_at, created_at
     FROM pages
     WHERE owner = ? AND (expires_at < 0 OR expires_at > ?)
     ORDER BY created_at DESC`
  )
    .bind(owner, now)
    .all();

  return json({ pages: results });
}

async function handleListAll(env: Env): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const { results } = await env.DB.prepare(
    `SELECT id, owner, format, size, max_views, views, sandbox, expires_at, created_at
     FROM pages
     WHERE expires_at < 0 OR expires_at > ?
     ORDER BY created_at DESC`
  )
    .bind(now)
    .all();

  return json({ pages: results });
}

async function authorizePageMutation(
  env: Env,
  id: string,
  auth: { owner: string; isAdmin: boolean },
  now: number
): Promise<Response | null> {
  const existing = await env.DB.prepare("SELECT owner, expires_at FROM pages WHERE id = ?")
    .bind(id)
    .first<{ owner: string; expires_at: number }>();
  if (!existing) {
    return json({ error: "not found" }, 404);
  }
  if (existing.expires_at >= 0 && existing.expires_at <= now) {
    await env.DB.prepare("DELETE FROM pages WHERE id = ? AND expires_at >= 0 AND expires_at <= ?")
      .bind(id, now)
      .run();
    return json({ error: "not found" }, 404);
  }
  if (!auth.isAdmin && existing.owner !== auth.owner) {
    return json({ error: "forbidden" }, 403);
  }
  return null;
}

async function handleUpsert(
  request: Request,
  env: Env,
  targetId: string | null,
  auth: { owner: string; isAdmin: boolean }
): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const maxTTL = parseTTL(env.MAX_TTL ?? "30d", 30 * 86400);
  let defaultTTL = parseTTL(env.DEFAULT_TTL ?? "3d", 3 * 86400);
  if (defaultTTL === -1 && maxTTL !== -1) {
    defaultTTL = maxTTL;
  }

  let ttlSec = parseTTL(request.headers.get("X-Temo-TTL") ?? "", defaultTTL);
  if (ttlSec === -1 && maxTTL !== -1) {
    return json({ error: "infinite TTL is disabled by server max_ttl" }, 400);
  }
  if (ttlSec !== -1 && maxTTL !== -1) {
    ttlSec = Math.min(ttlSec, maxTTL);
  }
  const formatHeader = request.headers.get("X-Temo-Format");
  const format =
    formatHeader === "md" || formatHeader === "txt" || formatHeader === "json"
      ? formatHeader
      : "html";
  const encoding = request.headers.get("X-Temo-Encoding") === "identity" ? "identity" : "gzip";
  const maxViews = Math.max(0, parseInt(request.headers.get("X-Temo-Max-Views") ?? "0", 10) || 0);
  const sandbox = request.headers.get("X-Temo-Sandbox") === "1" ? 1 : 0;
  const origSize = Math.max(0, parseInt(request.headers.get("X-Temo-Size") ?? "0", 10) || 0);

  let id = targetId;
  if (!id) {
    const slug = request.headers.get("X-Temo-Slug")?.trim().toLowerCase();
    if (slug) {
      if (!ID_RE.test(slug)) {
        return json({ error: "invalid slug (3-32 chars, [a-z0-9-])" }, 400);
      }
      id = slug;
    } else {
      id = randomId(DEFAULT_ID_LENGTH);
    }
  }

  // 支持两种上传方式：multipart/form-data（同时传 body + raw_body）或直接二进制 body
  let bodyBytes: Uint8Array;
  let rawBytes: Uint8Array | null = null;
  const ct = request.headers.get("Content-Type") ?? "";

  if (ct.includes("multipart/form-data")) {
    const form = await request.formData();
    const bodyPart = form.get("body");
    if (!bodyPart || typeof bodyPart === "string") {
      return json({ error: "missing body part" }, 400);
    }
    bodyBytes = new Uint8Array(await bodyPart.arrayBuffer());

    const rawPart = form.get("raw_body");
    if (rawPart && typeof rawPart !== "string") {
      rawBytes = new Uint8Array(await rawPart.arrayBuffer());
    }
  } else {
    bodyBytes = new Uint8Array(await request.arrayBuffer());
  }

  if (format !== "md") {
    rawBytes = null;
  }
  if (bodyBytes.byteLength === 0) {
    return json({ error: "empty body" }, 400);
  }
  // 留出余量，避免触碰 D1 单行 2MB 硬限制
  const totalBytes = bodyBytes.byteLength + (rawBytes?.byteLength ?? 0);
  if (totalBytes > MAX_D1_PAYLOAD_BYTES) {
    return json({ error: "payload too large for D1 (max ~1.9MB compressed)" }, 413);
  }

  const expiresAt = ttlSec === -1 ? -1 : now + ttlSec;
  const size = origSize || bodyBytes.byteLength;

  if (targetId) {
    // PUT：先校验存活与归属（过期行直接清理返回 404，防止泄露归属或复活过期页）
    const denied = await authorizePageMutation(env, id, auth, now);
    if (denied) {
      return denied;
    }

    // SQL WHERE 再次带 owner 与存活条件，避免 D1 并发下的 SELECT -> UPDATE TOCTOU 竞态
    const res = auth.isAdmin
      ? await env.DB.prepare(
          `UPDATE pages
           SET format = ?, encoding = ?, body = ?, raw_body = ?, size = ?,
               max_views = ?, views = 0, sandbox = ?, expires_at = ?
           WHERE id = ? AND (expires_at < 0 OR expires_at > ?)`
        )
          .bind(format, encoding, bodyBytes, rawBytes, size, maxViews, sandbox, expiresAt, id, now)
          .run()
      : await env.DB.prepare(
          `UPDATE pages
           SET format = ?, encoding = ?, body = ?, raw_body = ?, size = ?,
               max_views = ?, views = 0, sandbox = ?, expires_at = ?
           WHERE id = ? AND owner = ? AND (expires_at < 0 OR expires_at > ?)`
        )
          .bind(format, encoding, bodyBytes, rawBytes, size, maxViews, sandbox, expiresAt, id, auth.owner, now)
          .run();

    if (!res.meta.changes) {
      return json({ error: "not found" }, 404);
    }
  } else {
    // 清理同 ID 的已过期记录，允许过期 slug 被复用（不误删 expires_at = -1 的永久页面）
    await env.DB.prepare("DELETE FROM pages WHERE id = ? AND expires_at >= 0 AND expires_at <= ?").bind(id, now).run();

    try {
      await env.DB.prepare(
        `INSERT INTO pages
         (id, owner, format, encoding, body, raw_body, size, max_views, views, sandbox, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
      )
        .bind(id, auth.owner, format, encoding, bodyBytes, rawBytes, size, maxViews, sandbox, expiresAt, now)
        .run();
    } catch (err) {
      const msg = String(err);
      if (msg.includes("UNIQUE")) {
        return json({ error: "slug already exists" }, 409);
      }
      throw err;
    }
  }

  const origin = new URL(request.url).origin;
  return json(
    {
      id,
      url: `${origin}/${id}`,
      raw_url: rawBytes ? `${origin}/${id}.raw` : undefined,
      expires_at: expiresAt,
      max_views: maxViews,
    },
    targetId ? 200 : 201
  );
}

async function handleDeleteOne(
  env: Env,
  id: string,
  auth: { owner: string; isAdmin: boolean }
): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const denied = await authorizePageMutation(env, id, auth, now);
  if (denied) {
    return denied;
  }

  const res = auth.isAdmin
    ? await env.DB.prepare("DELETE FROM pages WHERE id = ? AND (expires_at < 0 OR expires_at > ?)")
        .bind(id, now)
        .run()
    : await env.DB.prepare(
        "DELETE FROM pages WHERE id = ? AND owner = ? AND (expires_at < 0 OR expires_at > ?)"
      )
        .bind(id, auth.owner, now)
        .run();
  if (!res.meta.changes) {
    return json({ error: "not found" }, 404);
  }
  return json({ deleted: id });
}

async function handleDeleteAllByOwner(env: Env, owner: string): Promise<Response> {
  const res = await env.DB.prepare("DELETE FROM pages WHERE owner = ?").bind(owner).run();
  return json({ deleted_count: res.meta.changes ?? 0 });
}

async function handleDeleteAllEveryone(env: Env): Promise<Response> {
  const res = await env.DB.prepare("DELETE FROM pages").run();
  return json({ deleted_count: res.meta.changes ?? 0 });
}

// ---------------- 公开访问处理器 ----------------

async function handleGetPage(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  id: string,
  rawMode: boolean
): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare("SELECT * FROM pages WHERE id = ?").bind(id).first<PageRow>();

  if (!row) {
    return new Response("Not Found", { status: 404, headers: NO_CACHE_HEADERS });
  }

  // 已过期：立刻触发物理删除并返回 404（expires_at = -1 表示永不过期）
  if (row.expires_at >= 0 && row.expires_at <= now) {
    ctx.waitUntil(
      env.DB.prepare("DELETE FROM pages WHERE id = ? AND expires_at >= 0 AND expires_at <= ?")
        .bind(id, now)
        .run()
    );
    return new Response("Not Found", { status: 404, headers: NO_CACHE_HEADERS });
  }

  // 阅后即焚逻辑
  if (row.max_views > 0) {
    const ua = request.headers.get("User-Agent") ?? "";
    // 拦截聊天软件 Link Preview 爬虫或 HEAD 探测，不消耗浏览次数
    if (request.method === "HEAD" || BOT_UA_RE.test(ua)) {
      return new Response(null, { status: 204, headers: NO_CACHE_HEADERS });
    }

    // 原子递增计数，避免高并发多看一次
    const updated = await env.DB.prepare(
      `UPDATE pages SET views = views + 1
       WHERE id = ? AND (expires_at < 0 OR expires_at > ?) AND views < max_views
       RETURNING views`
    )
      .bind(id, now)
      .first<{ views: number }>();

    if (!updated) {
      return new Response("Not Found", { status: 404, headers: NO_CACHE_HEADERS });
    }

    // 达到最大次数：同步物理删除，确保下次刷新立刻 404
    if (updated.views >= row.max_views) {
      await env.DB.prepare("DELETE FROM pages WHERE id = ?").bind(id).run();
    }
  }

  const rawBlob = rawMode ? row.raw_body : row.body;
  if (!rawBlob) {
    return new Response("Not Found", { status: 404, headers: NO_CACHE_HEADERS });
  }

  const headers = new Headers(NO_CACHE_HEADERS);
  if (rawMode || row.format === "txt") {
    headers.set("Content-Type", "text/plain; charset=utf-8");
    headers.set("X-Content-Type-Options", "nosniff");
  } else if (row.format === "json") {
    headers.set("Content-Type", "application/json; charset=utf-8");
    headers.set("X-Content-Type-Options", "nosniff");
  } else {
    headers.set("Content-Type", "text/html; charset=utf-8");
    if (row.sandbox === 1) {
      headers.set("Content-Security-Policy", "sandbox");
    }
  }

  if (request.method === "HEAD") {
    return new Response(null, { status: 200, headers });
  }

  const payload = new Uint8Array(rawBlob);

  // Gzip 透传或按需解压
  if (row.encoding === "gzip") {
    const acceptEnc = request.headers.get("Accept-Encoding") ?? "";
    headers.set("Vary", "Accept-Encoding");
    if (acceptEnc.includes("gzip")) {
      headers.set("Content-Encoding", "gzip");
      return new Response(payload, {
        status: 200,
        headers,
        encodeBody: "manual",
      } as ResponseInit);
    }
    // 客户端不支持 gzip 时实时流式解压
    const decompressed = new Response(payload).body!.pipeThrough(new DecompressionStream("gzip"));
    return new Response(decompressed, { status: 200, headers });
  }

  return new Response(payload, { status: 200, headers });
}

// ---------------- TEMO-Ed25519 鉴权 ----------------

type AuthResult =
  | { ok: true; clientID: string; owner: string; isAdmin: boolean }
  | { ok: false; status: number; error: string };

async function verifyEd25519(
  request: Request,
  publicKeysSpec: string,
  adminsSpec?: string
): Promise<AuthResult> {
  if (!publicKeysSpec || !publicKeysSpec.trim()) {
    return { ok: false, status: 401, error: "unauthorized" };
  }

  const parsed = parseAuthHeader(request.headers.get("Authorization") ?? "");
  if (!parsed) {
    return { ok: false, status: 401, error: "unauthorized" };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - parsed.ts) > MAX_CLOCK_SKEW_SEC) {
    return { ok: false, status: 401, error: "signature expired: check system clock" };
  }

  let ring: Map<string, KeyEntry>;
  try {
    ring = await loadKeyRing(publicKeysSpec, adminsSpec ?? "");
  } catch (err) {
    console.error("invalid TEMO_PUBLIC_KEYS configuration", err);
    return { ok: false, status: 500, error: "server auth misconfigured" };
  }

  const entry = ring.get(parsed.kid);
  if (!entry) {
    return { ok: false, status: 401, error: "unauthorized" };
  }

  const method = request.method.toUpperCase();
  let bodyHash = EMPTY_BODY_SHA256;
  if (method === "POST" || method === "PUT") {
    const cl = parseInt(request.headers.get("Content-Length") ?? "0", 10);
    if (Number.isFinite(cl) && cl > MAX_AUTH_BODY_BYTES) {
      return { ok: false, status: 413, error: "payload too large for D1 (max ~1.9MB compressed)" };
    }
    const bodyBuf = await request.clone().arrayBuffer();
    if (bodyBuf.byteLength > MAX_AUTH_BODY_BYTES) {
      return { ok: false, status: 413, error: "payload too large for D1 (max ~1.9MB compressed)" };
    }
    if (bodyBuf.byteLength > 0) {
      bodyHash = await sha256Hex(bodyBuf);
    }
  }

  const path = new URL(request.url).pathname;
  const canonical = `${AUTH_DOMAIN}\n${method}\n${path}\n${parsed.ts}\n${bodyHash}`;
  const msgBytes = new TextEncoder().encode(canonical);

  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    entry.key,
    parsed.sig,
    msgBytes
  );
  if (!valid) {
    return { ok: false, status: 401, error: "unauthorized" };
  }

  return { ok: true, clientID: entry.clientID, owner: entry.owner, isAdmin: entry.isAdmin };
}

function parseAuthHeader(header: string): { kid: string; ts: number; sig: Uint8Array } | null {
  const h = header.trim();
  if (!h) return null;
  const spaceIdx = h.indexOf(" ");
  if (spaceIdx <= 0) return null;

  const scheme = h.slice(0, spaceIdx);
  if (scheme.toLowerCase() !== AUTH_SCHEME.toLowerCase()) return null;

  let kid = "";
  let ts = 0;
  let sig: Uint8Array | null = null;
  let hasKid = false;
  let hasTs = false;
  let hasSig = false;

  for (const part of h.slice(spaceIdx + 1).split(",")) {
    const kv = part.trim();
    if (!kv) continue;
    const eqIdx = kv.indexOf("=");
    if (eqIdx <= 0) return null;
    const k = kv.slice(0, eqIdx).trim().toLowerCase();
    const v = kv.slice(eqIdx + 1).trim();
    if (!v) return null;

    if (k === "kid") {
      if (hasKid) return null;
      kid = v;
      hasKid = true;
    } else if (k === "ts") {
      if (hasTs || !/^-?\d+$/.test(v)) return null;
      const n = Number(v);
      if (!Number.isSafeInteger(n)) return null;
      ts = n;
      hasTs = true;
    } else if (k === "sig") {
      if (hasSig) return null;
      const decoded = base64UrlDecode(v);
      if (!decoded || decoded.byteLength !== 64) return null;
      sig = decoded;
      hasSig = true;
    } else {
      return null;
    }
  }

  if (!hasKid || !hasTs || !hasSig || !sig) return null;
  return { kid, ts, sig };
}

function ownerFromClientID(clientID: string): string {
  const s = clientID.trim();
  if (!s) {
    throw new Error("empty client ID in TEMO_PUBLIC_KEYS");
  }
  if (/\s/.test(s)) {
    throw new Error(`invalid client ID "${clientID}": must not contain whitespace`);
  }
  const slashIdx = s.indexOf("/");
  if (slashIdx < 0) {
    return s.toLowerCase();
  }
  const user = s.slice(0, slashIdx);
  const device = s.slice(slashIdx + 1);
  if (!user || !device || device.includes("/")) {
    throw new Error(`invalid client ID "${clientID}": expected "user" or "user/device"`);
  }
  return user.toLowerCase();
}

function parseAdmins(spec?: string): Set<string> {
  const out = new Set<string>();
  if (!spec) return out;
  for (const part of spec.split(",")) {
    const item = part.trim().toLowerCase();
    if (item) out.add(item);
  }
  return out;
}

async function loadKeyRing(spec: string, adminsSpec = ""): Promise<Map<string, KeyEntry>> {
  const trimmedKeys = spec.trim();
  const trimmedAdmins = adminsSpec.trim();
  const cacheKey = `${trimmedKeys}\0${trimmedAdmins}`;
  if (cachedKeyRing && cachedRingKey === cacheKey) {
    return cachedKeyRing;
  }

  const adminSet = parseAdmins(trimmedAdmins);
  const rawEntries = parsePublicKeysSpec(trimmedKeys);
  const ring = new Map<string, KeyEntry>();
  const seenIDs = new Set<string>();

  for (const entry of rawEntries) {
    const pubBytes = parsePublicKeyBytes(entry.rawKey);
    const kid = await computeKeyID(pubBytes);
    const clientID = entry.label || kid;
    const lowerID = clientID.toLowerCase();
    const owner = ownerFromClientID(clientID);
    if (seenIDs.has(lowerID)) {
      throw new Error(`duplicate client ID ${clientID}`);
    }
    if (ring.has(kid)) {
      const prev = ring.get(kid)!;
      throw new Error(`duplicate public key (kid=${kid}) shared by ${prev.clientID} and ${clientID}`);
    }
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      pubBytes,
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const isAdmin = adminSet.has(lowerID) || adminSet.has(owner);
    seenIDs.add(lowerID);
    ring.set(kid, { clientID, owner, isAdmin, key: cryptoKey });
  }

  if (ring.size === 0) {
    throw new Error("no valid public keys in TEMO_PUBLIC_KEYS");
  }
  cachedRingKey = cacheKey;
  cachedKeyRing = ring;
  return ring;
}

function parsePublicKeysSpec(spec: string): Array<{ label: string; rawKey: string }> {
  if (spec.startsWith("{")) {
    const parsed = JSON.parse(spec) as Record<string, unknown>;
    const out: Array<{ label: string; rawKey: string }> = [];
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v !== "string") {
        throw new Error(`public key for ${k} must be a string`);
      }
      const label = k.trim();
      if (!label) throw new Error("empty client ID in TEMO_PUBLIC_KEYS");
      out.push({ label, rawKey: v });
    }
    return out;
  }

  const out: Array<{ label: string; rawKey: string }> = [];
  for (const part of spec.split(",")) {
    const item = part.trim();
    if (!item) continue;
    const colonIdx = item.indexOf(":");
    if (colonIdx > 0) {
      out.push({
        label: item.slice(0, colonIdx).trim(),
        rawKey: item.slice(colonIdx + 1).trim(),
      });
    } else {
      out.push({ label: "", rawKey: item });
    }
  }
  return out;
}

function parsePublicKeyBytes(input: string): Uint8Array {
  const s = input.trim();
  if (s.startsWith("-----BEGIN ")) {
    throw new Error("PEM format is not accepted directly; convert with `temo keygen --from-pem`");
  }
  const raw = base64UrlDecode(s);
  if (!raw || raw.byteLength !== 32) {
    throw new Error("invalid Ed25519 public key (expected 43-char unpadded base64url)");
  }
  return raw;
}

async function computeKeyID(rawPub: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", rawPub));
  return base64UrlEncode(digest.slice(0, 12));
}

async function sha256Hex(buf: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  let hex = "";
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function base64UrlDecode(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const padLen = (4 - (s.length % 4)) % 4;
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---------------- 工具函数 ----------------

function parseTTL(input: string, fallback: number): number {
  const s = input.trim().toLowerCase();
  if (!s) return fallback;
  if (s === "never" || s === "inf" || s === "infinite" || s === "-1") {
    return -1;
  }
  const m = /^(\d+)(s|m|h|d)?$/.exec(s);
  if (!m) return fallback;
  const n = parseInt(m[1], 10);
  const unit = m[2] ?? "s";
  const mult: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
  const sec = n * mult[unit];
  return sec > 0 ? sec : fallback;
}

function randomId(len = DEFAULT_ID_LENGTH): string {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  const limit = 252; // 256 - (256 % 36), rejection sampling eliminates modulo bias
  let out = "";
  while (out.length < len) {
    const bytes = new Uint8Array(len - out.length + 4);
    crypto.getRandomValues(bytes);
    for (let i = 0; i < bytes.length && out.length < len; i++) {
      if (bytes[i] < limit) {
        out += chars[bytes[i] % chars.length];
      }
    }
  }
  return out;
}

function json(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...NO_CACHE_HEADERS,
      ...extraHeaders,
    },
  });
}
