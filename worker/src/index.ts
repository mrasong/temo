export interface Env {
  DB: D1Database;
  TEMO_TOKEN: string;
  DEFAULT_TTL?: string;
  MAX_TTL?: string;
}

interface PageRow {
  id: string;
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

const ID_RE = /^[a-z0-9][a-z0-9-]{2,31}$/;
const BOT_UA_RE =
  /MicroMessenger|TelegramBot|Slackbot|Discordbot|WhatsApp|Twitterbot|facebookexternalhit|LinkedInBot|Preview|Crawler|Spider|Bot\b/i;

const NO_CACHE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store, no-cache, must-revalidate",
  "X-Robots-Tag": "noindex, nofollow, noarchive",
};

const DEFAULT_ID_LENGTH = 16;
const MAX_D1_PAYLOAD_BYTES = 1_900_000;

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // 1. 管理接口（全部前置 Bearer 鉴权，未通过 0 次 D1 查询）
    if (path === "/api/pages" || path.startsWith("/api/pages/")) {
      if (!verifyBearer(request, env.TEMO_TOKEN)) {
        return json({ error: "unauthorized" }, 401);
      }

      if (path === "/api/pages" && method === "GET") {
        return handleList(env);
      }
      if (path === "/api/pages" && method === "POST") {
        return handleUpsert(request, env, null);
      }
      if (path === "/api/pages" && method === "DELETE") {
        return handleDeleteAll(env);
      }

      const id = path.slice("/api/pages/".length);
      if (!ID_RE.test(id)) {
        return json({ error: "invalid id" }, 400);
      }
      if (method === "PUT") {
        return handleUpsert(request, env, id);
      }
      if (method === "DELETE") {
        return handleDeleteOne(env, id);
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

  // Cron Trigger：定时物理抹除过期记录
  async scheduled(_event: ScheduledEvent, env: Env): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare("DELETE FROM pages WHERE expires_at <= ?").bind(now).run();
  },
};

// ---------------- 管理端处理器 ----------------

async function handleList(env: Env): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const { results } = await env.DB.prepare(
    `SELECT id, format, size, max_views, views, sandbox, expires_at, created_at
     FROM pages
     WHERE expires_at > ?
     ORDER BY created_at DESC`
  )
    .bind(now)
    .all();

  return json({ pages: results });
}

async function handleUpsert(request: Request, env: Env, targetId: string | null): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const maxTTL = parseTTL(env.MAX_TTL ?? "30d", 30 * 86400);
  const defaultTTL = parseTTL(env.DEFAULT_TTL ?? "7d", 7 * 86400);

  const ttlSec = Math.min(parseTTL(request.headers.get("X-Temo-TTL") ?? "", defaultTTL), maxTTL);
  const format = request.headers.get("X-Temo-Format") === "md" ? "md" : "html";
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

  if (bodyBytes.byteLength === 0) {
    return json({ error: "empty body" }, 400);
  }
  // 留出余量，避免触碰 D1 单行 2MB 硬限制
  const totalBytes = bodyBytes.byteLength + (rawBytes?.byteLength ?? 0);
  if (totalBytes > MAX_D1_PAYLOAD_BYTES) {
    return json({ error: "payload too large for D1 (max ~1.9MB compressed)" }, 413);
  }

  const expiresAt = now + ttlSec;
  const size = origSize || bodyBytes.byteLength;

  if (targetId) {
    // PUT：覆盖更新，物理抹除旧内容并重置浏览计数
    const res = await env.DB.prepare(
      `UPDATE pages
       SET format = ?, encoding = ?, body = ?, raw_body = ?, size = ?,
           max_views = ?, views = 0, sandbox = ?, expires_at = ?
       WHERE id = ?`
    )
      .bind(format, encoding, bodyBytes, rawBytes, size, maxViews, sandbox, expiresAt, id)
      .run();

    if (!res.meta.changes) {
      return json({ error: "not found" }, 404);
    }
  } else {
    // 清理同 ID 的已过期记录，允许过期 slug 被复用
    await env.DB.prepare("DELETE FROM pages WHERE id = ? AND expires_at <= ?").bind(id, now).run();

    try {
      await env.DB.prepare(
        `INSERT INTO pages
         (id, format, encoding, body, raw_body, size, max_views, views, sandbox, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
      )
        .bind(id, format, encoding, bodyBytes, rawBytes, size, maxViews, sandbox, expiresAt, now)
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

async function handleDeleteOne(env: Env, id: string): Promise<Response> {
  const res = await env.DB.prepare("DELETE FROM pages WHERE id = ?").bind(id).run();
  if (!res.meta.changes) {
    return json({ error: "not found" }, 404);
  }
  return json({ deleted: id });
}

async function handleDeleteAll(env: Env): Promise<Response> {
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

  // 已过期：立刻触发物理删除并返回 404
  if (row.expires_at <= now) {
    ctx.waitUntil(env.DB.prepare("DELETE FROM pages WHERE id = ?").bind(id).run());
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
       WHERE id = ? AND expires_at > ? AND views < max_views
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
  headers.set(
    "Content-Type",
    rawMode ? "text/plain; charset=utf-8" : "text/html; charset=utf-8"
  );
  if (!rawMode && row.sandbox === 1) {
    headers.set("Content-Security-Policy", "sandbox");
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

// ---------------- 工具函数 ----------------

function verifyBearer(request: Request, expectedToken: string): boolean {
  if (!expectedToken) return false;
  const auth = request.headers.get("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return false;
  const actual = auth.slice(7);

  const enc = new TextEncoder();
  const a = enc.encode(actual);
  const b = enc.encode(expectedToken);
  if (a.byteLength !== b.byteLength) return false;
  return crypto.subtle.timingSafeEqual(a, b);
}

function parseTTL(input: string, fallback: number): number {
  const s = input.trim().toLowerCase();
  if (!s) return fallback;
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

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...NO_CACHE_HEADERS },
  });
}
