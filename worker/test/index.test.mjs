import test from "node:test";
import assert from "node:assert/strict";
import worker from "../.test-dist/index.mjs";

const EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return new Uint8Array(Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/") + pad, "base64"));
}

async function sha256Hex(buf) {
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", buf));
  return Buffer.from(digest).toString("hex");
}

async function computeKeyID(rawPub) {
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", rawPub));
  return b64urlEncode(digest.slice(0, 12));
}

async function signRequest(keyPair, method, path, ts, bodyBytes) {
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", keyPair.publicKey));
  const kid = await computeKeyID(rawPub);
  const bodyHash = bodyBytes && bodyBytes.byteLength > 0 ? await sha256Hex(bodyBytes) : EMPTY_BODY_SHA256;
  const canonical = new TextEncoder().encode(`temo-v1\n${method.toUpperCase()}\n${path}\n${ts}\n${bodyHash}`);
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign({ name: "Ed25519" }, keyPair.privateKey, canonical));
  return `TEMO-Ed25519 kid=${kid}, ts=${ts}, sig=${b64urlEncode(sig)}`;
}

// Lightweight in-memory mock D1 matching the exact SQL clauses in worker/src/index.ts.
function createMockDB() {
  const rows = new Map();

  return {
    rows,
    prepare(sql) {
      let args = [];
      const stmt = {
        bind(...params) {
          args = params;
          return stmt;
        },
        async all() {
          if (sql.includes("FROM pages") && sql.includes("expires_at < 0 OR expires_at > ?")) {
            const now = args[0];
            const results = [...rows.values()]
              .filter((r) => r.expires_at < 0 || r.expires_at > now)
              .sort((a, b) => b.created_at - a.created_at);
            return { results };
          }
          throw new Error(`Unsupported mock all(): ${sql}`);
        },
        async first() {
          if (sql.startsWith("SELECT * FROM pages WHERE id = ?")) {
            return rows.get(args[0]) ?? null;
          }
          if (sql.startsWith("UPDATE pages SET views = views + 1")) {
            const [id, now] = args;
            const row = rows.get(id);
            if (!row) return null;
            if (!(row.expires_at < 0 || row.expires_at > now)) return null;
            if (!(row.views < row.max_views)) return null;
            row.views += 1;
            return { views: row.views };
          }
          throw new Error(`Unsupported mock first(): ${sql}`);
        },
        async run() {
          if (sql.startsWith("DELETE FROM pages WHERE id = ? AND expires_at >= 0 AND expires_at <= ?")) {
            const [id, now] = args;
            const row = rows.get(id);
            if (row && row.expires_at >= 0 && row.expires_at <= now) {
              rows.delete(id);
              return { meta: { changes: 1 } };
            }
            return { meta: { changes: 0 } };
          }
          if (sql.startsWith("DELETE FROM pages WHERE expires_at >= 0 AND expires_at <= ?")) {
            const now = args[0];
            let changes = 0;
            for (const [id, row] of rows.entries()) {
              if (row.expires_at >= 0 && row.expires_at <= now) {
                rows.delete(id);
                changes += 1;
              }
            }
            return { meta: { changes } };
          }
          if (sql.startsWith("DELETE FROM pages WHERE id = ?")) {
            const existed = rows.delete(args[0]);
            return { meta: { changes: existed ? 1 : 0 } };
          }
          if (sql === "DELETE FROM pages") {
            const changes = rows.size;
            rows.clear();
            return { meta: { changes } };
          }
          if (sql.startsWith("INSERT INTO pages")) {
            const [id, format, encoding, body, raw_body, size, max_views, sandbox, expires_at, created_at] = args;
            if (rows.has(id)) {
              throw new Error("UNIQUE constraint failed: pages.id");
            }
            rows.set(id, { id, format, encoding, body, raw_body, size, max_views, views: 0, sandbox, expires_at, created_at });
            return { meta: { changes: 1 } };
          }
          if (sql.startsWith("UPDATE pages")) {
            const [format, encoding, body, raw_body, size, max_views, sandbox, expires_at, id] = args;
            const row = rows.get(id);
            if (!row) return { meta: { changes: 0 } };
            Object.assign(row, { format, encoding, body, raw_body, size, max_views, views: 0, sandbox, expires_at });
            return { meta: { changes: 1 } };
          }
          throw new Error(`Unsupported mock run(): ${sql}`);
        },
      };
      return stmt;
    },
  };
}

const mockCtx = { waitUntil() {}, passThroughOnException() {} };

test("Go golden vector verifies identically in Worker Web Crypto", async () => {
  const tpk = "tpk_A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
  const header = "TEMO-Ed25519 kid=Vkdap1RjR0wChd9d, ts=1700000000, sig=NjCInKhhiXYJH5jOj0qpIpMi6V_0Ql3TU7QHXG31PWh8yGmmQBF-AV9B1nBtm-ndz8EK4dAp-a641cAVoGBBDw";

  // Verify the exact Go golden vector signature directly against raw canonical bytes.
  const rawPub = b64urlDecode(tpk.slice(4));
  const pubKey = await globalThis.crypto.subtle.importKey("raw", rawPub, { name: "Ed25519" }, false, ["verify"]);
  const sig = b64urlDecode(header.split("sig=")[1]);
  const bodyHash = await sha256Hex(new TextEncoder().encode("hello temo"));
  const canonical = new TextEncoder().encode(`temo-v1\nPOST\n/api/pages\n1700000000\n${bodyHash}`);
  assert.equal(await globalThis.crypto.subtle.verify({ name: "Ed25519" }, pubKey, sig, canonical), true);
  assert.equal(await computeKeyID(rawPub), "Vkdap1RjR0wChd9d");
});

test("TEMO-Ed25519 auth checks, WWW-Authenticate, and lowercase scheme", async () => {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const tpk = `tpk_${b64urlEncode(rawPub)}`;
  const env = { DB: createMockDB(), TEMO_PUBLIC_KEYS: JSON.stringify({ macbook: tpk }) };
  const now = Math.floor(Date.now() / 1000);

  // Missing header -> 401 + WWW-Authenticate: TEMO-Ed25519
  const r1 = await worker.fetch(new Request("https://t.example.com/api/pages"), env, mockCtx);
  assert.equal(r1.status, 401);
  assert.equal(r1.headers.get("WWW-Authenticate"), "TEMO-Ed25519");

  // Unsupported auth scheme -> 401
  const r2 = await worker.fetch(
    new Request("https://t.example.com/api/pages", { headers: { Authorization: "Bearer unsupported" } }),
    env,
    mockCtx
  );
  assert.equal(r2.status, 401);

  // Expired timestamp -> 401 signature expired
  const expiredAuth = await signRequest(kp, "GET", "/api/pages", now - 600, null);
  const r3 = await worker.fetch(
    new Request("https://t.example.com/api/pages", { headers: { Authorization: expiredAuth } }),
    env,
    mockCtx
  );
  assert.equal(r3.status, 401);
  assert.match(await r3.text(), /signature expired/);

  // Tampered body -> 401
  const validAuth = await signRequest(kp, "POST", "/api/pages", now, new TextEncoder().encode("orig"));
  const r4 = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "POST",
      headers: { Authorization: validAuth },
      body: "tampered",
    }),
    env,
    mockCtx
  );
  assert.equal(r4.status, 401);

  // Lowercase scheme (RFC 9110 §11.1) -> 200
  const lowerAuth = (await signRequest(kp, "GET", "/api/pages", now, null)).replace("TEMO-Ed25519", "temo-ed25519");
  const r5 = await worker.fetch(
    new Request("https://t.example.com/api/pages", { headers: { Authorization: lowerAuth } }),
    env,
    mockCtx
  );
  assert.equal(r5.status, 200);
});

test("multipart POST clones body safely and serves /:id and /:id.raw", async () => {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const tpk = `tpk_${b64urlEncode(rawPub)}`;
  const env = { DB: createMockDB(), TEMO_PUBLIC_KEYS: `macbook:${tpk}` };
  const now = Math.floor(Date.now() / 1000);

  const form = new FormData();
  form.append("body", new Blob(["<h1>hello</h1>"], { type: "text/html" }), "body.html");
  form.append("raw_body", new Blob(["# hello"], { type: "text/plain" }), "raw.md");

  // Serialize the multipart body once so our signature covers the exact wire bytes.
  const tmpReq = new Request("https://t.example.com/api/pages", { method: "POST", body: form });
  const contentType = tmpReq.headers.get("Content-Type");
  const wireBytes = new Uint8Array(await tmpReq.arrayBuffer());
  const auth = await signRequest(kp, "POST", "/api/pages", now, wireBytes);

  const res = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "POST",
      headers: {
        Authorization: auth,
        "Content-Type": contentType,
        "X-Temo-Encoding": "identity",
        "X-Temo-Format": "md",
        "X-Temo-Slug": "mp-note",
      },
      body: wireBytes,
    }),
    env,
    mockCtx
  );
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.id, "mp-note");

  const pageResp = await worker.fetch(new Request("https://t.example.com/mp-note"), env, mockCtx);
  assert.equal(pageResp.status, 200);
  assert.equal(await pageResp.text(), "<h1>hello</h1>");

  const rawResp = await worker.fetch(new Request("https://t.example.com/mp-note.raw"), env, mockCtx);
  assert.equal(rawResp.status, 200);
  assert.equal(await rawResp.text(), "# hello");
});

test("permanent TTL (-1) guardrail and Cron cleanup", async () => {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const tpk = `tpk_${b64urlEncode(rawPub)}`;
  const now = Math.floor(Date.now() / 1000);
  const db = createMockDB();

  // Default MAX_TTL=30d rejects never / -1 with 400.
  const limitedEnv = { DB: db, TEMO_PUBLIC_KEYS: JSON.stringify({ macbook: tpk }), MAX_TTL: "30d" };
  const body = new TextEncoder().encode("<p>forever?</p>");
  const rejectAuth = await signRequest(kp, "POST", "/api/pages", now, body);
  const rejectRes = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "POST",
      headers: {
        Authorization: rejectAuth,
        "X-Temo-Encoding": "identity",
        "X-Temo-TTL": "never",
      },
      body,
    }),
    limitedEnv,
    mockCtx
  );
  assert.equal(rejectRes.status, 400);
  assert.match(await rejectRes.text(), /infinite TTL/);

  // MAX_TTL=never allows -1 and survives Cron cleanup while expires_at=0 is purged.
  const unlimitedEnv = { DB: db, TEMO_PUBLIC_KEYS: JSON.stringify({ macbook: tpk }), MAX_TTL: "never" };
  const allowAuth = await signRequest(kp, "POST", "/api/pages", now, body);
  const allowRes = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "POST",
      headers: {
        Authorization: allowAuth,
        "X-Temo-Encoding": "identity",
        "X-Temo-TTL": "-1",
        "X-Temo-Slug": "perm-page",
      },
      body,
    }),
    unlimitedEnv,
    mockCtx
  );
  assert.equal(allowRes.status, 201);
  const perm = await allowRes.json();
  assert.equal(perm.expires_at, -1);

  db.rows.set("zero-expire", {
    id: "zero-expire",
    format: "html",
    encoding: "identity",
    body: new Uint8Array([65]),
    raw_body: null,
    size: 1,
    max_views: 0,
    views: 0,
    sandbox: 0,
    expires_at: 0,
    created_at: 0,
  });

  await worker.scheduled({}, unlimitedEnv);
  assert.equal(db.rows.has("zero-expire"), false);
  assert.equal(db.rows.has("perm-page"), true);

  const listAuth = await signRequest(kp, "GET", "/api/pages", now, null);
  const listRes = await worker.fetch(
    new Request("https://t.example.com/api/pages", { headers: { Authorization: listAuth } }),
    unlimitedEnv,
    mockCtx
  );
  assert.equal(listRes.status, 200);
  const listData = await listRes.json();
  assert.equal(listData.pages.length, 1);
  assert.equal(listData.pages[0].id, "perm-page");
  assert.equal(listData.pages[0].expires_at, -1);
});
