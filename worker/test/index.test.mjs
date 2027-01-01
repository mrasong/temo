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
          if (sql.includes("FROM pages") && sql.includes("WHERE owner = ? AND (expires_at < 0 OR expires_at > ?)")) {
            const [owner, now] = args;
            const results = [...rows.values()]
              .filter((r) => r.owner === owner && (r.expires_at < 0 || r.expires_at > now))
              .sort((a, b) => b.created_at - a.created_at)
              .map(({ id, format, size, max_views, views, sandbox, expires_at, created_at }) => ({
                id,
                format,
                size,
                max_views,
                views,
                sandbox,
                expires_at,
                created_at,
              }));
            return { results };
          }
          if (sql.includes("FROM pages") && sql.includes("expires_at < 0 OR expires_at > ?")) {
            const now = args[0];
            const results = [...rows.values()]
              .filter((r) => r.expires_at < 0 || r.expires_at > now)
              .sort((a, b) => b.created_at - a.created_at)
              .map(({ id, owner, format, size, max_views, views, sandbox, expires_at, created_at }) => ({
                id,
                owner,
                format,
                size,
                max_views,
                views,
                sandbox,
                expires_at,
                created_at,
              }));
            return { results };
          }
          throw new Error(`Unsupported mock all(): ${sql}`);
        },
        async first() {
          if (sql.startsWith("SELECT * FROM pages WHERE id = ?")) {
            return rows.get(args[0]) ?? null;
          }
          if (sql.startsWith("SELECT owner, expires_at FROM pages WHERE id = ?")) {
            const row = rows.get(args[0]);
            return row ? { owner: row.owner, expires_at: row.expires_at } : null;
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
          if (sql.startsWith("DELETE FROM pages WHERE owner = ?")) {
            const owner = args[0];
            let changes = 0;
            for (const [id, row] of rows.entries()) {
              if (row.owner === owner) {
                rows.delete(id);
                changes += 1;
              }
            }
            return { meta: { changes } };
          }
          if (sql.startsWith("DELETE FROM pages WHERE id = ? AND owner = ? AND (expires_at < 0 OR expires_at > ?)")) {
            const [id, owner, now] = args;
            const row = rows.get(id);
            if (row && row.owner === owner && (row.expires_at < 0 || row.expires_at > now)) {
              rows.delete(id);
              return { meta: { changes: 1 } };
            }
            return { meta: { changes: 0 } };
          }
          if (sql.startsWith("DELETE FROM pages WHERE id = ? AND (expires_at < 0 OR expires_at > ?)")) {
            const [id, now] = args;
            const row = rows.get(id);
            if (row && (row.expires_at < 0 || row.expires_at > now)) {
              rows.delete(id);
              return { meta: { changes: 1 } };
            }
            return { meta: { changes: 0 } };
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
            const [id, owner, format, encoding, body, raw_body, size, max_views, sandbox, expires_at, created_at] = args;
            if (rows.has(id)) {
              throw new Error("UNIQUE constraint failed: pages.id");
            }
            rows.set(id, { id, owner, format, encoding, body, raw_body, size, max_views, views: 0, sandbox, expires_at, created_at });
            return { meta: { changes: 1 } };
          }
          if (sql.startsWith("UPDATE pages") && sql.includes("WHERE id = ? AND owner = ? AND (expires_at < 0 OR expires_at > ?)")) {
            const [format, encoding, body, raw_body, size, max_views, sandbox, expires_at, id, owner, now] = args;
            const row = rows.get(id);
            if (!row || row.owner !== owner || !(row.expires_at < 0 || row.expires_at > now)) {
              return { meta: { changes: 0 } };
            }
            Object.assign(row, { format, encoding, body, raw_body, size, max_views, views: 0, sandbox, expires_at });
            return { meta: { changes: 1 } };
          }
          if (sql.startsWith("UPDATE pages") && sql.includes("WHERE id = ? AND (expires_at < 0 OR expires_at > ?)")) {
            const [format, encoding, body, raw_body, size, max_views, sandbox, expires_at, id, now] = args;
            const row = rows.get(id);
            if (!row || !(row.expires_at < 0 || row.expires_at > now)) {
              return { meta: { changes: 0 } };
            }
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
  const pub = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
  const header = "TEMO-Ed25519 kid=Vkdap1RjR0wChd9d, ts=1700000000, sig=NjCInKhhiXYJH5jOj0qpIpMi6V_0Ql3TU7QHXG31PWh8yGmmQBF-AV9B1nBtm-ndz8EK4dAp-a641cAVoGBBDw";

  // Verify the exact Go golden vector signature directly against raw canonical bytes.
  const rawPub = b64urlDecode(pub);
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
  const pub = b64urlEncode(rawPub);
  const env = { DB: createMockDB(), TEMO_PUBLIC_KEYS: JSON.stringify({ macbook: pub }) };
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
  const pub = b64urlEncode(rawPub);
  const env = { DB: createMockDB(), TEMO_PUBLIC_KEYS: `macbook:${pub}` };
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

test("HTML multipart POST drops raw_body before D1 size check and returns 404 on .raw", async () => {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const pub = b64urlEncode(rawPub);
  const db = createMockDB();
  const env = { DB: db, TEMO_PUBLIC_KEYS: `macbook:${pub}` };
  const now = Math.floor(Date.now() / 1000);

  // Combined size (~2.0MB) exceeds MAX_D1_PAYLOAD_BYTES (1.9MB) while staying under MAX_AUTH_BODY_BYTES (2.5MB).
  const bigHtml = new Uint8Array(1_000_000).fill(65);
  const form = new FormData();
  form.append("body", new Blob([bigHtml], { type: "text/html" }), "body.html");
  form.append("raw_body", new Blob([bigHtml], { type: "text/html" }), "raw.html");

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
        "X-Temo-Format": "html",
        "X-Temo-Slug": "big-html",
      },
      body: wireBytes,
    }),
    env,
    mockCtx
  );
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.id, "big-html");
  assert.equal(created.raw_url, undefined);
  assert.equal(db.rows.get("big-html").raw_body, null);

  const pageResp = await worker.fetch(new Request("https://t.example.com/big-html"), env, mockCtx);
  assert.equal(pageResp.status, 200);

  const rawResp = await worker.fetch(new Request("https://t.example.com/big-html.raw"), env, mockCtx);
  assert.equal(rawResp.status, 404);
});

test("txt and json formats set Content-Type + nosniff and drop raw_body", async () => {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const pub = b64urlEncode(rawPub);
  const db = createMockDB();
  const env = { DB: db, TEMO_PUBLIC_KEYS: `macbook:${pub}` };
  const now = Math.floor(Date.now() / 1000);

  for (const tc of [
    { slug: "log-doc", format: "txt", content: "# not markdown\n", wantCT: "text/plain; charset=utf-8" },
    { slug: "json-doc", format: "json", content: '{"ok":true}', wantCT: "application/json; charset=utf-8" },
  ]) {
    const form = new FormData();
    form.append("body", new Blob([tc.content], { type: "application/octet-stream" }), "body");
    form.append("raw_body", new Blob([tc.content], { type: "application/octet-stream" }), "raw");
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
          "X-Temo-Format": tc.format,
          "X-Temo-Slug": tc.slug,
        },
        body: wireBytes,
      }),
      env,
      mockCtx
    );
    assert.equal(res.status, 201);
    const created = await res.json();
    assert.equal(created.raw_url, undefined);
    assert.equal(db.rows.get(tc.slug).raw_body, null);

    const pageResp = await worker.fetch(new Request(`https://t.example.com/${tc.slug}`), env, mockCtx);
    assert.equal(pageResp.status, 200);
    assert.equal(pageResp.headers.get("Content-Type"), tc.wantCT);
    assert.equal(pageResp.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(await pageResp.text(), tc.content);

    const rawResp = await worker.fetch(new Request(`https://t.example.com/${tc.slug}.raw`), env, mockCtx);
    assert.equal(rawResp.status, 404);
  }
});

test("permanent TTL (-1) guardrail and Cron cleanup", async () => {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
  const pub = b64urlEncode(rawPub);
  const now = Math.floor(Date.now() / 1000);
  const db = createMockDB();

  // Default MAX_TTL=30d rejects never / -1 with 400.
  const limitedEnv = { DB: db, TEMO_PUBLIC_KEYS: JSON.stringify({ macbook: pub }), MAX_TTL: "30d" };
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
  const unlimitedEnv = { DB: db, TEMO_PUBLIC_KEYS: pub, MAX_TTL: "never" };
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
    owner: "macbook",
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

test("multi-user owner isolation, per-device admin, and anti-footgun delete", async () => {
  const aliceMB = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const aliceCI = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const bob = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);

  const pks = {
    "alice/macbook": b64urlEncode(new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", aliceMB.publicKey))),
    "alice/ci": b64urlEncode(new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", aliceCI.publicKey))),
    bob: b64urlEncode(new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", bob.publicKey))),
  };
  const db = createMockDB();
  const env = { DB: db, TEMO_PUBLIC_KEYS: JSON.stringify(pks), TEMO_ADMINS: "Alice/MacBook" };
  const now = Math.floor(Date.now() / 1000);

  // Alice pushes from macbook.
  const aliceBody = new TextEncoder().encode("<p>alice</p>");
  const createAlice = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "POST",
      headers: {
        Authorization: await signRequest(aliceMB, "POST", "/api/pages", now, aliceBody),
        "X-Temo-Encoding": "identity",
        "X-Temo-Slug": "alice-doc",
      },
      body: aliceBody,
    }),
    env,
    mockCtx
  );
  assert.equal(createAlice.status, 201);

  // Alice's CI device shares owner="alice" and sees alice-doc.
  const ciList = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      headers: { Authorization: await signRequest(aliceCI, "GET", "/api/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(ciList.status, 200);
  assert.deepEqual(
    (await ciList.json()).pages.map((p) => p.id),
    ["alice-doc"]
  );

  // Bob pushes his own page.
  const bobBody = new TextEncoder().encode("<p>bob</p>");
  const createBob = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "POST",
      headers: {
        Authorization: await signRequest(bob, "POST", "/api/pages", now, bobBody),
        "X-Temo-Encoding": "identity",
        "X-Temo-Slug": "bob-doc",
      },
      body: bobBody,
    }),
    env,
    mockCtx
  );
  assert.equal(createBob.status, 201);

  // Bob cannot list, update, delete Alice's page or hit /api/admin/pages.
  const bobList = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      headers: { Authorization: await signRequest(bob, "GET", "/api/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.deepEqual(
    (await bobList.json()).pages.map((p) => p.id),
    ["bob-doc"]
  );

  const bobUpdateAlice = await worker.fetch(
    new Request("https://t.example.com/api/pages/alice-doc", {
      method: "PUT",
      headers: {
        Authorization: await signRequest(bob, "PUT", "/api/pages/alice-doc", now, bobBody),
        "X-Temo-Encoding": "identity",
      },
      body: bobBody,
    }),
    env,
    mockCtx
  );
  assert.equal(bobUpdateAlice.status, 403);

  const bobDelAlice = await worker.fetch(
    new Request("https://t.example.com/api/pages/alice-doc", {
      method: "DELETE",
      headers: { Authorization: await signRequest(bob, "DELETE", "/api/pages/alice-doc", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(bobDelAlice.status, 403);

  const bobAdminList = await worker.fetch(
    new Request("https://t.example.com/api/admin/pages", {
      headers: { Authorization: await signRequest(bob, "GET", "/api/admin/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(bobAdminList.status, 403);

  // Non-admin device alice/ci also gets 403 on /api/admin/pages.
  const ciAdminList = await worker.fetch(
    new Request("https://t.example.com/api/admin/pages", {
      headers: { Authorization: await signRequest(aliceCI, "GET", "/api/admin/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(ciAdminList.status, 403);

  // Admin alice/macbook lists all pages with owner and updates bob-doc preserving owner="bob".
  const adminList = await worker.fetch(
    new Request("https://t.example.com/api/admin/pages", {
      headers: { Authorization: await signRequest(aliceMB, "GET", "/api/admin/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(adminList.status, 200);
  const allData = await adminList.json();
  assert.equal(allData.pages.length, 2);
  const ownerById = Object.fromEntries(allData.pages.map((p) => [p.id, p.owner]));
  assert.deepEqual(ownerById, { "alice-doc": "alice", "bob-doc": "bob" });

  const patchedBody = new TextEncoder().encode("<p>bob patched</p>");
  const adminUpdateBob = await worker.fetch(
    new Request("https://t.example.com/api/pages/bob-doc", {
      method: "PUT",
      headers: {
        Authorization: await signRequest(aliceMB, "PUT", "/api/pages/bob-doc", now, patchedBody),
        "X-Temo-Encoding": "identity",
      },
      body: patchedBody,
    }),
    env,
    mockCtx
  );
  assert.equal(adminUpdateBob.status, 200);
  assert.equal(db.rows.get("bob-doc").owner, "bob");

  // Anti-footgun: DELETE /api/pages by admin only deletes Alice's own pages.
  const delOwn = await worker.fetch(
    new Request("https://t.example.com/api/pages", {
      method: "DELETE",
      headers: { Authorization: await signRequest(aliceMB, "DELETE", "/api/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(delOwn.status, 200);
  assert.equal((await delOwn.json()).deleted_count, 1);
  assert.equal(db.rows.has("alice-doc"), false);
  assert.equal(db.rows.has("bob-doc"), true);

  // DELETE /api/admin/pages wipes remaining pages.
  const delEveryone = await worker.fetch(
    new Request("https://t.example.com/api/admin/pages", {
      method: "DELETE",
      headers: { Authorization: await signRequest(aliceMB, "DELETE", "/api/admin/pages", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(delEveryone.status, 200);
  assert.equal((await delEveryone.json()).deleted_count, 1);
  assert.equal(db.rows.size, 0);

  // Expired page owned by alice returns 404 (not 403) on Bob PUT/DELETE and Alice PUT.
  const seedExpired = () =>
    db.rows.set("stale-slug", {
      id: "stale-slug",
      owner: "alice",
      format: "html",
      encoding: "identity",
      body: new Uint8Array([65]),
      raw_body: null,
      size: 1,
      max_views: 0,
      views: 0,
      sandbox: 0,
      expires_at: now - 10,
      created_at: now - 100,
    });

  seedExpired();
  const bobPutExpired = await worker.fetch(
    new Request("https://t.example.com/api/pages/stale-slug", {
      method: "PUT",
      headers: { Authorization: await signRequest(bob, "PUT", "/api/pages/stale-slug", now, bobBody), "X-Temo-Encoding": "identity" },
      body: bobBody,
    }),
    env,
    mockCtx
  );
  assert.equal(bobPutExpired.status, 404);
  assert.equal(db.rows.has("stale-slug"), false);

  seedExpired();
  const bobDelExpired = await worker.fetch(
    new Request("https://t.example.com/api/pages/stale-slug", {
      method: "DELETE",
      headers: { Authorization: await signRequest(bob, "DELETE", "/api/pages/stale-slug", now, null) },
    }),
    env,
    mockCtx
  );
  assert.equal(bobDelExpired.status, 404);
  assert.equal(db.rows.has("stale-slug"), false);

  seedExpired();
  const alicePutExpired = await worker.fetch(
    new Request("https://t.example.com/api/pages/stale-slug", {
      method: "PUT",
      headers: { Authorization: await signRequest(aliceMB, "PUT", "/api/pages/stale-slug", now, aliceBody), "X-Temo-Encoding": "identity" },
      body: aliceBody,
    }),
    env,
    mockCtx
  );
  assert.equal(alicePutExpired.status, 404);
  assert.equal(db.rows.has("stale-slug"), false);
});

test("invalid ClientID (slash, whitespace, case-insensitive duplicate) fails with 500", async () => {
  const kp1 = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const kp2 = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pub1 = b64urlEncode(new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp1.publicKey)));
  const pub2 = b64urlEncode(new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp2.publicKey)));
  const now = Math.floor(Date.now() / 1000);

  for (const pksObj of [
    { "alice/": pub1 },
    { "alice / macbook": pub1 },
    { "Alice/mbp": pub1, "alice/mbp": pub2 },
  ]) {
    const env = { DB: createMockDB(), TEMO_PUBLIC_KEYS: JSON.stringify(pksObj) };
    const res = await worker.fetch(
      new Request("https://t.example.com/api/pages", {
        headers: { Authorization: await signRequest(kp1, "GET", "/api/pages", now, null) },
      }),
      env,
      mockCtx
    );
    assert.equal(res.status, 500);
    assert.match(await res.text(), /misconfigured/);
  }
});
