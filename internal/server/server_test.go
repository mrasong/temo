package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrasong/temo/internal/client"
	"github.com/mrasong/temo/internal/protocol"
	"github.com/mrasong/temo/internal/render"
)

func newTestEnv(t *testing.T) (*Store, *Server, *httptest.Server, *client.Client) {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	priv, pub, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	kr, err := protocol.NewKeyRing(map[string]string{
		"macbook": protocol.FormatPublicKey(pub),
	})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	srv := New(store, Options{
		KeyRing:    kr,
		DefaultTTL: 3 * 24 * time.Hour,
		MaxTTL:     30 * 24 * time.Hour,
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	cli := client.New(ts.URL, priv)
	return store, srv, ts, cli
}

func assertNoCacheHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("Cache-Control"); got != protocol.CacheControlValue {
		t.Errorf("Cache-Control = %q, want %q", got, protocol.CacheControlValue)
	}
	if got := resp.Header.Get("X-Robots-Tag"); got != protocol.RobotsTagValue {
		t.Errorf("X-Robots-Tag = %q, want %q", got, protocol.RobotsTagValue)
	}
}

func TestAuthAndInvalidPaths(t *testing.T) {
	_, _, ts, cli := newTestEnv(t)

	// Missing Authorization header -> 401 with WWW-Authenticate: TEMO-Ed25519
	resp, err := http.Get(ts.URL + "/api/pages")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/pages without auth = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != protocol.AuthScheme {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, protocol.AuthScheme)
	}

	// Unsupported auth scheme -> 401
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/pages", nil)
	req.Header.Set("Authorization", "Bearer unsupported")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/pages with Bearer = %d, want 401", resp.StatusCode)
	}

	// Unknown Ed25519 key -> 401
	otherPriv, _, _ := protocol.GenerateKeyPair()
	otherCli := client.New(ts.URL, otherPriv)
	if _, err := otherCli.List(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 for unknown key, got %v", err)
	}

	// Expired timestamp -> 401 mentioning clock
	oldTS := time.Now().Add(-10 * time.Minute).Unix()
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/pages", nil)
	req2.Header.Set("Authorization", protocol.SignRequest(cli.PrivateKey, http.MethodGet, "/api/pages", oldTS, nil))
	resp, err = http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	expiredBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(expiredBody), "signature expired") {
		t.Fatalf("expired signature = %d %q, want 401 signature expired", resp.StatusCode, string(expiredBody))
	}

	// Tampered body -> 401
	sig := protocol.SignRequest(cli.PrivateKey, http.MethodPost, "/api/pages", time.Now().Unix(), []byte("orig"))
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/pages", bytes.NewReader([]byte("tampered")))
	req3.Header.Set("Authorization", sig)
	resp, err = http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered body = %d, want 401", resp.StatusCode)
	}

	// Case-insensitive scheme (RFC 9110 §11.1) -> 200
	lowerAuth := strings.Replace(
		protocol.SignRequest(cli.PrivateKey, http.MethodGet, "/api/pages", time.Now().Unix(), nil),
		"TEMO-Ed25519", "temo-ed25519", 1,
	)
	req4, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/pages", nil)
	req4.Header.Set("Authorization", lowerAuth)
	resp, err = http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lowercase scheme GET /api/pages = %d, want 200", resp.StatusCode)
	}

	// Unauthenticated POST with body exceeding maxBodyBytes must return 401 (never read body pre-auth).
	smallStore, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = smallStore.Close() })
	_, pub, _ := protocol.GenerateKeyPair()
	smallKR, err := protocol.NewKeyRing(map[string]string{"macbook": protocol.FormatPublicKey(pub)})
	if err != nil {
		t.Fatal(err)
	}
	smallTS := httptest.NewServer(New(smallStore, Options{KeyRing: smallKR, MaxBodyBytes: 8}))
	t.Cleanup(smallTS.Close)
	oversizeResp, err := http.Post(smallTS.URL+"/api/pages", "application/octet-stream", bytes.NewReader(make([]byte, 1024)))
	if err != nil {
		t.Fatal(err)
	}
	oversizeResp.Body.Close()
	if oversizeResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated oversized POST = %d, want 401", oversizeResp.StatusCode)
	}

	// Root returns "temo"
	resp, err = http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "temo" {
		t.Fatalf("GET / = %d %q, want 200 \"temo\"", resp.StatusCode, string(body))
	}
	assertNoCacheHeaders(t, resp)

	// Invalid paths return 404
	for _, p := range []string{"/favicon.ico", "/.env", "/wp-admin/index.php", "/ab"} {
		resp, err = http.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, resp.StatusCode)
		}
		assertNoCacheHeaders(t, resp)
	}
}

func TestMultiKeyAuthAndRevocation(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	priv1, pub1, _ := protocol.GenerateKeyPair()
	priv2, pub2, _ := protocol.GenerateKeyPair()
	pub1Str := protocol.FormatPublicKey(pub1)
	pub2Str := protocol.FormatPublicKey(pub2)

	krBoth, err := protocol.NewKeyRing(map[string]string{
		"macbook":   pub1Str,
		"github-ci": pub2Str,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, Options{KeyRing: krBoth})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	cli1 := client.New(ts.URL, priv1)
	cli2 := client.New(ts.URL, priv2)
	ctx := context.Background()

	if _, err := cli1.List(ctx); err != nil {
		t.Fatalf("cli1.List: %v", err)
	}
	if _, err := cli2.List(ctx); err != nil {
		t.Fatalf("cli2.List: %v", err)
	}

	// Revoke github-ci by rebuilding KeyRing with only macbook
	krOnly1, err := protocol.NewKeyRing(map[string]string{"macbook": pub1Str})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := New(store, Options{KeyRing: krOnly1})
	ts2 := httptest.NewServer(srv2)
	t.Cleanup(ts2.Close)

	if _, err := client.New(ts2.URL, priv1).List(ctx); err != nil {
		t.Fatalf("macbook should still succeed after revoking ci: %v", err)
	}
	if _, err := client.New(ts2.URL, priv2).List(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("revoked github-ci should get 401, got %v", err)
	}
	var _ ed25519.PrivateKey = priv1
}

func TestPushGzipRawSandboxUpdateDelete(t *testing.T) {
	_, _, ts, cli := newTestEnv(t)
	ctx := context.Background()

	md := []byte("# Title\n\nhello **temo**\n")
	rendered, err := render.RenderMarkdown(md, "note")
	if err != nil {
		t.Fatal(err)
	}

	created, err := cli.Push(ctx, client.PushOptions{
		Format:  protocol.FormatMD,
		Body:    rendered,
		RawBody: md,
		Slug:    "my-note",
		TTL:     "1h",
		Sandbox: true,
	})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if created.ID != "my-note" || created.RawURL == "" {
		t.Fatalf("unexpected UpsertResponse: %+v", created)
	}

	// Duplicate active slug -> 409
	if _, err := cli.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>dup</p>"),
		Slug:   "my-note",
	}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 conflict, got %v", err)
	}

	// Gzip passthrough when client accepts gzip
	hc := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	req, _ := http.NewRequest(http.MethodGet, created.URL, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	gzData, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET gzip = %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", resp.Header.Get("Content-Encoding"))
	}
	if resp.Header.Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("expected CSP sandbox, got %q", resp.Header.Get("Content-Security-Policy"))
	}
	assertNoCacheHeaders(t, resp)

	gr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	plain, _ := io.ReadAll(gr)
	_ = gr.Close()
	if !strings.Contains(string(plain), "<strong>temo</strong>") {
		t.Fatalf("unexpected body: %s", string(plain))
	}

	// Auto-decompression when client does not accept gzip
	req2, _ := http.NewRequest(http.MethodGet, created.URL, nil)
	resp2, err := hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	plain2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.Header.Get("Content-Encoding") != "" {
		t.Fatalf("expected identity response, got Content-Encoding=%q", resp2.Header.Get("Content-Encoding"))
	}
	if !strings.Contains(string(plain2), "<strong>temo</strong>") {
		t.Fatalf("unexpected decompressed body: %s", string(plain2))
	}

	// Raw endpoint
	resp3, err := http.Get(created.RawURL)
	if err != nil {
		t.Fatal(err)
	}
	rawGot, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || string(rawGot) != string(md) {
		t.Fatalf("GET .raw = %d %q, want 200 %q", resp3.StatusCode, string(rawGot), string(md))
	}
	if !strings.HasPrefix(resp3.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected .raw Content-Type: %q", resp3.Header.Get("Content-Type"))
	}
	assertNoCacheHeaders(t, resp3)

	// List shows the page
	pages, err := cli.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(pages) != 1 || pages[0].ID != "my-note" {
		t.Fatalf("unexpected List result: %+v", pages)
	}

	// Update overwrites content without raw body
	_, err = cli.Update(ctx, "my-note", client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<h1>updated</h1>"),
		TTL:    "2h",
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	resp4, _ := http.Get(created.URL)
	updatedBody, _ := io.ReadAll(resp4.Body)
	resp4.Body.Close()
	if string(updatedBody) != "<h1>updated</h1>" {
		t.Fatalf("after update got %q", string(updatedBody))
	}
	// .raw is now 404
	resp5, _ := http.Get(created.RawURL)
	resp5.Body.Close()
	if resp5.StatusCode != http.StatusNotFound {
		t.Fatalf("after update without raw, GET .raw = %d, want 404", resp5.StatusCode)
	}

	// Delete removes immediately
	if _, err := cli.Delete(ctx, "my-note"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	resp6, _ := http.Get(ts.URL + "/my-note")
	resp6.Body.Close()
	if resp6.StatusCode != http.StatusNotFound {
		t.Fatalf("after delete GET = %d, want 404", resp6.StatusCode)
	}
}

func TestBurnAfterReadingAndBotProtection(t *testing.T) {
	_, _, _, cli := newTestEnv(t)
	ctx := context.Background()

	created, err := cli.Push(ctx, client.PushOptions{
		Format:   protocol.FormatHTML,
		Body:     []byte("<p>secret</p>"),
		MaxViews: 2,
		TTL:      "1h",
	})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}

	// Bot UA and HEAD should receive 204 and NOT burn views.
	for _, ua := range []string{"MicroMessenger/8.0", "TelegramBot (like TwitterBot)"} {
		req, _ := http.NewRequest(http.MethodGet, created.URL, nil)
		req.Header.Set("User-Agent", ua)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("bot UA %q = %d, want 204", ua, resp.StatusCode)
		}
		assertNoCacheHeaders(t, resp)
	}
	headResp, err := http.Head(created.URL)
	if err != nil {
		t.Fatal(err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusNoContent {
		t.Fatalf("HEAD burn page = %d, want 204", headResp.StatusCode)
	}

	// Concurrent real browser requests: exactly 2 should get 200, rest 404.
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, created.URL, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("GET error: %v", err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				okCount.Add(1)
			} else if resp.StatusCode != http.StatusNotFound {
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	if got := okCount.Load(); got != 2 {
		t.Fatalf("expected exactly 2 successful views, got %d", got)
	}

	// Subsequent request must be 404.
	resp, _ := http.Get(created.URL)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("after burn GET = %d, want 404", resp.StatusCode)
	}
}

func TestTTLExpirationAndSlugReuseAndDeleteAll(t *testing.T) {
	store, _, ts, cli := newTestEnv(t)
	ctx := context.Background()

	// Insert an already-expired page with slug "old-page".
	err := store.Create(ctx, Page{
		ID:        "old-page",
		Owner:     "macbook",
		Format:    protocol.FormatHTML,
		Encoding:  protocol.EncodingIdentity,
		Body:      []byte("<p>stale</p>"),
		Size:      12,
		ExpiresAt: time.Now().Unix() - 10,
		CreatedAt: time.Now().Unix() - 100,
	})
	if err != nil {
		t.Fatalf("store.Create expired: %v", err)
	}

	// List excludes expired pages.
	pages, err := cli.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 0 {
		t.Fatalf("expected 0 active pages, got %d", len(pages))
	}

	// Expired slug can be reused via POST.
	reused, err := cli.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>fresh</p>"),
		Slug:   "old-page",
		TTL:    "1h",
	})
	if err != nil {
		t.Fatalf("reuse expired slug failed: %v", err)
	}
	resp, _ := http.Get(reused.URL)
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != "<p>fresh</p>" {
		t.Fatalf("GET reused = %d %q", resp.StatusCode, string(got))
	}

	// DeleteAll clears everything.
	delAll, err := cli.DeleteAll(ctx)
	if err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if delAll.DeletedCount != 1 {
		t.Fatalf("DeleteAll count = %d, want 1", delAll.DeletedCount)
	}
	resp2, _ := http.Get(ts.URL + "/old-page")
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("after DeleteAll GET = %d, want 404", resp2.StatusCode)
	}
}

func TestDefaultIDLengthAndNormalPageViews(t *testing.T) {
	_, _, _, cli := newTestEnv(t)
	ctx := context.Background()

	// Default generated slug uses protocol.DefaultIDLength (16) and matches IDRegexp.
	created, err := cli.Push(ctx, client.PushOptions{
		Format:  protocol.FormatMD,
		Body:    []byte("<p>hello temo</p>"),
		RawBody: []byte("# hello temo"),
		TTL:     "1h",
	})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if len(created.ID) != protocol.DefaultIDLength {
		t.Fatalf("default ID len = %d (%q), want %d", len(created.ID), created.ID, protocol.DefaultIDLength)
	}
	if !protocol.IDRegexp.MatchString(created.ID) {
		t.Fatalf("default ID %q does not match IDRegexp", created.ID)
	}

	// HEAD and link preview crawlers get 200 (preserving preview cards) and do NOT increment views.
	headResp, err := http.Head(created.URL)
	if err != nil {
		t.Fatal(err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD normal page = %d, want 200", headResp.StatusCode)
	}
	for _, ua := range []string{"MicroMessenger/8.0", "TelegramBot (like TwitterBot)"} {
		req, _ := http.NewRequest(http.MethodGet, created.URL, nil)
		req.Header.Set("User-Agent", ua)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("bot UA %q on normal page = %d, want 200", ua, resp.StatusCode)
		}
	}

	pages, err := cli.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || pages[0].Views != 0 {
		t.Fatalf("expected 0 views after HEAD/bot requests, got %+v", pages)
	}

	// Human GET on /:id and /:id.raw both increment views.
	for _, target := range []string{created.URL, created.RawURL} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", target, resp.StatusCode)
		}
	}

	pages, err = cli.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || pages[0].Views != 2 {
		t.Fatalf("expected 2 views after human GET on page and raw, got %+v", pages)
	}
}

func TestHTMLIgnoresRawBody(t *testing.T) {
	_, _, ts, cli := newTestEnv(t)
	ctx := context.Background()

	// Even if a non-CLI client sends multipart raw_body for HTML, server drops it.
	created, err := cli.Push(ctx, client.PushOptions{
		Format:  protocol.FormatHTML,
		Body:    []byte("<h1>only html</h1>"),
		RawBody: []byte("<h1>only html</h1>"),
		Slug:    "html-no-raw",
		TTL:     "1h",
	})
	if err != nil {
		t.Fatalf("Push HTML: %v", err)
	}
	if created.RawURL != "" {
		t.Fatalf("expected empty RawURL for HTML page, got %q", created.RawURL)
	}

	resp, err := http.Get(created.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "<h1>only html</h1>" {
		t.Fatalf("GET HTML = %d %q", resp.StatusCode, string(body))
	}

	rawResp, err := http.Get(ts.URL + "/html-no-raw.raw")
	if err != nil {
		t.Fatal(err)
	}
	rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET HTML .raw = %d, want 404", rawResp.StatusCode)
	}
}

func TestTXTAndJSONFormats(t *testing.T) {
	_, _, ts, cli := newTestEnv(t)
	ctx := context.Background()

	cases := []struct {
		slug   string
		format string
		body   string
		wantCT string
	}{
		{slug: "plain-log", format: protocol.FormatTXT, body: "line1\n# not a heading\n", wantCT: "text/plain; charset=utf-8"},
		{slug: "api-sample", format: protocol.FormatJSON, body: `{"ok":true}`, wantCT: "application/json; charset=utf-8"},
	}
	for _, tc := range cases {
		created, err := cli.Push(ctx, client.PushOptions{
			Format:  tc.format,
			Body:    []byte(tc.body),
			RawBody: []byte(tc.body),
			Slug:    tc.slug,
			TTL:     "1h",
		})
		if err != nil {
			t.Fatalf("Push(%s): %v", tc.format, err)
		}
		if created.RawURL != "" {
			t.Fatalf("%s: expected empty RawURL, got %q", tc.format, created.RawURL)
		}

		resp, err := http.Get(created.URL)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(got) != tc.body {
			t.Fatalf("GET %s = %d %q, want 200 %q", tc.slug, resp.StatusCode, string(got), tc.body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != tc.wantCT {
			t.Fatalf("%s Content-Type = %q, want %q", tc.slug, ct, tc.wantCT)
		}
		if nosniff := resp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q, want nosniff", tc.slug, nosniff)
		}

		rawResp, err := http.Get(ts.URL + "/" + tc.slug + ".raw")
		if err != nil {
			t.Fatal(err)
		}
		rawResp.Body.Close()
		if rawResp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s.raw = %d, want 404", tc.slug, rawResp.StatusCode)
		}
	}
}

func TestHotReloadKeyRing(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	priv1, pub1, _ := protocol.GenerateKeyPair()
	priv2, pub2, _ := protocol.GenerateKeyPair()
	kr1, err := protocol.NewKeyRing(map[string]string{"macbook": protocol.FormatPublicKey(pub1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, Options{KeyRing: kr1})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	cli1 := client.New(ts.URL, priv1)
	cli2 := client.New(ts.URL, priv2)
	ctx := context.Background()

	if _, err := cli1.List(ctx); err != nil {
		t.Fatalf("cli1 should succeed initially: %v", err)
	}
	if _, err := cli2.List(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("cli2 should be rejected initially, got %v", err)
	}

	// Atomically swap keyring to authorize only priv2.
	kr2, err := protocol.NewKeyRing(map[string]string{"ci": protocol.FormatPublicKey(pub2)})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetKeyRing(kr2)

	if _, err := cli1.List(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("cli1 should be revoked after hot reload, got %v", err)
	}
	if _, err := cli2.List(ctx); err != nil {
		t.Fatalf("cli2 should succeed after hot reload: %v", err)
	}
}

func TestInfiniteTTLAndMaxTTLGuardrail(t *testing.T) {
	ctx := context.Background()

	// 1. Default max_ttl (30d) rejects -t never and -t -1 with 400.
	_, _, _, limitedCli := newTestEnv(t)
	for _, ttl := range []string{"never", "-1", "inf"} {
		_, err := limitedCli.Push(ctx, client.PushOptions{
			Format: protocol.FormatHTML,
			Body:   []byte("<p>forever?</p>"),
			TTL:    ttl,
		})
		if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "infinite TTL") {
			t.Fatalf("expected 400 infinite TTL error for ttl=%q, got %v", ttl, err)
		}
	}

	// 2. Server with max_ttl = NeverTTL allows permanent pages and protects them from cleanup.
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	priv, pub, _ := protocol.GenerateKeyPair()
	kr, err := protocol.NewKeyRing(map[string]string{"admin": protocol.FormatPublicKey(pub)})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, Options{
		KeyRing:    kr,
		DefaultTTL: protocol.DefaultTTL,
		MaxTTL:     protocol.NeverTTL,
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	cli := client.New(ts.URL, priv)

	perm, err := cli.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>permanent</p>"),
		Slug:   "keep-forever",
		TTL:    "never",
	})
	if err != nil {
		t.Fatalf("Push permanent failed: %v", err)
	}
	if perm.ExpiresAt != protocol.NeverExpire {
		t.Fatalf("ExpiresAt = %d, want -1", perm.ExpiresAt)
	}

	// Duplicate active permanent slug -> 409 (and must NOT be deleted by Create's expired cleanup).
	if _, err := cli.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>overwrite?</p>"),
		Slug:   "keep-forever",
		TTL:    "-1",
	}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 on duplicate permanent slug, got %v", err)
	}

	// Insert a zero-value ExpiresAt: 0 page to prove fail-safe expiration.
	if err := store.Create(ctx, Page{
		ID:        "zero-expire",
		Owner:     "admin",
		Format:    protocol.FormatHTML,
		Encoding:  protocol.EncodingIdentity,
		Body:      []byte("<p>zero</p>"),
		Size:      11,
		ExpiresAt: 0,
		CreatedAt: 0,
	}); err != nil {
		t.Fatalf("store.Create zero-expire: %v", err)
	}

	// Cleanup deletes zero-expire (0 >= 0 && 0 <= now) and keeps keep-forever (-1).
	deleted, err := store.CleanupExpired(ctx, time.Now().Unix())
	if err != nil {
		t.Fatalf("CleanupExpired: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("CleanupExpired deleted = %d, want 1", deleted)
	}

	pages, err := cli.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 || pages[0].ID != "keep-forever" || pages[0].ExpiresAt != -1 {
		t.Fatalf("unexpected active pages: %+v", pages)
	}

	resp, err := http.Get(perm.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET permanent page = %d, want 200", resp.StatusCode)
	}

	// Orthogonal combination: burn-after-reading + never expire.
	burnPerm, err := cli.Push(ctx, client.PushOptions{
		Format:   protocol.FormatHTML,
		Body:     []byte("<p>burn once</p>"),
		TTL:      "never",
		MaxViews: 1,
	})
	if err != nil {
		t.Fatalf("Push burn+never: %v", err)
	}
	if burnPerm.ExpiresAt != -1 {
		t.Fatalf("burn+never ExpiresAt = %d, want -1", burnPerm.ExpiresAt)
	}
	req, _ := http.NewRequest(http.MethodGet, burnPerm.URL, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	r1, _ := http.DefaultClient.Do(req)
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first GET burn+never = %d, want 200", r1.StatusCode)
	}
	r2, _ := http.DefaultClient.Do(req)
	r2.Body.Close()
	if r2.StatusCode != http.StatusNotFound {
		t.Fatalf("second GET burn+never = %d, want 404", r2.StatusCode)
	}
}

func TestMultiUserIsolationAndAdmins(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	aliceMBPriv, aliceMBPub, _ := protocol.GenerateKeyPair()
	aliceCIPriv, aliceCIPub, _ := protocol.GenerateKeyPair()
	aliceMB2Priv, aliceMB2Pub, _ := protocol.GenerateKeyPair()
	bobPriv, bobPub, _ := protocol.GenerateKeyPair()

	pks := map[string]string{
		"alice/macbook":   protocol.FormatPublicKey(aliceMBPub),
		"alice/ci":        protocol.FormatPublicKey(aliceCIPub),
		"alice/macbook-2": protocol.FormatPublicKey(aliceMB2Pub),
		"bob":             protocol.FormatPublicKey(bobPub),
	}
	// Grant admin ONLY to the specific device alice/macbook.
	kr, err := protocol.NewKeyRing(pks, "alice/macbook")
	if err != nil {
		t.Fatal(err)
	}

	srv := New(store, Options{KeyRing: kr, DefaultTTL: time.Hour, MaxTTL: 24 * time.Hour})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	aliceMB := client.New(ts.URL, aliceMBPriv)
	aliceCI := client.New(ts.URL, aliceCIPriv)
	aliceMB2 := client.New(ts.URL, aliceMB2Priv)
	bob := client.New(ts.URL, bobPriv)
	ctx := context.Background()

	// Alice pushes a page from macbook; CI and rotated macbook-2 share owner="alice".
	aPage, err := aliceMB.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>alice v1</p>"),
		Slug:   "shared-slug",
		TTL:    "1h",
	})
	if err != nil {
		t.Fatalf("aliceMB.Push: %v", err)
	}

	ciList, err := aliceCI.List(ctx)
	if err != nil {
		t.Fatalf("aliceCI.List: %v", err)
	}
	if len(ciList) != 1 || ciList[0].ID != "shared-slug" {
		t.Fatalf("aliceCI should see alice/macbook page, got %+v", ciList)
	}

	// Key rotation device alice/macbook-2 can update Alice's page.
	if _, err := aliceMB2.Update(ctx, "shared-slug", client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>alice v2</p>"),
		TTL:    "1h",
	}); err != nil {
		t.Fatalf("aliceMB2.Update: %v", err)
	}

	// Bob pushes his own page.
	if _, err := bob.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>bob v1</p>"),
		Slug:   "bob-page",
		TTL:    "1h",
	}); err != nil {
		t.Fatalf("bob.Push: %v", err)
	}

	// Bob sees only his own page.
	bobList, err := bob.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(bobList) != 1 || bobList[0].ID != "bob-page" {
		t.Fatalf("bob.List expected only bob-page, got %+v", bobList)
	}

	// Custom slug collision with Alice's active page returns 409.
	if _, err := bob.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>hijack</p>"),
		Slug:   "shared-slug",
	}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 on slug collision, got %v", err)
	}

	// Bob gets 403 on Alice's page and on admin endpoints.
	if _, err := bob.Update(ctx, "shared-slug", client.PushOptions{Format: protocol.FormatHTML, Body: []byte("<p>x</p>")}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 bob.Update(alice), got %v", err)
	}
	if _, err := bob.Delete(ctx, "shared-slug"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 bob.Delete(alice), got %v", err)
	}
	if _, err := bob.ListAll(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 bob.ListAll, got %v", err)
	}
	if _, err := bob.DeleteAllEveryone(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 bob.DeleteAllEveryone, got %v", err)
	}

	// Non-admin device alice/ci also gets 403 on admin endpoints and Bob's page.
	if _, err := aliceCI.ListAll(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 aliceCI.ListAll, got %v", err)
	}
	if _, err := aliceCI.DeleteAllEveryone(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 aliceCI.DeleteAllEveryone, got %v", err)
	}
	if _, err := aliceCI.Update(ctx, "bob-page", client.PushOptions{Format: protocol.FormatHTML, Body: []byte("<p>x</p>")}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 aliceCI.Update(bob-page), got %v", err)
	}
	if _, err := aliceCI.Delete(ctx, "bob-page"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 aliceCI.Delete(bob-page), got %v", err)
	}

	// Admin alice/macbook can ListAll and see owner for both pages.
	allPages, err := aliceMB.ListAll(ctx)
	if err != nil {
		t.Fatalf("aliceMB.ListAll: %v", err)
	}
	if len(allPages) != 2 {
		t.Fatalf("expected 2 total pages, got %d (%+v)", len(allPages), allPages)
	}
	owners := make(map[string]string, len(allPages))
	for _, pg := range allPages {
		owners[pg.ID] = pg.Owner
	}
	if owners["shared-slug"] != "alice" || owners["bob-page"] != "bob" {
		t.Fatalf("unexpected owners in ListAll: %+v", owners)
	}

	// Admin updating Bob's page preserves owner="bob".
	if _, err := aliceMB.Update(ctx, "bob-page", client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>bob edited by admin</p>"),
		TTL:    "1h",
	}); err != nil {
		t.Fatalf("admin update bob-page failed: %v", err)
	}
	updatedBob, err := store.Get(ctx, "bob-page")
	if err != nil {
		t.Fatal(err)
	}
	if updatedBob.Owner != "bob" {
		t.Fatalf("admin update changed owner to %q, want \"bob\"", updatedBob.Owner)
	}

	// Public GET /:id works without auth and never leaks owner header or content.
	pubResp, err := http.Get(aPage.URL)
	if err != nil {
		t.Fatal(err)
	}
	pubBody, _ := io.ReadAll(pubResp.Body)
	pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK || string(pubBody) != "<p>alice v2</p>" {
		t.Fatalf("public GET = %d %q", pubResp.StatusCode, string(pubBody))
	}
	for k := range pubResp.Header {
		if strings.Contains(strings.ToLower(k), "owner") {
			t.Fatalf("public response leaked owner header %q", k)
		}
	}

	// Anti-footgun: admin running DeleteAll (DELETE /api/pages) deletes ONLY Alice's pages.
	delAlice, err := aliceMB.DeleteAll(ctx)
	if err != nil {
		t.Fatalf("aliceMB.DeleteAll: %v", err)
	}
	if delAlice.DeletedCount != 1 {
		t.Fatalf("aliceMB.DeleteAll deleted %d, want 1", delAlice.DeletedCount)
	}
	bobStill, err := bob.List(ctx)
	if err != nil || len(bobStill) != 1 || bobStill[0].ID != "bob-page" {
		t.Fatalf("bob-page should survive aliceMB.DeleteAll, got %+v err=%v", bobStill, err)
	}

	// Expired slug: PUT/DELETE return 404 (no owner leakage or resurrection),
	// and Bob can reuse the slug via POST taking owner="bob".
	if err := store.Create(ctx, Page{
		ID:        "expired-slug",
		Owner:     "alice",
		Format:    protocol.FormatHTML,
		Encoding:  protocol.EncodingIdentity,
		Body:      []byte("<p>stale</p>"),
		Size:      12,
		ExpiresAt: time.Now().Unix() - 5,
		CreatedAt: time.Now().Unix() - 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Update(ctx, "expired-slug", client.PushOptions{Format: protocol.FormatHTML, Body: []byte("<p>x</p>")}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 bob.Update(expired-slug), got %v", err)
	}
	// Re-seed for Alice expired PUT check (previous 404 purged it).
	if err := store.Create(ctx, Page{
		ID:        "expired-slug",
		Owner:     "alice",
		Format:    protocol.FormatHTML,
		Encoding:  protocol.EncodingIdentity,
		Body:      []byte("<p>stale</p>"),
		Size:      12,
		ExpiresAt: time.Now().Unix() - 5,
		CreatedAt: time.Now().Unix() - 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := aliceMB.Update(ctx, "expired-slug", client.PushOptions{Format: protocol.FormatHTML, Body: []byte("<p>revive</p>")}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 aliceMB.Update(expired-slug), got %v", err)
	}
	// Re-seed for Bob expired DELETE check and verify no 403 leakage.
	if err := store.Create(ctx, Page{
		ID:        "expired-slug",
		Owner:     "alice",
		Format:    protocol.FormatHTML,
		Encoding:  protocol.EncodingIdentity,
		Body:      []byte("<p>stale</p>"),
		Size:      12,
		ExpiresAt: time.Now().Unix() - 5,
		CreatedAt: time.Now().Unix() - 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Delete(ctx, "expired-slug"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 bob.Delete(expired-slug), got %v", err)
	}
	// Re-seed once more to verify POST reuse takes owner="bob".
	if err := store.Create(ctx, Page{
		ID:        "expired-slug",
		Owner:     "alice",
		Format:    protocol.FormatHTML,
		Encoding:  protocol.EncodingIdentity,
		Body:      []byte("<p>stale</p>"),
		Size:      12,
		ExpiresAt: time.Now().Unix() - 5,
		CreatedAt: time.Now().Unix() - 100,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>bob took over</p>"),
		Slug:   "expired-slug",
		TTL:    "1h",
	}); err != nil {
		t.Fatalf("bob reuse expired slug failed: %v", err)
	}
	takenOver, err := store.Get(ctx, "expired-slug")
	if err != nil || takenOver.Owner != "bob" {
		t.Fatalf("expected takenOver owner=bob, got %+v err=%v", takenOver, err)
	}

	// DeleteAllEveryone wipes all remaining pages across owners.
	delAll, err := aliceMB.DeleteAllEveryone(ctx)
	if err != nil {
		t.Fatalf("aliceMB.DeleteAllEveryone: %v", err)
	}
	if delAll.DeletedCount != 2 {
		t.Fatalf("DeleteAllEveryone deleted %d, want 2 (bob-page, expired-slug)", delAll.DeletedCount)
	}
	rem, err := aliceMB.ListAll(ctx)
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 pages after DeleteAllEveryone, got %+v err=%v", rem, err)
	}
}
