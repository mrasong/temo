package server

import (
	"bytes"
	"compress/gzip"
	"context"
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

const testToken = "test-secret-token"

func newTestEnv(t *testing.T) (*Store, *Server, *httptest.Server, *client.Client) {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	srv := New(store, Options{
		Token:      testToken,
		DefaultTTL: 7 * 24 * time.Hour,
		MaxTTL:     30 * 24 * time.Hour,
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	cli := client.New(ts.URL, testToken)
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
	_, _, ts, _ := newTestEnv(t)

	// Missing bearer token -> 401
	resp, err := http.Get(ts.URL + "/api/pages")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/pages without token = %d, want 401", resp.StatusCode)
	}

	// Wrong bearer token -> 401
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/pages", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/pages with wrong token = %d, want 401", resp.StatusCode)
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

func TestPushGzipRawSandboxUpdateDelete(t *testing.T) {
	_, _, ts, cli := newTestEnv(t)
	ctx := context.Background()

	md := []byte("# Title\n\nhello **one**\n")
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
	if !strings.Contains(string(plain), "<strong>one</strong>") {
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
	if !strings.Contains(string(plain2), "<strong>one</strong>") {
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
		Format:  protocol.FormatHTML,
		Body:    []byte("<p>hello temo</p>"),
		RawBody: []byte("<p>hello temo</p>"),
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

	// Existing 8-char slugs remain valid and readable.
	legacy, err := cli.Push(ctx, client.PushOptions{
		Format: protocol.FormatHTML,
		Body:   []byte("<p>legacy 8</p>"),
		Slug:   "abcd1234",
		TTL:    "1h",
	})
	if err != nil {
		t.Fatalf("Push 8-char slug: %v", err)
	}
	resp, err := http.Get(legacy.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET 8-char slug = %d, want 200", resp.StatusCode)
	}
}
