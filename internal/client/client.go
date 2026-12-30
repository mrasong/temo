package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mrasong/temo/internal/protocol"
)

// Client talks to either the Cloudflare Worker or the self-hosted Go server
// using TEMO-Ed25519 request signing.
type Client struct {
	Endpoint   string
	PrivateKey ed25519.PrivateKey
	HTTPClient *http.Client
}

// New creates a Client authenticated with an Ed25519 private key.
func New(endpoint string, privKey ed25519.PrivateKey) *Client {
	return &Client{
		Endpoint:   strings.TrimRight(endpoint, "/"),
		PrivateKey: privKey,
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

// PushOptions describes a page upload or update request.
type PushOptions struct {
	Format   string
	Body     []byte
	RawBody  []byte
	TTL      string
	MaxViews int64
	Slug     string
	Sandbox  bool
}

// Push creates a new page via POST /api/pages.
func (c *Client) Push(ctx context.Context, opts PushOptions) (*protocol.UpsertResponse, error) {
	return c.upsert(ctx, http.MethodPost, "/api/pages", opts)
}

// Update replaces an existing page via PUT /api/pages/:id.
func (c *Client) Update(ctx context.Context, id string, opts PushOptions) (*protocol.UpsertResponse, error) {
	return c.upsert(ctx, http.MethodPut, "/api/pages/"+id, opts)
}

func (c *Client) sign(req *http.Request, body []byte) {
	auth := protocol.SignRequest(c.PrivateKey, req.Method, req.URL.Path, time.Now().Unix(), body)
	req.Header.Set("Authorization", auth)
}

func (c *Client) upsert(ctx context.Context, method, path string, opts PushOptions) (*protocol.UpsertResponse, error) {
	gzBody, err := gzipBytes(opts.Body)
	if err != nil {
		return nil, fmt.Errorf("gzip body: %w", err)
	}

	var bodyBytes []byte
	var contentType string
	if len(opts.RawBody) > 0 {
		gzRaw, err := gzipBytes(opts.RawBody)
		if err != nil {
			return nil, fmt.Errorf("gzip raw_body: %w", err)
		}
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		bw, err := mw.CreateFormFile("body", "body.gz")
		if err != nil {
			return nil, err
		}
		if _, err := bw.Write(gzBody); err != nil {
			return nil, err
		}
		rw, err := mw.CreateFormFile("raw_body", "raw_body.gz")
		if err != nil {
			return nil, err
		}
		if _, err := rw.Write(gzRaw); err != nil {
			return nil, err
		}
		if err := mw.Close(); err != nil {
			return nil, err
		}
		bodyBytes = buf.Bytes()
		contentType = mw.FormDataContentType()
	} else {
		bodyBytes = gzBody
		contentType = "application/octet-stream"
	}

	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	c.sign(req, bodyBytes)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set(protocol.HeaderFormat, opts.Format)
	req.Header.Set(protocol.HeaderEncoding, protocol.EncodingGzip)
	req.Header.Set(protocol.HeaderSize, strconv.Itoa(len(opts.Body)))
	if opts.TTL != "" {
		req.Header.Set(protocol.HeaderTTL, opts.TTL)
	}
	if opts.MaxViews > 0 {
		req.Header.Set(protocol.HeaderMaxViews, strconv.FormatInt(opts.MaxViews, 10))
	}
	if opts.Sandbox {
		req.Header.Set(protocol.HeaderSandbox, "1")
	}
	if method == http.MethodPost && opts.Slug != "" {
		req.Header.Set(protocol.HeaderSlug, opts.Slug)
	}

	var out protocol.UpsertResponse
	if err := c.doJSON(req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doSigned(ctx context.Context, method, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, nil)
	if err != nil {
		return err
	}
	c.sign(req, nil)
	return c.doJSON(req, dst)
}

// List fetches metadata for the caller's own non-expired pages via GET /api/pages.
func (c *Client) List(ctx context.Context) ([]protocol.PageMeta, error) {
	var out protocol.ListResponse
	if err := c.doSigned(ctx, http.MethodGet, "/api/pages", &out); err != nil {
		return nil, err
	}
	return out.Pages, nil
}

// ListAll fetches metadata (including owner) for all users' non-expired pages via GET /api/admin/pages (admin only).
func (c *Client) ListAll(ctx context.Context) ([]protocol.PageMeta, error) {
	var out protocol.ListResponse
	if err := c.doSigned(ctx, http.MethodGet, "/api/admin/pages", &out); err != nil {
		return nil, err
	}
	return out.Pages, nil
}

// Delete removes a single page via DELETE /api/pages/:id.
func (c *Client) Delete(ctx context.Context, id string) (*protocol.DeleteResponse, error) {
	var out protocol.DeleteResponse
	if err := c.doSigned(ctx, http.MethodDelete, "/api/pages/"+id, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAll removes all of the caller's own pages via DELETE /api/pages.
func (c *Client) DeleteAll(ctx context.Context) (*protocol.DeleteAllResponse, error) {
	var out protocol.DeleteAllResponse
	if err := c.doSigned(ctx, http.MethodDelete, "/api/pages", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAllEveryone removes all pages across all users via DELETE /api/admin/pages (admin only).
func (c *Client) DeleteAllEveryone(ctx context.Context) (*protocol.DeleteAllResponse, error) {
	var out protocol.DeleteAllResponse
	if err := c.doSigned(ctx, http.MethodDelete, "/api/admin/pages", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(req *http.Request, dst any) error {
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var er protocol.ErrorResponse
		if json.Unmarshal(body, &er) == nil && er.Error != "" {
			return fmt.Errorf("server error (%d): %s", resp.StatusCode, er.Error)
		}
		return fmt.Errorf("server error (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	if dst != nil && len(body) > 0 {
		if err := json.Unmarshal(body, dst); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func gzipBytes(src []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(src); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
