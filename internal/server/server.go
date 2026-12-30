package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mrasong/temo/internal/protocol"
)

const defaultMaxBodyBytes int64 = 50 << 20 // 50 MB

// Options configures the self-hosted HTTP server.
type Options struct {
	Token        string
	DefaultTTL   time.Duration
	MaxTTL       time.Duration
	MaxBodyBytes int64
	Logger       *slog.Logger
}

// Server serves the exact same HTTP API and public page behavior as the Cloudflare Worker.
type Server struct {
	store        *Store
	token        string
	defaultTTL   time.Duration
	maxTTL       time.Duration
	maxBodyBytes int64
	logger       *slog.Logger
}

// New constructs a Server backed by store.
func New(store *Store, opts Options) *Server {
	defaultTTL := opts.DefaultTTL
	if defaultTTL <= 0 {
		defaultTTL = protocol.DefaultTTL
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = protocol.MaxTTL
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		store:        store,
		token:        opts.Token,
		defaultTTL:   defaultTTL,
		maxTTL:       maxTTL,
		maxBodyBytes: maxBody,
		logger:       logger,
	}
}

// StartCleanupLoop periodically deletes expired pages until ctx is cancelled.
func (s *Server) StartCleanupLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				deleted, err := s.store.CleanupExpired(ctx, time.Now().Unix())
				if err != nil {
					s.logger.Error("cleanup expired pages failed", "err", err)
				} else if deleted > 0 {
					s.logger.Info("cleaned up expired pages", "deleted", deleted)
				}
			}
		}
	}()
}

// ServeHTTP dispatches management API and public page requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	method := r.Method

	// 1. Management API (constant-time Bearer auth before touching SQLite).
	if path == "/api/pages" || strings.HasPrefix(path, "/api/pages/") {
		if !s.verifyBearer(r) {
			writeJSON(w, http.StatusUnauthorized, protocol.ErrorResponse{Error: "unauthorized"})
			return
		}

		if path == "/api/pages" {
			switch method {
			case http.MethodGet:
				s.handleList(w, r)
			case http.MethodPost:
				s.handleUpsert(w, r, "")
			case http.MethodDelete:
				s.handleDeleteAll(w, r)
			default:
				writeJSON(w, http.StatusMethodNotAllowed, protocol.ErrorResponse{Error: "method not allowed"})
			}
			return
		}

		id := strings.TrimPrefix(path, "/api/pages/")
		if !protocol.IDRegexp.MatchString(id) {
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid id"})
			return
		}
		switch method {
		case http.MethodPut:
			s.handleUpsert(w, r, id)
		case http.MethodDelete:
			s.handleDeleteOne(w, r, id)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, protocol.ErrorResponse{Error: "method not allowed"})
		}
		return
	}

	// 2. Public endpoints (GET / HEAD only).
	if method != http.MethodGet && method != http.MethodHead {
		writeText(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}

	if path == "/" {
		setNoCacheHeaders(w.Header())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if method != http.MethodHead {
			_, _ = io.WriteString(w, "temo")
		}
		return
	}

	rawMode := false
	id := strings.TrimPrefix(path, "/")
	if strings.HasSuffix(id, ".raw") {
		rawMode = true
		id = strings.TrimSuffix(id, ".raw")
	}
	if !protocol.IDRegexp.MatchString(id) {
		writeText(w, http.StatusNotFound, "Not Found")
		return
	}

	s.handleGetPage(w, r, id, rawMode)
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	pages, err := s.store.List(r.Context(), time.Now().Unix())
	if err != nil {
		s.logger.Error("list pages failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, protocol.ListResponse{Pages: pages})
}

func (s *Server) handleUpsert(w http.ResponseWriter, r *http.Request, targetID string) {
	now := time.Now().Unix()

	ttl := protocol.ParseTTL(r.Header.Get(protocol.HeaderTTL), s.defaultTTL)
	if ttl > s.maxTTL {
		ttl = s.maxTTL
	}

	format := protocol.FormatHTML
	if r.Header.Get(protocol.HeaderFormat) == protocol.FormatMD {
		format = protocol.FormatMD
	}

	encoding := protocol.EncodingGzip
	if r.Header.Get(protocol.HeaderEncoding) == protocol.EncodingIdentity {
		encoding = protocol.EncodingIdentity
	}

	maxViews, _ := strconv.ParseInt(r.Header.Get(protocol.HeaderMaxViews), 10, 64)
	if maxViews < 0 {
		maxViews = 0
	}

	sandbox := 0
	if r.Header.Get(protocol.HeaderSandbox) == "1" {
		sandbox = 1
	}

	origSize, _ := strconv.ParseInt(r.Header.Get(protocol.HeaderSize), 10, 64)
	if origSize < 0 {
		origSize = 0
	}

	id := targetID
	if id == "" {
		slug := strings.TrimSpace(strings.ToLower(r.Header.Get(protocol.HeaderSlug)))
		if slug != "" {
			if !protocol.IDRegexp.MatchString(slug) {
				writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "invalid slug (3-32 chars, [a-z0-9-])"})
				return
			}
			id = slug
		} else {
			gen, err := randomID(protocol.DefaultIDLength)
			if err != nil {
				s.logger.Error("generate id failed", "err", err)
				writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal error"})
				return
			}
			id = gen
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)

	var bodyBytes []byte
	var rawBytes []byte
	ct := r.Header.Get("Content-Type")
	if strings.Contains(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(s.maxBodyBytes); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeJSON(w, http.StatusRequestEntityTooLarge, protocol.ErrorResponse{Error: "payload too large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: fmt.Sprintf("invalid multipart body: %v", err)})
			return
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}

		bf, _, err := r.FormFile("body")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "missing body part"})
			return
		}
		bodyBytes, err = io.ReadAll(bf)
		_ = bf.Close()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "read body part failed"})
			return
		}

		rf, _, err := r.FormFile("raw_body")
		if err == nil {
			rawBytes, err = io.ReadAll(rf)
			_ = rf.Close()
			if err != nil {
				writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "read raw_body part failed"})
				return
			}
		}
	} else {
		var err error
		bodyBytes, err = io.ReadAll(r.Body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeJSON(w, http.StatusRequestEntityTooLarge, protocol.ErrorResponse{Error: "payload too large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "read body failed"})
			return
		}
	}

	if len(bodyBytes) == 0 {
		writeJSON(w, http.StatusBadRequest, protocol.ErrorResponse{Error: "empty body"})
		return
	}

	expiresAt := now + int64(ttl.Seconds())
	size := origSize
	if size == 0 {
		size = int64(len(bodyBytes))
	}

	page := Page{
		ID:        id,
		Format:    format,
		Encoding:  encoding,
		Body:      bodyBytes,
		RawBody:   rawBytes,
		Size:      size,
		MaxViews:  maxViews,
		Sandbox:   sandbox,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}

	status := http.StatusCreated
	if targetID != "" {
		status = http.StatusOK
		err := s.store.Update(r.Context(), page)
		if errors.Is(err, ErrNotFound) {
			writeJSON(w, http.StatusNotFound, protocol.ErrorResponse{Error: "not found"})
			return
		}
		if err != nil {
			s.logger.Error("update page failed", "id", id, "err", err)
			writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal error"})
			return
		}
	} else {
		err := s.store.Create(r.Context(), page)
		if errors.Is(err, ErrConflict) {
			writeJSON(w, http.StatusConflict, protocol.ErrorResponse{Error: "slug already exists"})
			return
		}
		if err != nil {
			s.logger.Error("create page failed", "id", id, "err", err)
			writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal error"})
			return
		}
	}

	origin := requestOrigin(r)
	resp := protocol.UpsertResponse{
		ID:        id,
		URL:       origin + "/" + id,
		ExpiresAt: expiresAt,
		MaxViews:  maxViews,
	}
	if len(rawBytes) > 0 {
		resp.RawURL = origin + "/" + id + ".raw"
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleDeleteOne(w http.ResponseWriter, r *http.Request, id string) {
	err := s.store.Delete(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, protocol.ErrorResponse{Error: "not found"})
		return
	}
	if err != nil {
		s.logger.Error("delete page failed", "id", id, "err", err)
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, protocol.DeleteResponse{Deleted: id})
}

func (s *Server) handleDeleteAll(w http.ResponseWriter, r *http.Request) {
	count, err := s.store.DeleteAll(r.Context())
	if err != nil {
		s.logger.Error("delete all pages failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, protocol.ErrorResponse{Error: "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, protocol.DeleteAllResponse{DeletedCount: count})
}

func (s *Server) handleGetPage(w http.ResponseWriter, r *http.Request, id string, rawMode bool) {
	now := time.Now().Unix()
	row, err := s.store.Get(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeText(w, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		s.logger.Error("get page failed", "id", id, "err", err)
		writeText(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	if row.ExpiresAt <= now {
		_ = s.store.Delete(r.Context(), id)
		writeText(w, http.StatusNotFound, "Not Found")
		return
	}

	if row.MaxViews > 0 {
		ua := r.Header.Get("User-Agent")
		if r.Method == http.MethodHead || protocol.BotUARegexp.MatchString(ua) {
			setNoCacheHeaders(w.Header())
			w.WriteHeader(http.StatusNoContent)
			return
		}

		err := s.store.IncrementViewsAndMaybeBurn(r.Context(), id, now, row.MaxViews)
		if errors.Is(err, ErrNotFound) {
			writeText(w, http.StatusNotFound, "Not Found")
			return
		}
		if err != nil {
			s.logger.Error("burn update failed", "id", id, "err", err)
			writeText(w, http.StatusInternalServerError, "Internal Server Error")
			return
		}
	}

	payload := row.Body
	if rawMode {
		payload = row.RawBody
	}
	if len(payload) == 0 {
		writeText(w, http.StatusNotFound, "Not Found")
		return
	}

	if row.MaxViews == 0 && r.Method != http.MethodHead && !protocol.BotUARegexp.MatchString(r.Header.Get("User-Agent")) {
		if err := s.store.IncrementViews(r.Context(), id, now); err != nil {
			s.logger.Error("increment views failed", "id", id, "err", err)
		}
	}

	h := w.Header()
	setNoCacheHeaders(h)
	if rawMode {
		h.Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		h.Set("Content-Type", "text/html; charset=utf-8")
		if row.Sandbox == 1 {
			h.Set("Content-Security-Policy", "sandbox")
		}
	}

	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	if row.Encoding == protocol.EncodingGzip {
		h.Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h.Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		gr, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			s.logger.Error("gunzip failed", "id", id, "err", err)
			writeText(w, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		defer gr.Close()
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, gr)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) verifyBearer(r *http.Request) bool {
	if s.token == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	actual := strings.TrimPrefix(auth, "Bearer ")
	if len(actual) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(s.token)) == 1
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xf := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xf != "" {
		scheme = strings.Split(xf, ",")[0]
	}
	return scheme + "://" + r.Host
}

func setNoCacheHeaders(h http.Header) {
	h.Set("Cache-Control", protocol.CacheControlValue)
	h.Set("X-Robots-Tag", protocol.RobotsTagValue)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	setNoCacheHeaders(h)
	h.Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeText(w http.ResponseWriter, status int, text string) {
	h := w.Header()
	setNoCacheHeaders(h)
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

func randomID(n int) (string, error) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	max := big.NewInt(int64(len(chars)))
	var b strings.Builder
	b.Grow(n)
	for range n {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(chars[v.Int64()])
	}
	return b.String(), nil
}
