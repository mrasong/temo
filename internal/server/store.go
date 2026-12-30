package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	temosql "github.com/mrasong/temo/sql"
	_ "modernc.org/sqlite"

	"github.com/mrasong/temo/internal/protocol"
)

var (
	// ErrNotFound is returned when a page does not exist or has expired.
	ErrNotFound = errors.New("page not found")
	// ErrConflict is returned when inserting a duplicate active slug.
	ErrConflict = errors.New("slug already exists")
)

// Page represents a full row in the pages table.
type Page struct {
	ID        string
	Format    string
	Encoding  string
	Body      []byte
	RawBody   []byte
	Size      int64
	MaxViews  int64
	Views     int64
	Sandbox   int
	ExpiresAt int64
	CreatedAt int64
}

// Store wraps SQLite persistence for the self-hosted Go server.
type Store struct {
	db *sql.DB
}

// OpenStore opens (or creates) <dataDir>/temo.db in WAL mode and applies the shared schema.
func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
	}
	dbPath := filepath.Join(dataDir, "temo.db")
	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	// SQLite allows a single writer; keeping one pooled connection prevents SQLITE_BUSY under contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.Exec(temosql.Schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// Create inserts a new page, first purging any already-expired row with the same ID so slugs can be reused.
func (s *Store) Create(ctx context.Context, p Page) error {
	now := time.Now().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM pages WHERE id = ? AND expires_at <= ?`, p.ID, now); err != nil {
		return err
	}

	var rawArg any
	if len(p.RawBody) > 0 {
		rawArg = p.RawBody
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO pages
		 (id, format, encoding, body, raw_body, size, max_views, views, sandbox, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		p.ID, p.Format, p.Encoding, p.Body, rawArg, p.Size, p.MaxViews, p.Sandbox, p.ExpiresAt, p.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}
	return nil
}

// Update overwrites an existing page in place and resets its view counter.
func (s *Store) Update(ctx context.Context, p Page) error {
	var rawArg any
	if len(p.RawBody) > 0 {
		rawArg = p.RawBody
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE pages
		 SET format = ?, encoding = ?, body = ?, raw_body = ?, size = ?,
		     max_views = ?, views = 0, sandbox = ?, expires_at = ?
		 WHERE id = ?`,
		p.Format, p.Encoding, p.Body, rawArg, p.Size, p.MaxViews, p.Sandbox, p.ExpiresAt, p.ID,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// List returns metadata for all non-expired pages, newest first.
func (s *Store) List(ctx context.Context, now int64) ([]protocol.PageMeta, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, format, size, max_views, views, sandbox, expires_at, created_at
		 FROM pages
		 WHERE expires_at > ?
		 ORDER BY created_at DESC`,
		now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pages := make([]protocol.PageMeta, 0)
	for rows.Next() {
		var m protocol.PageMeta
		if err := rows.Scan(&m.ID, &m.Format, &m.Size, &m.MaxViews, &m.Views, &m.Sandbox, &m.ExpiresAt, &m.CreatedAt); err != nil {
			return nil, err
		}
		pages = append(pages, m)
	}
	return pages, rows.Err()
}

// Get fetches a page by primary key.
func (s *Store) Get(ctx context.Context, id string) (*Page, error) {
	var p Page
	var raw []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT id, format, encoding, body, raw_body, size, max_views, views, sandbox, expires_at, created_at
		 FROM pages WHERE id = ?`,
		id,
	).Scan(
		&p.ID, &p.Format, &p.Encoding, &p.Body, &raw,
		&p.Size, &p.MaxViews, &p.Views, &p.Sandbox, &p.ExpiresAt, &p.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.RawBody = raw
	return &p, nil
}

// IncrementViews increments views for a non-burn active page.
func (s *Store) IncrementViews(ctx context.Context, id string, now int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE pages SET views = views + 1 WHERE id = ? AND expires_at > ?`,
		id, now,
	)
	return err
}

// IncrementViewsAndMaybeBurn atomically increments views for a burn-after-reading page
// and deletes it immediately once views >= max_views.
func (s *Store) IncrementViewsAndMaybeBurn(ctx context.Context, id string, now int64, maxViews int64) error {
	var views int64
	err := s.db.QueryRowContext(ctx,
		`UPDATE pages SET views = views + 1
		 WHERE id = ? AND expires_at > ? AND views < max_views
		 RETURNING views`,
		id, now,
	).Scan(&views)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if views >= maxViews {
		_, err = s.db.ExecContext(ctx, `DELETE FROM pages WHERE id = ?`, id)
		return err
	}
	return nil
}

// Delete removes a single page by ID.
func (s *Store) Delete(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM pages WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteAll removes all pages and returns the number of deleted rows.
func (s *Store) DeleteAll(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM pages`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CleanupExpired deletes expired rows and truncates the WAL to reclaim disk space.
func (s *Store) CleanupExpired(ctx context.Context, now int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM pages WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, err
	}
	affected, _ := res.RowsAffected()
	if affected > 0 {
		_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	return affected, nil
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return containsAny(msg, "UNIQUE constraint failed", "PRIMARY KEY")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && indexOf(s, sub) >= 0 {
			return true
		}
	}
	return false
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
