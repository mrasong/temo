package protocol

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderTTL      = "X-Temo-TTL"
	HeaderFormat   = "X-Temo-Format"
	HeaderEncoding = "X-Temo-Encoding"
	HeaderMaxViews = "X-Temo-Max-Views"
	HeaderSandbox  = "X-Temo-Sandbox"
	HeaderSize     = "X-Temo-Size"
	HeaderSlug     = "X-Temo-Slug"

	CacheControlValue = "no-store, no-cache, must-revalidate"
	RobotsTagValue    = "noindex, nofollow, noarchive"

	FormatHTML = "html"
	FormatMD   = "md"
	FormatTXT  = "txt"
	FormatJSON = "json"

	EncodingGzip     = "gzip"
	EncodingIdentity = "identity"

	DefaultTTL = 3 * 24 * time.Hour
	MaxTTL     = 30 * 24 * time.Hour

	// NeverTTL signals an infinite lifetime (no expiration) in ParseTTL / server options.
	NeverTTL = time.Duration(-1)
	// NeverExpire is stored in pages.expires_at to represent a page that never expires.
	NeverExpire = int64(-1)

	// DefaultIDLength is the default length of randomly generated [a-z0-9] slugs (~82.7 bits of entropy).
	DefaultIDLength = 16
)

var (
	// IDRegexp matches valid page IDs and custom slugs (3-32 chars, [a-z0-9-]).
	IDRegexp = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)

	// BotUARegexp matches link preview crawlers so burn-after-reading pages are not consumed prematurely.
	BotUARegexp = regexp.MustCompile(`(?i)MicroMessenger|TelegramBot|Slackbot|Discordbot|WhatsApp|Twitterbot|facebookexternalhit|LinkedInBot|Preview|Crawler|Spider|Bot\b`)

	ttlRegexp = regexp.MustCompile(`^(\d+)([smhd])?$`)
)

// ParseTTL parses durations such as "30s", "10m", "24h", "3d", bare seconds,
// or infinite lifetimes ("never", "inf", "infinite", "-1" -> NeverTTL).
// "0" is not treated as infinite and falls back to fallback.
// Matches the Cloudflare Worker's parseTTL implementation.
func ParseTTL(input string, fallback time.Duration) time.Duration {
	s := strings.TrimSpace(strings.ToLower(input))
	if s == "" {
		return fallback
	}
	switch s {
	case "never", "inf", "infinite", "-1":
		return NeverTTL
	}
	m := ttlRegexp.FindStringSubmatch(s)
	if m == nil {
		return fallback
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	var unit time.Duration
	switch m[2] {
	case "", "s":
		unit = time.Second
	case "m":
		unit = time.Minute
	case "h":
		unit = time.Hour
	case "d":
		unit = 24 * time.Hour
	default:
		return fallback
	}
	return time.Duration(n) * unit
}

// FormatTTL renders NeverTTL as "never" and finite durations via d.String().
func FormatTTL(d time.Duration) string {
	if d == NeverTTL {
		return "never"
	}
	return d.String()
}

// FormatDuration formats remaining TTL into a compact human-readable string.
func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return "expired"
	}
	totalSec := int64(d.Seconds())
	if totalSec < 60 {
		return fmt.Sprintf("%ds", totalSec)
	}
	if totalSec < 3600 {
		return fmt.Sprintf("%dm", totalSec/60)
	}
	if totalSec < 86400 {
		h := totalSec / 3600
		m := (totalSec % 3600) / 60
		if m > 0 {
			return fmt.Sprintf("%dh%dm", h, m)
		}
		return fmt.Sprintf("%dh", h)
	}
	days := totalSec / 86400
	hours := (totalSec % 86400) / 3600
	if hours > 0 {
		return fmt.Sprintf("%dd%dh", days, hours)
	}
	return fmt.Sprintf("%dd", days)
}

// FormatBytes formats a byte count into a compact human-readable string.
func FormatBytes(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
	)
	switch {
	case n >= mb:
		return fmt.Sprintf("%.1fMB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1fKB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

// PageMeta is the metadata returned by GET /api/pages and GET /api/admin/pages.
type PageMeta struct {
	ID        string `json:"id"`
	Owner     string `json:"owner,omitempty"`
	Format    string `json:"format"`
	Size      int64  `json:"size"`
	MaxViews  int64  `json:"max_views"`
	Views     int64  `json:"views"`
	Sandbox   int    `json:"sandbox"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

// ListResponse is the payload for GET /api/pages.
type ListResponse struct {
	Pages []PageMeta `json:"pages"`
}

// UpsertResponse is the payload for POST /api/pages and PUT /api/pages/:id.
type UpsertResponse struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	RawURL    string `json:"raw_url,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
	MaxViews  int64  `json:"max_views"`
}

// DeleteResponse is the payload for DELETE /api/pages/:id.
type DeleteResponse struct {
	Deleted string `json:"deleted"`
}

// DeleteAllResponse is the payload for DELETE /api/pages.
type DeleteAllResponse struct {
	DeletedCount int64 `json:"deleted_count"`
}

// ErrorResponse is the standard error JSON payload.
type ErrorResponse struct {
	Error string `json:"error"`
}
