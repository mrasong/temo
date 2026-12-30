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

	EncodingGzip     = "gzip"
	EncodingIdentity = "identity"

	DefaultTTL = 7 * 24 * time.Hour
	MaxTTL     = 30 * 24 * time.Hour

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

// ParseTTL parses durations such as "30s", "10m", "24h", "7d", or bare seconds.
// Matches the Cloudflare Worker's parseTTL implementation.
func ParseTTL(input string, fallback time.Duration) time.Duration {
	s := strings.TrimSpace(strings.ToLower(input))
	if s == "" {
		return fallback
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

// PageMeta is the metadata returned by GET /api/pages.
type PageMeta struct {
	ID        string `json:"id"`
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
