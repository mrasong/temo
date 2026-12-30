package protocol

import (
	"testing"
	"time"
)

func TestParseAndFormatTTL(t *testing.T) {
	fallback := 3 * 24 * time.Hour

	cases := []struct {
		in   string
		want time.Duration
	}{
		{"", fallback},
		{"   ", fallback},
		{"0", fallback},
		{"0s", fallback},
		{"invalid", fallback},
		{"30", 30 * time.Second},
		{"30s", 30 * time.Second},
		{"10m", 10 * time.Minute},
		{"24h", 24 * time.Hour},
		{"3d", 3 * 24 * time.Hour},
		{"never", NeverTTL},
		{"NEVER", NeverTTL},
		{"inf", NeverTTL},
		{"infinite", NeverTTL},
		{"-1", NeverTTL},
		{" -1 ", NeverTTL},
	}

	for _, tc := range cases {
		if got := ParseTTL(tc.in, fallback); got != tc.want {
			t.Errorf("ParseTTL(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	if got := FormatTTL(NeverTTL); got != "never" {
		t.Errorf("FormatTTL(NeverTTL) = %q, want never", got)
	}
	if got := FormatTTL(3 * 24 * time.Hour); got != "72h0m0s" {
		t.Errorf("FormatTTL(72h) = %q, want 72h0m0s", got)
	}
}
