package render

import (
	"strings"
	"testing"
)

func TestRenderMarkdown(t *testing.T) {
	src := []byte("# Hello World\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n```go\nfmt.Println(\"hi\")\n```\n")
	out, err := RenderMarkdown(src, "fallback")
	if err != nil {
		t.Fatalf("RenderMarkdown failed: %v", err)
	}
	html := string(out)
	for _, want := range []string{
		"<!DOCTYPE html>",
		"<title>Hello World</title>",
		"prefers-color-scheme: dark",
		"noindex, nofollow, noarchive",
		"<table>",
		"<td>1</td>",
		"language-go",
		"id=\"hello-world\"",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("expected rendered HTML to contain %q", want)
		}
	}
}

func TestRenderMarkdownFallbackTitleSkipsCodeFence(t *testing.T) {
	src := []byte("```sh\n# not a heading\necho ok\n```\n\nplain text\n")
	out, err := RenderMarkdown(src, "my-note")
	if err != nil {
		t.Fatalf("RenderMarkdown failed: %v", err)
	}
	if !strings.Contains(string(out), "<title>my-note</title>") {
		t.Fatalf("expected fallback title, got: %s", string(out))
	}
}
