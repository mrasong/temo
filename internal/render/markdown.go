package render

import (
	"bytes"
	_ "embed"
	"fmt"
	"html"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	gmhtml "github.com/yuin/goldmark/renderer/html"
)

//go:embed style.css
var styleCSS string

var mdEngine = goldmark.New(
	goldmark.WithExtensions(
		extension.GFM,
		extension.Footnote,
	),
	goldmark.WithParserOptions(
		parser.WithAutoHeadingID(),
	),
	goldmark.WithRendererOptions(
		gmhtml.WithUnsafe(),
	),
)

// RenderMarkdown converts Markdown source into a standalone, self-contained HTML page
// with embedded light/dark CSS and zero external network dependencies.
func RenderMarkdown(src []byte, fallbackTitle string) ([]byte, error) {
	var body bytes.Buffer
	if err := mdEngine.Convert(src, &body); err != nil {
		return nil, fmt.Errorf("render markdown: %w", err)
	}

	title := extractTitle(src, fallbackTitle)
	var out bytes.Buffer
	out.Grow(body.Len() + len(styleCSS) + 512)
	fmt.Fprintf(&out, `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive">
<title>%s</title>
<style>
%s
</style>
</head>
<body>
<main>
%s
</main>
</body>
</html>
`, html.EscapeString(title), styleCSS, body.String())
	return out.Bytes(), nil
}

func extractTitle(src []byte, fallback string) string {
	lines := strings.Split(string(src), "\n")
	inFence := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(line, "# ") {
			t := strings.TrimSpace(strings.TrimPrefix(line, "# "))
			if t != "" {
				return t
			}
		}
	}
	if t := strings.TrimSpace(fallback); t != "" {
		return t
	}
	return "temo"
}
