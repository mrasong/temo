//go:build windows

package cli

import (
	"context"
	"log/slog"

	"github.com/mrasong/temo/internal/server"
)

func startReloadLoop(_ context.Context, _ string, _ server.ConfigOverrides, _ *server.Server, _ *slog.Logger) {
	// SIGHUP is not supported on Windows.
}
