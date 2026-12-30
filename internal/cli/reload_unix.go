//go:build !windows

package cli

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/mrasong/temo/internal/protocol"
	"github.com/mrasong/temo/internal/server"
)

func startReloadLoop(ctx context.Context, configPath string, overrides server.ConfigOverrides, handler *server.Server, logger *slog.Logger) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				reloaded, err := server.LoadConfig(configPath, overrides)
				if err != nil {
					logger.Error("reload server config failed; keeping previous keyring", "err", err)
					continue
				}
				newKR, err := protocol.NewKeyRing(reloaded.PKs, reloaded.Admins...)
				if err != nil {
					logger.Error("reload public keys failed; keeping previous keyring", "err", err)
					continue
				}
				handler.SetKeyRing(newKR)
				logger.Info("reloaded public keys", "keys", newKR.Len(), "admins", len(reloaded.Admins))
			}
		}
	}()
}
