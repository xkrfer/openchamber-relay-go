// OpenChamber private relay — standalone Go server.
//
// Configuration (environment variables):
//   PORT                    listen port (default 8788)
//   HOST                    bind address (default 0.0.0.0)
//   RELAY_USAGE_DB          path to a SQLite file to enable usage accounting (optional)
//   RELAY_SHARE_DIR         directory for encrypted shares (default: shares/ next to
//                           RELAY_USAGE_DB, else ./data/shares)
//   SHARE_ORIGIN            public origin for share links (optional; default: request origin)
//   RELAY_HOOK_DIR          directory for the webhook mailbox (default: hooks/ next to
//                           RELAY_USAGE_DB, else ./data/hooks)
//   RELAY_HOOKS             set to "off" to turn the webhook mailbox off (/h answers 404)
//   RELAY_HOOK_MAX_MB       relay-wide mailbox disk cap in MiB (default 1024)
//   RELAY_HOOK_MAX_EVENTS   relay-wide waiting event cap (default 20000)
//   RELAY_HOOK_MAX_MAILBOXES relay-wide mailbox cap (default 10000)
//   RELAY_HOOK_IDLE_DAYS    days without a sync before a host's registration is dropped (default 30)
package main

import (
	"context"
	"errors"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xkrfer/openchamber-relay-go/internal/hooks"
	"github.com/xkrfer/openchamber-relay-go/internal/server"
)

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func positiveFloat(raw string, fallback float64) float64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return fallback
	}
	return v
}

func resolveDir(override, usageDB, sub string) string {
	var raw string
	switch {
	case override != "":
		raw = override
	case usageDB != "":
		raw = filepath.Join(filepath.Dir(usageDB), sub)
	default:
		raw = filepath.Join("data", sub)
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return raw
	}
	return abs
}

func main() {
	log.SetFlags(0)

	port := envOr("PORT", "8788")
	host := envOr("HOST", "0.0.0.0")
	usageDB := os.Getenv("RELAY_USAGE_DB")
	shareDir := resolveDir(os.Getenv("RELAY_SHARE_DIR"), usageDB, "shares")
	shareOrigin := os.Getenv("SHARE_ORIGIN")
	hookDir := resolveDir(os.Getenv("RELAY_HOOK_DIR"), usageDB, "hooks")
	hooksDisabled := hooks.IsHooksDisabled(os.Getenv("RELAY_HOOKS"))

	defaults := hooks.DefaultStoreLimits()
	hookLimits := defaults
	hookLimits.MaxBytes = int64(positiveFloat(os.Getenv("RELAY_HOOK_MAX_MB"), float64(defaults.MaxBytes/(1024*1024))) * 1024 * 1024)
	hookLimits.MaxEvents = int(positiveFloat(os.Getenv("RELAY_HOOK_MAX_EVENTS"), float64(defaults.MaxEvents)))
	hookLimits.MaxMailboxes = int(positiveFloat(os.Getenv("RELAY_HOOK_MAX_MAILBOXES"), float64(defaults.MaxMailboxes)))
	hookLimits.IdleDuration = hooks.HookIdleDuration(os.Getenv("RELAY_HOOK_IDLE_DAYS"))

	relaySrv, err := server.New(server.Config{
		UsageDBPath:   usageDB,
		ShareDir:      shareDir,
		ShareOrigin:   shareOrigin,
		HookDir:       hookDir,
		HooksDisabled: hooksDisabled,
		HookLimits:    hookLimits,
	})
	if err != nil {
		log.Fatalf("[relay] startup failed: %v", err)
	}

	addr := net.JoinHostPort(host, port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           relaySrv,
		ReadHeaderTimeout: 15 * time.Second,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		relaySrv.Close()
		log.Fatalf("[relay] listen %s failed: %v", addr, err)
	}

	log.Printf("[relay] listening on http://%s (ws endpoint: /ws)", addr)
	if relaySrv.UsageEnabled() {
		log.Printf("[relay] usage accounting enabled (%s)", usageDB)
	} else {
		log.Printf("[relay] usage accounting disabled (set RELAY_USAGE_DB to enable)")
	}
	if relaySrv.SharesEnabled() {
		log.Printf("[relay] encrypted shares stored in %s", shareDir)
	}
	if relaySrv.HooksEnabled() {
		log.Printf("[relay] webhook mailbox stored in %s", hookDir)
	} else if hooksDisabled {
		log.Printf("[relay] webhook mailbox off (RELAY_HOOKS)")
	} else {
		log.Printf("[relay] webhook mailbox off")
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case sig := <-sigCh:
		log.Printf("[relay] shutting down (%s)", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
		relaySrv.Close()
	case err := <-errCh:
		relaySrv.Close()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[relay] server error: %v", err)
		}
	}
}
