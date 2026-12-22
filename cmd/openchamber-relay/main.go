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
//   RELAY_HOOK_READ_TIMEOUT_SEC max seconds to read an inbound/host webhook body (default 10)
//   RELAY_SHARE_MAX_MB      relay-wide encrypted share disk cap in MiB (default 1024)
//   RELAY_SHARE_MAX_COUNT   relay-wide encrypted share count cap (default 1000)
//   RELAY_MAX_WS_FRAME_MB   maximum WebSocket frame size in MiB (default 4)
//   RELAY_MAX_CONNS         global concurrent WebSocket connection cap (default 4096)
//   RELAY_MAX_CONNS_PER_IP  per-IP concurrent WebSocket connection cap (default 64)
//   RELAY_MAX_ROOMS         global active room cap (default 10000)
//   RELAY_ALLOWED_ORIGINS   comma-separated allowed WebSocket Origin values (default empty = allow all)
//   RELAY_TRUST_PROXY       trust X-Real-IP / X-Forwarded-For for per-IP limits (default false)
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
	"github.com/xkrfer/openchamber-relay-go/internal/protocol"
	"github.com/xkrfer/openchamber-relay-go/internal/server"
	"github.com/xkrfer/openchamber-relay-go/internal/share"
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

func parseBoolEnv(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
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

	shareDefaults := share.DefaultStoreLimits()
	shareLimits := shareDefaults
	shareLimits.MaxBytes = int64(positiveFloat(os.Getenv("RELAY_SHARE_MAX_MB"), float64(shareDefaults.MaxBytes/(1024*1024))) * 1024 * 1024)
	shareLimits.MaxShares = int(positiveFloat(os.Getenv("RELAY_SHARE_MAX_COUNT"), float64(shareDefaults.MaxShares)))

	hookReadTimeout := time.Duration(positiveFloat(os.Getenv("RELAY_HOOK_READ_TIMEOUT_SEC"), hooks.DefaultReadTimeout.Seconds()) * float64(time.Second))
	maxWSFrameBytes := int64(positiveFloat(os.Getenv("RELAY_MAX_WS_FRAME_MB"), float64(protocol.DefaultMaxWSFrameBytes/(1024*1024))) * 1024 * 1024)
	maxConnsGlobal := int(positiveFloat(os.Getenv("RELAY_MAX_CONNS"), float64(protocol.DefaultMaxConnsGlobal)))
	maxConnsPerIP := int(positiveFloat(os.Getenv("RELAY_MAX_CONNS_PER_IP"), float64(protocol.DefaultMaxConnsPerIP)))
	maxRooms := int(positiveFloat(os.Getenv("RELAY_MAX_ROOMS"), float64(protocol.DefaultMaxRooms)))
	allowedOrigins := splitCSV(os.Getenv("RELAY_ALLOWED_ORIGINS"))
	trustProxy := parseBoolEnv(os.Getenv("RELAY_TRUST_PROXY"))

	relaySrv, err := server.New(server.Config{
		UsageDBPath:     usageDB,
		ShareDir:        shareDir,
		ShareOrigin:     shareOrigin,
		ShareLimits:     shareLimits,
		HookDir:         hookDir,
		HooksDisabled:   hooksDisabled,
		HookLimits:      hookLimits,
		HookReadTimeout: hookReadTimeout,
		MaxWSFrameBytes: maxWSFrameBytes,
		MaxConnsGlobal:  maxConnsGlobal,
		MaxConnsPerIP:   maxConnsPerIP,
		MaxRooms:        maxRooms,
		AllowedOrigins:  allowedOrigins,
		TrustProxy:      trustProxy,
	})
	if err != nil {
		log.Fatalf("[relay] startup failed: %v", err)
	}

	addr := net.JoinHostPort(host, port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           relaySrv,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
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
