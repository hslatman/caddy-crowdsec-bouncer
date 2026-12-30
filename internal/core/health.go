package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/bouncer"
)

// startupProbeTimeout bounds each of the connectivity checks at startup.
const startupProbeTimeout = 5 * time.Second

// Healthy reports whether the [Core]'s current state is considered
// healthy.
func (b *Core) Healthy(ctx context.Context) (bool, error) {
	return b.Ping(ctx) // TODO: more checks? Make this _not_ depend on (new) external calls?
}

// Ping "pings" the CrowdSec LAPI to verify a successful connection can be
// made. It looks up the broadcast IP for the localhost IP address range, which
// realistically should never be blocked. A successful response thus indicates
// that a connection could be made.
func (b *Core) Ping(ctx context.Context) (bool, error) {
	if _, err := b.liveBouncer.Get(ctx, "127.0.0.255", "ping"); err != nil {
		return false, fmt.Errorf("failed reaching CrowdSec LAPI: %w", err) // TODO: distinguish specific types of errors
	}

	return true, nil
}

// unreachableError marks a failed connectivity check that may resolve by
// itself, as opposed to a misconfiguration: the component didn't respond, such
// as when it's still starting, or responded that it's temporarily unavailable.
type unreachableError struct {
	err error
}

func (e unreachableError) Error() string {
	return e.err.Error()
}

func (e unreachableError) Unwrap() error {
	return e.err
}

// isTemporarilyUnavailable reports whether statusCode means that a component,
// or a proxy in front of it, is temporarily unavailable: it's rate limited
// (429), or can't be reached or is down (502, 503, 504).
func isTemporarilyUnavailable(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// pingLAPIAtStartup checks whether the CrowdSec LAPI can be used. A failure
// that may resolve by itself is an [unreachableError]: no response, or a 429,
// 502, 503 or 504. Any other response, such as a 403 for a wrong API key,
// means it's misconfigured.
func (b *Core) pingLAPIAtStartup(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, startupProbeTimeout)
	defer cancel()

	_, err := b.Ping(ctx)
	if err == nil {
		return nil
	}

	var statusErr *bouncer.StatusError
	if errors.As(err, &statusErr) && !isTemporarilyUnavailable(statusErr.StatusCode) {
		return err
	}

	return unreachableError{err}
}

// logProbeFailure logs a failed connectivity check of component, configured
// with setting. A misconfiguration is an error, as with fail closed every
// request fails until it's fixed. A failure that may resolve by itself is a
// warning: the component may still be starting, as with Docker Compose or
// Kubernetes, when Caddy starts first. That can also be a wrong host or port,
// which can't be told apart from a component that isn't up yet.
func (b *Core) logProbeFailure(component, setting string, err error, field zap.Field) {
	if errors.As(err, new(unreachableError)) {
		b.logger.Warn(fmt.Sprintf("%s can't be reached; it may still be starting, or %s is wrong", component, setting), zap.Error(err), field)
		return
	}

	b.logger.Error(fmt.Sprintf("%s can't be used; check %s and api_key", component, setting), zap.Error(err), field)
}

// startConnectivityProbe checks in the background whether the CrowdSec LAPI
// and, when enabled, the AppSec component can be used, so that a wrong
// api_url, appsec_url or api_key shows up at startup instead of on each
// request. It logs when they can't be used (see [Core.logProbeFailure]),
// doesn't delay startup, and stops when ctx is canceled.
//
// The LAPI is only checked in live mode without hard fails. In streaming mode,
// the initial decision pull already checks it: it logs and retries, or exits
// with hard fails. In live mode with hard fails, a failed check would exit
// Caddy through the logrus hook (see logging.go), as a failed lookup does; that
// is left to the hard fails redesign. The AppSec component is only checked when
// an AppSec handler uses it; otherwise [Core.Init] already warned that none
// does. It never fails startup: appsec_fail_open governs what happens when it
// can't be used.
func (b *Core) startConnectivityProbe(ctx context.Context) {
	b.wg.Go(func() {
		if !b.useStreamingBouncer && !b.shouldFailHard {
			if err := b.pingLAPIAtStartup(ctx); err != nil && ctx.Err() == nil {
				b.logProbeFailure("CrowdSec LAPI", "api_url", err, zap.String("api_url", b.apiURL))
			}
		}

		if !b.appSecHandlerUsed.Load() {
			return
		}

		appSecCtx, cancel := context.WithTimeout(ctx, startupProbeTimeout)
		defer cancel()
		if err := b.appsec.ping(appSecCtx); err != nil && ctx.Err() == nil {
			b.logProbeFailure("AppSec component", "appsec_url", err, zap.String("appsec_url", b.appsec.apiURL))
		}
	})
}
