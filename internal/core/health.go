package core

import (
	"context"
	"fmt"
	"time"

	"go.uber.org/zap"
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

// startConnectivityProbe checks in the background whether the CrowdSec LAPI
// and, when enabled, the AppSec component can be used, so that a wrong
// api_url, appsec_url or api_key shows up at startup instead of on each
// request. It logs a warning when they can't be used, doesn't delay startup,
// and stops when ctx is canceled.
//
// With hard fails enabled, the LAPI isn't checked: the CrowdSec client logs a
// failed request, which the logrus hook turns into a fatal error that exits
// Caddy, also on a config reload. Hard fails keep their existing behavior
// instead. The AppSec component never fails startup: appsec_fail_open governs
// what happens when it can't be used.
func (b *Core) startConnectivityProbe(ctx context.Context) {
	b.wg.Go(func() {
		if !b.shouldFailHard {
			lapiCtx, cancel := context.WithTimeout(ctx, startupProbeTimeout)
			_, err := b.Ping(lapiCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				b.logger.Warn("CrowdSec LAPI can't be reached; check api_url and api_key", zap.Error(err), zap.String("api_url", b.apiURL))
			}
		}

		appSecCtx, cancel := context.WithTimeout(ctx, startupProbeTimeout)
		defer cancel()
		if err := b.appsec.ping(appSecCtx); err != nil && ctx.Err() == nil {
			b.logger.Warn("AppSec component can't be used; check appsec_url and api_key", zap.Error(err), zap.String("appsec_url", b.appsec.apiURL))
		}
	})
}
