package bouncer

import (
	"context"
	"time"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/metrics"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

type LiveBouncer struct {
	apiClient       *apiclient.ApiClient
	metricsProvider *metrics.Provider
	timeout         time.Duration
}

// StatusError is returned by [LiveBouncer.Get] when the LAPI responded, but
// not with decisions, such as with a 403 for a wrong API key. It keeps the
// status, which the error of the CrowdSec client doesn't carry.
type StatusError struct {
	StatusCode int
	Err        error
}

func (e *StatusError) Error() string {
	return e.Err.Error()
}

func (e *StatusError) Unwrap() error {
	return e.Err
}

func NewLiveBouncer(a *apiclient.ApiClient, m *metrics.Provider, timeout time.Duration) *LiveBouncer {
	return &LiveBouncer{
		apiClient:       a,
		metricsProvider: m,
		timeout:         timeout,
	}
}

func (b *LiveBouncer) Get(ctx context.Context, value, method string) (*models.GetDecisionsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	filter := apiclient.DecisionsListOpts{
		IPEquals: value,
	}

	var mode string
	switch method {
	case "ping":
		mode = modePing
	case "check":
		mode = modeCheck
	default:
		mode = modeLive
	}

	b.metricsProvider.IncrementTotalBouncerCalls(mode)
	decision, resp, err := b.apiClient.Decisions.List(ctx, filter)
	if err != nil {
		b.metricsProvider.IncrementTotalBouncerErrors(mode)
		if resp != nil && resp.Response != nil {
			_ = resp.Response.Body.Close()
			return &models.GetDecisionsResponse{}, &StatusError{StatusCode: resp.Response.StatusCode, Err: err}
		}
		return &models.GetDecisionsResponse{}, err
	}

	if resp != nil && resp.Response != nil {
		_ = resp.Response.Body.Close()
	}

	return decision, nil
}
