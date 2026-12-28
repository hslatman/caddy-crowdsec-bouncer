package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest"
	"go.uber.org/zap/zaptest/observer"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/metrics"
)

func Test_appsec_ping(t *testing.T) {
	logger := zaptest.NewLogger(t)

	respondWith := func(statusCode int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// the request to check is described as for checkRequest
			assert.Equal(t, "test-apikey", r.Header.Get("X-Crowdsec-Appsec-Api-Key"))
			assert.Equal(t, "127.0.0.1", r.Header.Get("X-Crowdsec-Appsec-Ip"))
			assert.Equal(t, "/", r.Header.Get("X-Crowdsec-Appsec-Uri"))
			assert.Equal(t, http.MethodGet, r.Header.Get("X-Crowdsec-Appsec-Verb"))

			w.WriteHeader(statusCode)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}

	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	tests := []struct {
		name        string
		apiURL      string
		expectedErr string // empty when the AppSec component can be used
	}{
		{"disabled", "", ""},
		{"allowed", respondWith(http.StatusOK, `{"action":"allow","http_status":200}`), ""},
		{"blocked", respondWith(http.StatusForbidden, `{"action":"ban","http_status":403}`), ""},
		{"custom passed code without body", respondWith(http.StatusNoContent, ""), ""},
		{"custom blocked code", respondWith(http.StatusTeapot, `{"action":"ban","http_status":403}`), ""},
		{"unreachable", unreachable.URL, "appsec component unavailable"},
		{"invalid URL", "http://[::1", "invalid appsec component URL"},
		{"not authenticated", respondWith(http.StatusUnauthorized, ""), "appsec component not authenticated: 401 Unauthorized"},
		{"wrong path", respondWith(http.StatusNotFound, "404 page not found\n"), "appsec component returned unexpected status: 404 Not Found"},
		{"internal error", respondWith(http.StatusInternalServerError, ""), "appsec component returned unexpected status: 500 Internal Server Error"},
		{"block with invalid response", respondWith(http.StatusForbidden, "not json"), "appsec component returned unexpected status: 403 Forbidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			provider, err := metrics.NewProvider(metrics.Config{CaddyMetricsRegistry: registry, Logger: logger})
			require.NoError(t, err)

			a := newAppSec(tt.apiURL, "test-apikey", 0, 2*time.Second, false, logger, provider)
			err = a.ping(t.Context())

			if tt.expectedErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.expectedErr)
			}

			// the probe isn't a request that's checked
			assert.Zero(t, counterValue(t, registry, "crowdsec_appsec_lapi_requests_total"), "AppSec calls")
			assert.Zero(t, counterValue(t, registry, "crowdsec_appsec_lapi_requests_failures_total"), "AppSec errors")
		})
	}
}

// newLiveCore creates a Core using the live bouncer with the given LAPI and
// AppSec URLs, logging to logger.
func newLiveCore(t *testing.T, apiURL, appSecURL string, shouldFailHard bool, logger *zap.Logger) *Core {
	t.Helper()

	b, err := New(Config{
		APIKey:           "test-apikey",
		APIURL:           apiURL,
		AppSecURL:        appSecURL,
		AppSecTimeout:    2 * time.Second,
		StreamingEnabled: false,
		TickerInterval:   10 * time.Second,
		LAPITimeout:      10 * time.Second,
		ShouldFailHard:   shouldFailHard,
		Logger:           logger,
	})
	require.NoError(t, err)

	return b
}

// countingServer responds with statusCode and body, and counts the requests
// it got.
func countingServer(t *testing.T, statusCode int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var count atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)

	return s, &count
}

func TestCore_startConnectivityProbe(t *testing.T) {
	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	t.Run("warns when they can't be used", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)
		appSec, _ := countingServer(t, http.StatusNotFound, "404 page not found\n")

		b := newLiveCore(t, unreachable.URL+"/", appSec.URL, false, zap.New(observed))
		require.NoError(t, b.Init())
		b.Run(t.Context())
		t.Cleanup(func() { _ = b.Shutdown() })

		// The probe runs in the background, and stops when the bouncer stops. The
		// CrowdSec client also logs the failed LAPI request, as an error.
		lapiWarning := "CrowdSec LAPI can't be reached; check api_url and api_key"
		appSecWarning := "AppSec component can't be used; check appsec_url and api_key"
		require.Eventually(t, func() bool {
			return logs.FilterMessage(lapiWarning).Len() == 1 && logs.FilterMessage(appSecWarning).Len() == 1
		}, 5*time.Second, 10*time.Millisecond)

		lapiLogs := logs.FilterMessage(lapiWarning).All()
		if assert.Len(t, lapiLogs, 1) {
			assert.Equal(t, unreachable.URL+"/", lapiLogs[0].ContextMap()["api_url"])
		}
		appSecLogs := logs.FilterMessage(appSecWarning).All()
		if assert.Len(t, appSecLogs, 1) {
			assert.Equal(t, appSec.URL, appSecLogs[0].ContextMap()["appsec_url"])
			assert.Contains(t, appSecLogs[0].ContextMap()["error"], "404 Not Found")
		}
	})

	t.Run("doesn't warn when they can be used", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)
		lapi, lapiCount := countingServer(t, http.StatusOK, "null")
		appSec, appSecCount := countingServer(t, http.StatusOK, `{"action":"allow","http_status":200}`)

		b := newLiveCore(t, lapi.URL+"/", appSec.URL, false, zap.New(observed))
		require.NoError(t, b.Init())
		b.Run(t.Context())

		require.Eventually(t, func() bool { return lapiCount.Load() == 1 && appSecCount.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, b.Shutdown()) // waits for the probe to finish

		assert.Zero(t, logs.Len(), "unexpected warnings: %v", logs.All())
	})

	// a failed LAPI request is fatal with hard fails, so it's not checked
	t.Run("with hard fails, only AppSec is checked", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)
		lapi, lapiCount := countingServer(t, http.StatusOK, "null")
		appSec, appSecCount := countingServer(t, http.StatusNotFound, "404 page not found\n")

		b := newLiveCore(t, lapi.URL+"/", appSec.URL, true, zap.New(observed))
		require.NoError(t, b.Init())
		b.Run(t.Context())
		t.Cleanup(func() { _ = b.Shutdown() })

		require.Eventually(t, func() bool { return logs.Len() == 1 }, 5*time.Second, 10*time.Millisecond)
		assert.Equal(t, int32(1), appSecCount.Load())
		assert.Len(t, logs.FilterMessage("AppSec component can't be used; check appsec_url and api_key").All(), 1)
		assert.Zero(t, lapiCount.Load(), "the probe must not check the LAPI with hard fails")
	})
}
