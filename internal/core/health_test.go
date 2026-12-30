package core

import (
	"errors"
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

	// the redirect isn't followed, so where it points doesn't matter
	redirecting := httptest.NewServer(http.RedirectHandler(respondWith(http.StatusOK, `{"action":"allow","http_status":200}`), http.StatusFound))
	t.Cleanup(redirecting.Close)

	tests := []struct {
		name        string
		apiURL      string
		expectedErr string // empty when the AppSec component can be used
		unreachable bool   // whether the failure may resolve by itself
	}{
		{"disabled", "", "", false},
		{"allowed", respondWith(http.StatusOK, `{"action":"allow","http_status":200}`), "", false},
		{"blocked", respondWith(http.StatusForbidden, `{"action":"ban","http_status":403}`), "", false},
		{"custom passed code without body", respondWith(http.StatusNoContent, ""), "", false},
		{"custom passed code with decision", respondWith(http.StatusAccepted, `{"action":"allow","http_status":200}`), "", false},
		{"not appsec, page", respondWith(http.StatusOK, "<html>Welcome</html>"), "appsec component responded without a decision: 200 OK", false},
		{"not appsec, json", respondWith(http.StatusOK, `{"status":"ok"}`), "appsec component responded without a decision: 200 OK", false},
		{"not appsec, empty", respondWith(http.StatusOK, ""), "appsec component responded without a decision: 200 OK", false},
		{"custom blocked code", respondWith(http.StatusTeapot, `{"action":"ban","http_status":403}`), "", false},
		{"unreachable", unreachable.URL, "appsec component unavailable", true},
		{"rate limited", respondWith(http.StatusTooManyRequests, ""), "appsec component temporarily unavailable: 429 Too Many Requests", true},
		{"proxy bad gateway", respondWith(http.StatusBadGateway, ""), "appsec component temporarily unavailable: 502 Bad Gateway", true},
		{"proxy unavailable", respondWith(http.StatusServiceUnavailable, ""), "appsec component temporarily unavailable: 503 Service Unavailable", true},
		{"proxy timeout", respondWith(http.StatusGatewayTimeout, ""), "appsec component temporarily unavailable: 504 Gateway Timeout", true},
		{"invalid URL", "http://[::1", "invalid appsec component URL", false},
		{"not authenticated", respondWith(http.StatusUnauthorized, ""), "appsec component not authenticated: 401 Unauthorized; the api_key is wrong, or the AppSec component can't reach the CrowdSec LAPI to check it", false},
		{"wrong path", respondWith(http.StatusNotFound, "404 page not found\n"), "appsec component returned unexpected status: 404 Not Found", false},
		{"redirect", redirecting.URL, "appsec component returned unexpected status: 302 Found", false},
		{"internal error", respondWith(http.StatusInternalServerError, ""), "appsec component returned unexpected status: 500 Internal Server Error", false},
		{"block with invalid response", respondWith(http.StatusForbidden, "not json"), "appsec component returned unexpected status: 403 Forbidden", false},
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
				assert.Equal(t, tt.unreachable, errors.As(err, new(unreachableError)), "whether the failure may resolve by itself")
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
	return newTestCore(t, apiURL, appSecURL, false, shouldFailHard, logger)
}

// newTestCore creates a Core with the given LAPI and AppSec URLs, logging to
// logger. With an AppSec URL, an AppSec handler uses it.
func newTestCore(t *testing.T, apiURL, appSecURL string, streaming, shouldFailHard bool, logger *zap.Logger) *Core {
	t.Helper()

	b, err := New(Config{
		APIKey:           "test-apikey",
		APIURL:           apiURL,
		AppSecURL:        appSecURL,
		AppSecTimeout:    2 * time.Second,
		StreamingEnabled: streaming,
		TickerInterval:   10 * time.Second,
		LAPITimeout:      10 * time.Second,
		ShouldFailHard:   shouldFailHard,
		Logger:           logger,
	})
	require.NoError(t, err)

	if appSecURL != "" {
		b.MarkAppSecHandlerUsed()
	}

	return b
}

// respondWithStatus returns the URL of a server that responds to anything
// with statusCode and no body.
func respondWithStatus(t *testing.T, statusCode int) string {
	t.Helper()

	s, _ := countingServer(t, statusCode, "")
	return s.URL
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

	lapiUnreachable := "CrowdSec LAPI can't be reached; it may still be starting, or api_url is wrong"
	lapiMisconfigured := "CrowdSec LAPI can't be used; check api_url and api_key"
	appSecUnreachable := "AppSec component can't be reached; it may still be starting, or appsec_url is wrong"
	appSecMisconfigured := "AppSec component can't be used; check appsec_url and api_key"

	tests := []struct {
		name          string
		lapiURL       string
		appSecURL     string
		lapiMessage   string
		lapiLevel     zapcore.Level
		appSecMessage string
		appSecLevel   zapcore.Level
	}{
		{
			// such as when they're still starting
			name:          "unreachable",
			lapiURL:       unreachable.URL + "/",
			appSecURL:     unreachable.URL,
			lapiMessage:   lapiUnreachable,
			lapiLevel:     zapcore.WarnLevel,
			appSecMessage: appSecUnreachable,
			appSecLevel:   zapcore.WarnLevel,
		},
		{
			name:          "temporarily unavailable",
			lapiURL:       respondWithStatus(t, http.StatusServiceUnavailable) + "/",
			appSecURL:     respondWithStatus(t, http.StatusBadGateway),
			lapiMessage:   lapiUnreachable,
			lapiLevel:     zapcore.WarnLevel,
			appSecMessage: appSecUnreachable,
			appSecLevel:   zapcore.WarnLevel,
		},
		{
			name:          "rate limited",
			lapiURL:       respondWithStatus(t, http.StatusTooManyRequests) + "/",
			appSecURL:     respondWithStatus(t, http.StatusTooManyRequests),
			lapiMessage:   lapiUnreachable,
			lapiLevel:     zapcore.WarnLevel,
			appSecMessage: appSecUnreachable,
			appSecLevel:   zapcore.WarnLevel,
		},
		{
			// a wrong API key, and a wrong path in appsec_url
			name:          "misconfigured",
			lapiURL:       respondWithStatus(t, http.StatusForbidden) + "/",
			appSecURL:     respondWithStatus(t, http.StatusNotFound),
			lapiMessage:   lapiMisconfigured,
			lapiLevel:     zapcore.ErrorLevel,
			appSecMessage: appSecMisconfigured,
			appSecLevel:   zapcore.ErrorLevel,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			observed, logs := observer.New(zapcore.WarnLevel)

			b := newLiveCore(t, tt.lapiURL, tt.appSecURL, false, zap.New(observed))
			require.NoError(t, b.Init())
			b.Run(t.Context())
			t.Cleanup(func() { _ = b.Shutdown() })

			// The probe runs in the background, and stops when the bouncer stops.
			// The CrowdSec client also logs a failed LAPI request, as an error.
			require.Eventually(t, func() bool {
				return logs.FilterMessage(tt.lapiMessage).Len() == 1 && logs.FilterMessage(tt.appSecMessage).Len() == 1
			}, 5*time.Second, 10*time.Millisecond)

			lapiLog := logs.FilterMessage(tt.lapiMessage).All()[0]
			assert.Equal(t, tt.lapiLevel, lapiLog.Level)
			assert.Equal(t, tt.lapiURL, lapiLog.ContextMap()["api_url"])

			appSecLog := logs.FilterMessage(tt.appSecMessage).All()[0]
			assert.Equal(t, tt.appSecLevel, appSecLog.Level)
			assert.Equal(t, tt.appSecURL, appSecLog.ContextMap()["appsec_url"])
		})
	}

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

	t.Run("without an AppSec handler, AppSec isn't checked", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)
		lapi, lapiCount := countingServer(t, http.StatusOK, "null")
		appSec, appSecCount := countingServer(t, http.StatusNotFound, "404 page not found\n")

		b, err := New(Config{
			APIKey:         "test-apikey",
			APIURL:         lapi.URL + "/",
			AppSecURL:      appSec.URL,
			AppSecTimeout:  2 * time.Second,
			TickerInterval: 10 * time.Second,
			LAPITimeout:    10 * time.Second,
			Logger:         zap.New(observed),
		})
		require.NoError(t, err)

		require.NoError(t, b.Init())
		b.Run(t.Context())

		// the LAPI is still checked; once it is, the probe is done
		require.Eventually(t, func() bool { return lapiCount.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, b.Shutdown()) // waits for the probe to finish

		assert.Zero(t, appSecCount.Load(), "AppSec must not be checked without a handler that uses it")
		unused := logs.FilterMessage("appsec_url is set, but no route uses the appsec handler").All()
		if assert.Len(t, unused, 1) {
			assert.Equal(t, zapcore.WarnLevel, unused[0].Level)
			assert.Equal(t, appSec.URL, unused[0].ContextMap()["appsec_url"])
		}
		assert.Equal(t, 1, logs.Len(), "unexpected logs: %v", logs.All())
	})

	// such as when appsec_url is a placeholder for an environment variable that
	// isn't set; with fail open disabled, the crowdsec app rejects the config
	// before the Core starts
	t.Run("with an AppSec handler, but without appsec_url, there's a warning", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)
		lapi, lapiCount := countingServer(t, http.StatusOK, "null")

		b := newLiveCore(t, lapi.URL+"/", "", false, zap.New(observed))
		b.MarkAppSecHandlerUsed()
		require.NoError(t, b.Init())
		b.Run(t.Context())

		// once the LAPI is checked, the probe is done
		require.Eventually(t, func() bool { return lapiCount.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, b.Shutdown()) // waits for the probe to finish

		unset := logs.FilterMessage("a route uses the appsec handler, but appsec_url is empty; requests aren't inspected by AppSec").All()
		if assert.Len(t, unset, 1) {
			assert.Equal(t, zapcore.WarnLevel, unset[0].Level)
		}
		assert.Equal(t, 1, logs.Len(), "unexpected logs: %v", logs.All())
	})

	t.Run("with an AppSec handler, there's no warning about it", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)
		lapi, _ := countingServer(t, http.StatusOK, "null")
		appSec, appSecCount := countingServer(t, http.StatusOK, `{"action":"allow","http_status":200}`)

		b := newLiveCore(t, lapi.URL+"/", appSec.URL, false, zap.New(observed))
		require.NoError(t, b.Init())
		b.Run(t.Context())

		require.Eventually(t, func() bool { return appSecCount.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, b.Shutdown())

		assert.Zero(t, logs.Len(), "unexpected logs: %v", logs.All())
	})

	// the initial decision pull checks the LAPI in streaming mode
	t.Run("in streaming mode, only AppSec is checked", func(t *testing.T) {
		observed, logs := observer.New(zapcore.WarnLevel)

		var pings atomic.Int32
		lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("ip") == "127.0.0.255" {
				pings.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"new":[],"deleted":[]}`)
		}))
		t.Cleanup(lapi.Close)
		appSec, appSecCount := countingServer(t, http.StatusNotFound, "404 page not found\n")

		b := newTestCore(t, lapi.URL+"/", appSec.URL, true, false, zap.New(observed))
		require.NoError(t, b.Init())
		b.Run(t.Context())
		t.Cleanup(func() { _ = b.Shutdown() })

		require.Eventually(t, func() bool { return logs.FilterMessage(appSecMisconfigured).Len() == 1 }, 5*time.Second, 10*time.Millisecond)
		assert.Equal(t, int32(1), appSecCount.Load())
		assert.Zero(t, pings.Load(), "the probe must not check the LAPI in streaming mode")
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
		assert.Len(t, logs.FilterMessage(appSecMisconfigured).All(), 1)
		assert.Zero(t, lapiCount.Load(), "the probe must not check the LAPI with hard fails")
	})
}
