package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/httputils"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/metrics"
)

func newCaddyVarsContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, caddyhttp.VarsCtxKey, map[string]any{})
}

func Test_appsec_checkRequest(t *testing.T) {
	logger := zaptest.NewLogger(t)
	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)
	noIPCtx := newCaddyVarsContext(t.Context())

	noIPRequest := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/path", http.NoBody)
	noIPRequest.Header.Set("User-Agent", "test-appsec")

	okGetRequest := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/path", http.NoBody)
	okGetRequest.Header.Set("User-Agent", "test-appsec")

	okPostRequest := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/path", bytes.NewBufferString("body"))
	okPostRequest.Header.Set("User-Agent", "test-appsec")

	okPostLimitRequest := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/path", bytes.NewBufferString("body"))
	okPostLimitRequest.Header.Set("User-Agent", "test-appsec")

	appSecTimeout := 2 * time.Second

	// TODO: add assertions for responses and how they're handled
	type fields struct {
		maxBodySize int
		failOpen    bool
	}
	type args struct {
		ctx context.Context
		r   *http.Request
	}
	tests := []struct {
		name                 string
		fields               fields
		args                 args
		expectedMethod       string
		expectedAppSecBody   []byte
		expectedUpstreamBody []byte
		wantErr              bool
		serverDown           bool
	}{
		{
			name: "ok get",
			args: args{
				ctx: ctx,
				r:   okGetRequest,
			},
			expectedMethod:       "GET",
			expectedUpstreamBody: []byte{},
		},
		{
			name: "ok post",
			fields: fields{
				maxBodySize: 10485760, // default max body size of 1MB
			},
			args: args{
				ctx: ctx,
				r:   okPostRequest,
			},
			expectedMethod:       "POST",
			expectedAppSecBody:   []byte("body"),
			expectedUpstreamBody: []byte("body"),
		},
		{
			name: "ok post limit",
			fields: fields{
				maxBodySize: 1,
			},
			args: args{
				ctx: ctx,
				r:   okPostLimitRequest,
			},
			expectedMethod:       "POST",
			expectedAppSecBody:   []byte("b"),
			expectedUpstreamBody: []byte("body"),
		},
		{
			name: "fail ip",
			args: args{
				ctx: noIPCtx,
				r:   noIPRequest,
			},
			wantErr: true,
		},
		{
			name: "fail open on connection error",
			fields: fields{
				failOpen: true,
			},
			args: args{
				ctx: ctx,
				r:   okGetRequest,
			},
			serverDown:           true,
			expectedUpstreamBody: []byte{},
		},
		{
			name: "fail hard on connection error",
			args: args{
				ctx: ctx,
				r:   okGetRequest,
			},
			serverDown: true,
			wantErr:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.NewServeMux()
			h.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				defer func() { _, _ = io.WriteString(w, `{"action":"allow","http_status":200}`) }()

				assert.Equal(t, "caddy-cs-bouncer", r.Header.Get("User-Agent"))
				assert.Equal(t, "test-appsec", r.Header.Get("X-Crowdsec-Appsec-User-Agent"))
				assert.Equal(t, "10.0.0.10", r.Header.Get("X-Crowdsec-Appsec-Ip"))
				assert.Equal(t, "/path", r.Header.Get("X-Crowdsec-Appsec-Uri"))
				assert.Equal(t, "example.com", r.Header.Get("X-Crowdsec-Appsec-Host"))
				assert.Equal(t, tt.expectedMethod, r.Header.Get("X-Crowdsec-Appsec-Verb"))
				assert.Equal(t, "test-apikey", r.Header.Get("X-Crowdsec-Appsec-Api-Key"))

				if r.Method == http.MethodPost {
					b, err := io.ReadAll(r.Body)
					require.NoError(t, err)
					assert.Equal(t, tt.expectedAppSecBody, b)
					assert.Equal(t, len(tt.expectedAppSecBody), int(r.ContentLength))
				}
			})

			s := httptest.NewServer(h)
			if tt.serverDown {
				s.Close()
			} else {
				t.Cleanup(s.Close)
			}

			m := &metrics.Provider{}
			a := newAppSec(s.URL, "test-apikey", tt.fields.maxBodySize, appSecTimeout, tt.fields.failOpen, logger, m)
			err := a.checkRequest(tt.args.ctx, tt.args.r)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)

			body, readErr := io.ReadAll(tt.args.r.Body)
			require.NoError(t, readErr)
			assert.Equal(t, tt.expectedUpstreamBody, body)
		})
	}
}

// Test_appsec_checkRequest_stripsHopByHopHeaders is the regression guard for
// 9e35b21: connection-specific headers must not be forwarded to the AppSec
// component.
//
// This is asserted here rather than end to end because the symptom only appears
// when the AppSec endpoint speaks HTTP/2, which rejects such headers outright.
// A test container is reached over plain HTTP/1.1, where forwarding them is
// harmless, so an end-to-end test passes with or without the fix. Inspecting the
// forwarded headers directly makes the check independent of the transport.
func Test_appsec_checkRequest_stripsHopByHopHeaders(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/path", http.NoBody)
	r.Header.Set("User-Agent", "test-appsec")

	// a WebSocket handshake, plus a token named by Connection that is itself
	// hop-by-hop by virtue of being listed there
	r.Header.Set("Connection", "Upgrade, X-Custom-Hop")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Keep-Alive", "timeout=5")
	r.Header.Set("Proxy-Connection", "keep-alive")
	r.Header.Set("X-Custom-Hop", "should-be-dropped")

	// an ordinary header, which must still be forwarded
	r.Header.Set("X-Keep-Me", "kept")

	var received http.Header
	h := http.NewServeMux()
	h.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		received = req.Header.Clone()
		_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
	})

	s := httptest.NewServer(h)
	t.Cleanup(s.Close)

	a := newAppSec(s.URL, "test-apikey", 0, 2*time.Second, false, logger, &metrics.Provider{})
	require.NoError(t, a.checkRequest(ctx, r))
	require.NotNil(t, received, "the appsec component was never called")

	for _, header := range []string{"Upgrade", "Keep-Alive", "Proxy-Connection", "X-Custom-Hop"} {
		assert.Emptyf(t, received.Get(header), "%s must not be forwarded to the appsec component", header)
	}

	assert.Equal(t, "kept", received.Get("X-Keep-Me"), "ordinary headers must still be forwarded")
	assert.Equal(t, "test-appsec", received.Get("X-Crowdsec-Appsec-User-Agent"))
}

// CrowdSec (1.8.3+) blocks requests for which X-Crowdsec-Appsec-Uri contains a
// scheme, so absolute-form request targets must be forwarded in origin-form.
func Test_appsec_checkRequest_forwardsOriginFormURI(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	tests := []struct {
		name   string
		target string
		want   string
	}{
		{"origin-form", "/path", "/path"},
		{"origin-form with query", "/path?a=1&b=2", "/path?a=1&b=2"},
		{"origin-form with escaped path", "/a%2Fb/%2e%2e", "/a%2Fb/%2e%2e"},
		{"absolute-form without path", "http://www.example.com", "/"},
		{"absolute-form with path", "http://www.example.com/app/rest/rpc2", "/app/rest/rpc2"},
		{"absolute-form with query", "https://www.example.com/path?a=1", "/path?a=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.target, http.NoBody)
			r.Header.Set("User-Agent", "test-appsec")

			var received string
			h := http.NewServeMux()
			h.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
				received = req.Header.Get("X-Crowdsec-Appsec-Uri")
				_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
			})

			s := httptest.NewServer(h)
			t.Cleanup(s.Close)

			a := newAppSec(s.URL, "test-apikey", 0, 2*time.Second, false, logger, &metrics.Provider{})
			require.NoError(t, a.checkRequest(ctx, r))

			assert.Equal(t, tt.want, received)
		})
	}
}

// Test_appsec_checkRequest_bodyReadError verifies that an error reading the
// request body is returned as a caddyhttp.HandlerError. A plain error leaves
// {http.error.status_code} and {http.error.message} unset, so a handle_errors
// route that responds with the status fails and the client gets a bare 500.
func Test_appsec_checkRequest_bodyReadError(t *testing.T) {
	logger := zaptest.NewLogger(t)

	newContext := func(parent context.Context) context.Context {
		ctx := newCaddyVarsContext(parent)
		caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
		ctx, _ = httputils.EnsureIP(ctx)
		return ctx
	}

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()

	tooLarge := caddyhttp.Error(http.StatusRequestEntityTooLarge, &http.MaxBytesError{Limit: 1})

	tests := []struct {
		name           string
		ctx            context.Context
		readErr        error
		expectedStatus int
		expectedErr    error
	}{
		{
			name:           "truncated body",
			ctx:            newContext(t.Context()),
			readErr:        io.ErrUnexpectedEOF,
			expectedStatus: http.StatusBadRequest,
			expectedErr:    io.ErrUnexpectedEOF,
		},
		{
			name:           "client went away",
			ctx:            newContext(canceledCtx),
			readErr:        io.ErrUnexpectedEOF,
			expectedStatus: statusClientClosedRequest,
			expectedErr:    io.ErrUnexpectedEOF,
		},
		{
			// net/http cancels the request context on a read timeout too
			name:           "read timeout",
			ctx:            newContext(canceledCtx),
			readErr:        &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded},
			expectedStatus: http.StatusRequestTimeout,
			expectedErr:    os.ErrDeadlineExceeded,
		},
		{
			name:           "status of the body reader is kept",
			ctx:            newContext(t.Context()),
			readErr:        tooLarge,
			expectedStatus: http.StatusRequestEntityTooLarge,
			expectedErr:    tooLarge.Err,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("the appsec component must not be called when the body can't be read")
			}))
			t.Cleanup(s.Close)

			body := io.MultiReader(bytes.NewBufferString("partial"), iotest.ErrReader(tt.readErr))
			r := httptest.NewRequestWithContext(tt.ctx, http.MethodPost, "/path", body)
			r.ContentLength = 100 // more than the client sends

			// fail open covers the AppSec component, not a client's broken body
			a := newAppSec(s.URL, "test-apikey", 0, 2*time.Second, true, logger, &metrics.Provider{})
			err := a.checkRequest(tt.ctx, r)

			// Caddy finds the status with a type assertion, not errors.As, and
			// ServeHTTP returns this error as is.
			handlerErr, ok := err.(caddyhttp.HandlerError)
			require.Truef(t, ok, "expected a caddyhttp.HandlerError, got %T: %v", err, err)
			assert.Equal(t, tt.expectedStatus, handlerErr.StatusCode)
			assert.ErrorIs(t, err, tt.expectedErr)

			// the body must be reset, with the part that was read
			data, err := io.ReadAll(r.Body)
			assert.Equal(t, "partial", string(data), "the body must start with the part that was read")
			assert.ErrorIs(t, err, tt.expectedErr, "the body must still fail where it did")
		})
	}
}

// Test_appsec_checkRequest_failClosedHandlerError verifies that, with fail open
// disabled, an AppSec component that can't be used results in a
// caddyhttp.HandlerError. A plain error leaves {http.error.status_code} and
// {http.error.message} unset, so a handle_errors route can't respond with the
// status.
func Test_appsec_checkRequest_failClosedHandlerError(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	respondWith := func(statusCode int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(statusCode)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}

	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	// hangs until the AppSec client gives up after timeout
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(hanging.Close)
	timeout := 500 * time.Millisecond

	// declares a longer body than it sends, so reading the decision fails
	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"action":`)
	}))
	t.Cleanup(truncated.Close)

	tests := []struct {
		name           string
		apiURL         string
		expectedStatus int
		expectedErr    string
	}{
		{"unavailable", unreachable.URL, http.StatusServiceUnavailable, "appsec component unavailable"},
		{"timeout", hanging.URL, http.StatusServiceUnavailable, "appsec component timed out"},
		{"invalid URL", "http://[::1", http.StatusInternalServerError, "invalid appsec component URL"},
		{"not authenticated", respondWith(http.StatusUnauthorized, ""), http.StatusInternalServerError, "appsec component not authenticated: 401 Unauthorized"},
		{"internal error", respondWith(http.StatusInternalServerError, ""), http.StatusInternalServerError, "appsec component internal error: 500 Internal Server Error"},
		{"wrong path", respondWith(http.StatusNotFound, "404 page not found\n"), http.StatusInternalServerError, "appsec component returned unexpected status: 404 Not Found"},
		{"unexpected status", respondWith(http.StatusMethodNotAllowed, ""), http.StatusInternalServerError, "appsec component returned unexpected status: 405 Method Not Allowed"},
		{"not appsec, page", respondWith(http.StatusOK, "<html>Welcome</html>"), http.StatusInternalServerError, "appsec component responded without a decision: 200 OK"},
		{"not appsec, json", respondWith(http.StatusOK, `{"status":"ok"}`), http.StatusInternalServerError, "appsec component responded without a decision: 200 OK"},
		{"not appsec, empty", respondWith(http.StatusOK, ""), http.StatusInternalServerError, "appsec component responded without a decision: 200 OK"},
		{"truncated response", truncated.URL, http.StatusServiceUnavailable, "failed reading appsec component response: 200 OK"},
		{"unexpected status with invalid response", respondWith(http.StatusTeapot, "not json"), http.StatusInternalServerError, "appsec component returned unexpected status: 418 I'm a teapot"},
		{"rate limited", respondWith(http.StatusTooManyRequests, ""), http.StatusServiceUnavailable, "appsec component returned unexpected status: 429 Too Many Requests"},
		{"proxy bad gateway", respondWith(http.StatusBadGateway, "<html>bad gateway</html>"), http.StatusServiceUnavailable, "appsec component returned unexpected status: 502 Bad Gateway"},
		{"proxy unavailable", respondWith(http.StatusServiceUnavailable, ""), http.StatusServiceUnavailable, "appsec component returned unexpected status: 503 Service Unavailable"},
		{"proxy timeout", respondWith(http.StatusGatewayTimeout, ""), http.StatusServiceUnavailable, "appsec component returned unexpected status: 504 Gateway Timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)

			a := newAppSec(tt.apiURL, "test-apikey", 0, timeout, false, logger, &metrics.Provider{})
			err := a.checkRequest(ctx, r)

			// Caddy finds the status with a type assertion, not errors.As, and
			// ServeHTTP returns this error as is.
			handlerErr, ok := err.(caddyhttp.HandlerError)
			require.Truef(t, ok, "expected a caddyhttp.HandlerError, got %T: %v", err, err)
			assert.Equal(t, tt.expectedStatus, handlerErr.StatusCode)
			assert.ErrorContains(t, err, tt.expectedErr)
			assert.NotContains(t, err.Error(), strings.TrimPrefix(tt.apiURL, "http://"),
				"the AppSec address must not be exposed through the error")

			a = newAppSec(tt.apiURL, "test-apikey", 0, timeout, true, logger, &metrics.Provider{})
			assert.NoError(t, a.checkRequest(ctx, r), "fail open must let the request through")
		})
	}
}

// Test_appsec_checkRequest_blockWithInvalidResponse verifies that a 403 from
// the AppSec component is enforced as a ban when its response can't be read or
// parsed, also with fail open enabled: the AppSec component responds with 403
// (its default blocked_http_code) when the request has to be blocked, and fail
// open covers an AppSec component that can't be used, not a block.
func Test_appsec_checkRequest_blockWithInvalidResponse(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	respondWith := func(body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}

	// declares a longer body than it sends, so reading the response fails
	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"action":`)
	}))
	t.Cleanup(truncated.Close)

	tests := []struct {
		name   string
		apiURL string
	}{
		{"invalid response", respondWith("not json")},
		{"empty response", respondWith("")},
		{"truncated response", truncated.URL},
	}
	for _, tt := range tests {
		for _, failOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fail open %t", tt.name, failOpen), func(t *testing.T) {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)

				a := newAppSec(tt.apiURL, "test-apikey", 0, 2*time.Second, failOpen, logger, &metrics.Provider{})
				err := a.checkRequest(ctx, r)

				var appSecErr *AppSecError
				require.ErrorAs(t, err, &appSecErr)
				assert.Equal(t, "ban", appSecErr.Action)
				assert.Equal(t, http.StatusForbidden, appSecErr.StatusCode)
			})
		}
	}
}

// Test_appsec_checkRequest_customStatus verifies that the decision in the
// response body is followed when the AppSec component responds with a status
// other than 200 or 403, as it does with a custom passed_http_code or
// blocked_http_code, also with fail open enabled.
func Test_appsec_checkRequest_customStatus(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	respondWith := func(statusCode int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(statusCode)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}

	tests := []struct {
		name           string
		apiURL         string
		expectedAction string // empty when the request is allowed
		expectedStatus int
	}{
		{"custom blocked code", respondWith(http.StatusTeapot, `{"action":"ban","http_status":403}`), "ban", http.StatusForbidden},
		{"custom blocked code with captcha", respondWith(http.StatusNotAcceptable, `{"action":"captcha","http_status":401}`), "captcha", http.StatusUnauthorized},
		{"custom passed code", respondWith(http.StatusAccepted, `{"action":"allow","http_status":200}`), "", 0},
		{"custom passed code without body", respondWith(http.StatusNoContent, `{"action":"allow","http_status":200}`), "", 0},
		{"custom blocked code 200", respondWith(http.StatusOK, `{"action":"ban","http_status":403}`), "ban", http.StatusForbidden},
		{"allow with unexpected status", respondWith(http.StatusTeapot, `{"action":"allow","http_status":200}`), "", 0},
		{"custom blocked code 401", respondWith(http.StatusUnauthorized, `{"action":"ban","http_status":403}`), "ban", http.StatusForbidden},
		{"custom blocked code 500", respondWith(http.StatusInternalServerError, `{"action":"ban","http_status":403}`), "ban", http.StatusForbidden},
		{"custom blocked code 503", respondWith(http.StatusServiceUnavailable, `{"action":"ban","http_status":403}`), "ban", http.StatusForbidden},
	}
	for _, tt := range tests {
		for _, failOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fail open %t", tt.name, failOpen), func(t *testing.T) {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)

				a := newAppSec(tt.apiURL, "test-apikey", 0, 2*time.Second, failOpen, logger, &metrics.Provider{})
				err := a.checkRequest(ctx, r)

				if tt.expectedAction == "" {
					assert.NoError(t, err)
					return
				}

				var appSecErr *AppSecError
				require.ErrorAs(t, err, &appSecErr)
				assert.Equal(t, tt.expectedAction, appSecErr.Action)
				assert.Equal(t, tt.expectedStatus, appSecErr.StatusCode)
			})
		}
	}
}

// Test_appsec_checkRequest_clientWentAway verifies that a client going away
// during the AppSec check results in a caddyhttp.HandlerError with status 499,
// also with fail open enabled: the request wasn't checked, so it must not be
// handled further.
func Test_appsec_checkRequest_clientWentAway(t *testing.T) {
	logger := zaptest.NewLogger(t)

	// sends the headers and part of the body, then waits for the AppSec request
	// to be canceled
	stallingWith := func(statusCode int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(statusCode)
			_, _ = io.WriteString(w, `{"action":`)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}

	tests := []struct {
		name string
		// whileReading cancels after the response headers are in, so that
		// reading the response body is what gets canceled
		whileReading bool
		handler      func(received chan<- struct{}) http.HandlerFunc
	}{
		{
			name: "during call",
			handler: func(received chan<- struct{}) http.HandlerFunc {
				return func(_ http.ResponseWriter, r *http.Request) {
					close(received)
					<-r.Context().Done()
				}
			},
		},
		{
			name:         "while reading block",
			whileReading: true,
			handler:      func(chan<- struct{}) http.HandlerFunc { return stallingWith(http.StatusForbidden) },
		},
		{
			name:         "while reading custom status",
			whileReading: true,
			handler:      func(chan<- struct{}) http.HandlerFunc { return stallingWith(http.StatusTeapot) },
		},
	}
	for _, tt := range tests {
		for _, failOpen := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fail open %t", tt.name, failOpen), func(t *testing.T) {
				received := make(chan struct{})
				s := httptest.NewServer(tt.handler(received))
				t.Cleanup(s.Close)

				ctx, cancel := context.WithCancel(newCaddyVarsContext(t.Context()))
				t.Cleanup(cancel)
				caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
				ctx, _ = httputils.EnsureIP(ctx)

				r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)

				a := newAppSec(s.URL, "test-apikey", 0, 10*time.Second, failOpen, logger, &metrics.Provider{})

				// net/http cancels the request context when the client goes away
				if tt.whileReading {
					a.client.Transport = cancelAfterRoundTrip{rt: a.client.Transport, cancel: cancel}
				} else {
					go func() {
						<-received
						cancel()
					}()
				}

				err := a.checkRequest(ctx, r)

				// Caddy finds the status with a type assertion, not errors.As, and
				// ServeHTTP returns this error as is.
				handlerErr, ok := err.(caddyhttp.HandlerError)
				require.Truef(t, ok, "expected a caddyhttp.HandlerError, got %T: %v", err, err)
				assert.Equal(t, statusClientClosedRequest, handlerErr.StatusCode)
				assert.ErrorIs(t, err, context.Canceled)
				assert.NotContains(t, err.Error(), strings.TrimPrefix(s.URL, "http://"),
					"the AppSec address must not be exposed through the error")
			})
		}
	}
}

// Test_appsec_checkRequest_missingIP verifies that a request without the
// client IP in its context results in a caddyhttp.HandlerError, also with fail
// open enabled: that covers the AppSec component, not the bouncer itself.
func Test_appsec_checkRequest_missingIP(t *testing.T) {
	logger := zaptest.NewLogger(t)

	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the appsec component must not be called without a client IP")
	}))
	t.Cleanup(s.Close)

	for _, failOpen := range []bool{false, true} {
		ctx := newCaddyVarsContext(t.Context())
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)

		a := newAppSec(s.URL, "test-apikey", 0, 2*time.Second, failOpen, logger, &metrics.Provider{})
		err := a.checkRequest(ctx, r)

		handlerErr, ok := err.(caddyhttp.HandlerError)
		require.Truef(t, ok, "expected a caddyhttp.HandlerError with fail open %t, got %T: %v", failOpen, err, err)
		assert.Equal(t, http.StatusInternalServerError, handlerErr.StatusCode)
	}
}

// Test_appsec_checkRequest_doesntFollowRedirects verifies that a redirect from
// the AppSec component isn't followed, but is an unexpected status. The AppSec
// component doesn't redirect, and following one would send the API key to
// wherever it points, also to another host.
func Test_appsec_checkRequest_doesntFollowRedirects(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
	}))
	t.Cleanup(target.Close)

	redirecting := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	t.Cleanup(redirecting.Close)

	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)

	a := newAppSec(redirecting.URL, "test-apikey", 0, 2*time.Second, false, logger, &metrics.Provider{})
	err := a.checkRequest(ctx, r)

	handlerErr, ok := err.(caddyhttp.HandlerError)
	require.Truef(t, ok, "expected a caddyhttp.HandlerError, got %T: %v", err, err)
	assert.Equal(t, http.StatusInternalServerError, handlerErr.StatusCode)
	assert.ErrorContains(t, err, "appsec component returned unexpected status: 302 Found")
	assert.False(t, redirected.Load(), "the redirect must not be followed")
}

// cancelAfterRoundTrip cancels the request context as soon as the response
// headers are in, so that reading the response body is what gets canceled.
type cancelAfterRoundTrip struct {
	rt     http.RoundTripper
	cancel context.CancelFunc
}

func (c cancelAfterRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(r)
	c.cancel()
	return resp, err
}

// counterValue returns the value of the counter named name in registry, or 0
// when it was never incremented.
func counterValue(t *testing.T, registry *prometheus.Registry, name string) float64 {
	t.Helper()

	families, err := registry.Gather()
	require.NoError(t, err)

	var value float64
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, m := range family.GetMetric() {
			value += m.GetCounter().GetValue()
		}
	}

	return value
}

// Test_appsec_checkRequest_metrics verifies that an AppSec error is counted
// only when interacting with the AppSec component actually failed, and not
// when its response was read and acted on, when the client went away, or when
// the AppSec component wasn't called.
func Test_appsec_checkRequest_metrics(t *testing.T) {
	logger := zaptest.NewLogger(t)

	respondWith := func(statusCode int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(statusCode)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}

	// hangs until the AppSec request is canceled or times out
	hangingHandler := func(received chan<- struct{}) http.HandlerFunc {
		return func(_ http.ResponseWriter, r *http.Request) {
			if received != nil {
				close(received)
			}
			<-r.Context().Done()
		}
	}

	hanging := httptest.NewServer(hangingHandler(nil))
	t.Cleanup(hanging.Close)

	// declares a longer body than it sends, so reading the response fails
	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"action":`)
	}))
	t.Cleanup(truncated.Close)

	// sends the headers and part of the body, then waits for the AppSec request
	// to be canceled
	stalling := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"action":`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(stalling.Close)

	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	tests := []struct {
		name           string
		apiURL         string
		noIP           bool
		requestBody    io.Reader
		prepare        func(a *appsec, cancel context.CancelFunc)
		expectedCalls  float64
		expectedErrors float64
	}{
		// the response is read and acted on
		{name: "allowed", apiURL: respondWith(http.StatusOK, `{"action":"allow","http_status":200}`), expectedCalls: 1},
		{name: "blocked", apiURL: respondWith(http.StatusForbidden, `{"action":"ban","http_status":403}`), expectedCalls: 1},
		{name: "custom passed code", apiURL: respondWith(http.StatusAccepted, `{"action":"allow","http_status":200}`), expectedCalls: 1},
		{name: "custom passed code without body", apiURL: respondWith(http.StatusNoContent, ""), expectedCalls: 1},
		{name: "custom blocked code", apiURL: respondWith(http.StatusTeapot, `{"action":"ban","http_status":403}`), expectedCalls: 1},
		{name: "custom blocked code 401", apiURL: respondWith(http.StatusUnauthorized, `{"action":"ban","http_status":403}`), expectedCalls: 1},
		{name: "custom blocked code 500", apiURL: respondWith(http.StatusInternalServerError, `{"action":"ban","http_status":403}`), expectedCalls: 1},

		// interacting with the AppSec component failed
		{name: "unreachable", apiURL: unreachable.URL, expectedCalls: 1, expectedErrors: 1},
		{name: "timeout", apiURL: hanging.URL, expectedCalls: 1, expectedErrors: 1},
		{name: "not authenticated", apiURL: respondWith(http.StatusUnauthorized, ""), expectedCalls: 1, expectedErrors: 1},
		{name: "internal error", apiURL: respondWith(http.StatusInternalServerError, ""), expectedCalls: 1, expectedErrors: 1},
		{name: "wrong path", apiURL: respondWith(http.StatusNotFound, "404 page not found\n"), expectedCalls: 1, expectedErrors: 1},
		{name: "not appsec", apiURL: respondWith(http.StatusOK, "<html>Welcome</html>"), expectedCalls: 1, expectedErrors: 1},
		{name: "proxy unavailable", apiURL: respondWith(http.StatusServiceUnavailable, ""), expectedCalls: 1, expectedErrors: 1},
		{name: "block with invalid response", apiURL: respondWith(http.StatusForbidden, "not json"), expectedCalls: 1, expectedErrors: 1},
		{name: "block with truncated response", apiURL: truncated.URL, expectedCalls: 1, expectedErrors: 1},

		// the client went away; not a problem with the AppSec component
		{
			name: "client went away during call",
			prepare: func(a *appsec, cancel context.CancelFunc) {
				received := make(chan struct{})
				s := httptest.NewServer(hangingHandler(received))
				t.Cleanup(s.Close)
				a.apiURL = s.URL
				go func() {
					<-received
					cancel()
				}()
			},
			expectedCalls: 1,
		},
		{
			name:   "client went away while reading response",
			apiURL: stalling.URL,
			prepare: func(a *appsec, cancel context.CancelFunc) {
				a.client.Transport = cancelAfterRoundTrip{rt: a.client.Transport, cancel: cancel}
			},
			expectedCalls: 1,
		},

		// the AppSec component isn't called
		{name: "disabled", apiURL: ""},
		{name: "invalid URL", apiURL: "http://[::1"},
		{name: "missing client IP", apiURL: respondWith(http.StatusOK, ""), noIP: true},
		{name: "unreadable request body", apiURL: respondWith(http.StatusOK, ""), requestBody: iotest.ErrReader(io.ErrUnexpectedEOF)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			provider, err := metrics.NewProvider(metrics.Config{CaddyMetricsRegistry: registry, Logger: logger})
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(newCaddyVarsContext(t.Context()))
			t.Cleanup(cancel)
			if !tt.noIP {
				caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
				ctx, _ = httputils.EnsureIP(ctx)
			}

			var r *http.Request
			if tt.requestBody != nil {
				r = httptest.NewRequestWithContext(ctx, http.MethodPost, "/path", tt.requestBody)
				r.ContentLength = 100
			} else {
				r = httptest.NewRequestWithContext(ctx, http.MethodGet, "/path", http.NoBody)
			}

			a := newAppSec(tt.apiURL, "test-apikey", 0, 500*time.Millisecond, false, logger, provider)
			if tt.prepare != nil {
				tt.prepare(a, cancel)
			}

			_ = a.checkRequest(ctx, r)

			assert.Equal(t, tt.expectedCalls, counterValue(t, registry, "crowdsec_appsec_lapi_requests_total"), "AppSec calls")
			assert.Equal(t, tt.expectedErrors, counterValue(t, registry, "crowdsec_appsec_lapi_requests_failures_total"), "AppSec errors")
		})
	}
}
