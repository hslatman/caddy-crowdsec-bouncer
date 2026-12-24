package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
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
	h.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
		received = req.Header.Clone()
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
			h.HandleFunc("/", func(_ http.ResponseWriter, req *http.Request) {
				received = req.Header.Get("X-Crowdsec-Appsec-Uri")
			})

			s := httptest.NewServer(h)
			t.Cleanup(s.Close)

			a := newAppSec(s.URL, "test-apikey", 0, 2*time.Second, false, logger, &metrics.Provider{})
			require.NoError(t, a.checkRequest(ctx, r))

			assert.Equal(t, tt.want, received)
		})
	}
}

func Test_appsec_checkRequest_challenge(t *testing.T) {
	logger := zaptest.NewLogger(t)

	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "10.0.0.10")
	ctx, _ = httputils.EnsureIP(ctx)

	tests := []struct {
		name              string
		response          string
		expectedAction    string
		expectedStatus    int
		expectedChallenge *Challenge
	}{
		{
			name: "challenge page",
			response: `{"action":"challenge","http_status":200,"user_body_content":"<html>challenge</html>",
				"user_headers":{"content-type":["text/html"],"Cache-Control":["no-cache, no-store"]}}`,
			expectedAction: "challenge",
			expectedStatus: http.StatusOK,
			expectedChallenge: &Challenge{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": {"text/html"}, "Cache-Control": {"no-cache, no-store"}},
				Body:       "<html>challenge</html>",
			},
		},
		{
			name: "challenge submission with cookie",
			response: `{"action":"challenge","http_status":200,"user_body_content":"{\"status\":\"ok\"}",
				"user_headers":{"Content-Type":["application/json"]},"user_cookies":["__crowdsec_challenge=a; Path=/","other=b"]}`,
			expectedAction: "challenge",
			expectedStatus: http.StatusOK,
			expectedChallenge: &Challenge{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": {"application/json"}},
				Cookies:    []string{"__crowdsec_challenge=a; Path=/", "other=b"},
				Body:       `{"status":"ok"}`,
			},
		},
		{
			name: "challenge redirect",
			response: `{"action":"challenge","http_status":307,"user_body_content":" ",
				"user_headers":{"Location":["/"]}}`,
			expectedAction: "challenge",
			expectedStatus: http.StatusTemporaryRedirect,
			expectedChallenge: &Challenge{
				StatusCode: http.StatusTemporaryRedirect,
				Headers:    http.Header{"Location": {"/"}},
				Body:       " ",
			},
		},
		{
			name: "challenge framing headers are dropped",
			response: `{"action":"challenge","http_status":200,"user_body_content":"x",
				"user_headers":{"Content-Type":["text/html"],"content-length":["42"],"Transfer-Encoding":["chunked"],"Connection":["close, X-Remove"],"x-remove":["private"]}}`,
			expectedAction: "challenge",
			expectedStatus: http.StatusOK,
			expectedChallenge: &Challenge{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": {"text/html"}},
				Body:       "x",
			},
		},
		{
			name:           "challenge without status defaults to 200",
			response:       `{"action":"challenge","user_body_content":"x"}`,
			expectedAction: "challenge",
			expectedStatus: http.StatusOK,
			expectedChallenge: &Challenge{
				StatusCode: http.StatusOK,
				Headers:    http.Header{},
				Body:       "x",
			},
		},
		{
			name:           "empty forbidden response",
			expectedAction: "ban",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "malformed forbidden response",
			response:       `{"action":"challenge"`,
			expectedAction: "ban",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "invalid challenge status",
			response:       `{"action":"challenge","http_status":1000,"user_body_content":"x"}`,
			expectedAction: "ban",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "challenge status forbids a body",
			response:       `{"action":"challenge","http_status":204,"user_body_content":"x"}`,
			expectedAction: "ban",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "challenge without content falls back to ban",
			response:       `{"action":"challenge","http_status":200}`,
			expectedAction: "ban",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "ban",
			response:       `{"action":"ban","http_status":403}`,
			expectedAction: "ban",
			expectedStatus: http.StatusForbidden,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.NewServeMux()
			h.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tt.response))
			})

			s := httptest.NewServer(h)
			t.Cleanup(s.Close)

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/path", http.NoBody)

			a := newAppSec(s.URL, "test-apikey", 0, 2*time.Second, false, logger, &metrics.Provider{})
			err := a.checkRequest(ctx, r)

			var appsecErr *AppSecError
			require.ErrorAs(t, err, &appsecErr)
			assert.Equal(t, tt.expectedAction, appsecErr.Action)
			assert.Equal(t, tt.expectedStatus, appsecErr.StatusCode)
			assert.Equal(t, tt.expectedChallenge, appsecErr.Challenge)
		})
	}
}

func TestAppSecLeavesUnknownLengthStreamsForTheOrigin(t *testing.T) {
	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "192.0.2.1")
	ctx, _ = httputils.EnsureIP(ctx)
	var checks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, http.MethodPost, r.Header.Get("X-Crowdsec-Appsec-Verb"))
		assert.Equal(t, int64(0), r.ContentLength)
	}))
	t.Cleanup(server.Close)

	a := newAppSec(server.URL, "key", 5, time.Second, false, zaptest.NewLogger(t), &metrics.Provider{})
	stream := bytes.NewBufferString("streaming request")
	r := httptest.NewRequest(http.MethodPost, "/stream", stream)
	r.ProtoMajor = 2
	r.ContentLength = -1
	require.NoError(t, a.checkRequest(ctx, r))
	assert.Equal(t, int32(1), checks.Load(), "AppSec must still check the request headers")
	assert.Equal(t, "streaming request", stream.String(), "AppSec must not read the open stream")
}

func TestAppSecSubmissionLimit(t *testing.T) {
	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "192.0.2.1")
	ctx, _ = httputils.EnsureIP(ctx)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("oversized challenge submission reached AppSec")
	}))
	t.Cleanup(server.Close)

	for _, tt := range []struct {
		name          string
		limit         int
		size          int
		protoMajor    int
		contentLength int64
	}{
		{name: "HTTP/1.1 with declared length", limit: 5, size: 6, protoMajor: 1, contentLength: 6},
		{name: "HTTP/2 without length", limit: 5, size: 6, protoMajor: 2, contentLength: -1},
		{name: "HTTP/2 without length exceeds default limit", limit: 0, size: (10 << 20) + 1, protoMajor: 2, contentLength: -1},
		{name: "HTTP/3 without length", limit: 5, size: 6, protoMajor: 3, contentLength: -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newAppSec(server.URL, "key", tt.limit, time.Second, true, zaptest.NewLogger(t), &metrics.Provider{})
			r := httptest.NewRequest(http.MethodPost, "/crowdsec-internal/challenge/submit?test=1", bytes.NewReader(make([]byte, tt.size)))
			r.ProtoMajor = tt.protoMajor
			r.ContentLength = tt.contentLength
			var blocked *AppSecError
			require.ErrorAs(t, a.checkRequest(ctx, r), &blocked)
			assert.Equal(t, http.StatusRequestEntityTooLarge, blocked.StatusCode)
			assert.Equal(t, "ban", blocked.Action)
		})
	}
}

func TestAppSecUnexpectedStatusRespectsFailOpen(t *testing.T) {
	ctx := newCaddyVarsContext(t.Context())
	caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "192.0.2.1")
	ctx, _ = httputils.EnsureIP(ctx)

	for _, status := range []int{http.StatusNotFound, http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/other" {
					t.Error("AppSec redirects must not be followed")
					return
				}
				w.Header().Set("Location", "/other")
				w.WriteHeader(status)
			}))
			t.Cleanup(server.Close)

			for _, failOpen := range []bool{false, true} {
				a := newAppSec(server.URL, "key", 0, time.Second, failOpen, zaptest.NewLogger(t), &metrics.Provider{})
				err := a.checkRequest(ctx, httptest.NewRequest(http.MethodGet, "/", nil))
				if failOpen {
					assert.NoError(t, err)
				} else {
					assert.Error(t, err)
				}
			}
		})
	}
}
