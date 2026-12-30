package appsec

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/httputils"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/testutils"
)

func TestChallengeRelay(t *testing.T) {
	const submit = "/crowdsec-internal/challenge/submit"
	const asset = "/crowdsec-internal/challenge/pow-worker.js"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "192.0.2.1", r.Header.Get("X-Crowdsec-Appsec-Ip"))
		switch r.Header.Get("X-Crowdsec-Appsec-Uri") {
		case submit:
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, int64(len("proof")), r.ContentLength)
			assert.Equal(t, "proof", string(body))
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"action":"challenge","user_body_content":"ok","user_cookies":["__crowdsec_challenge=opaque; Path=/; HttpOnly","other=b"]}`)
		case asset:
			w.WriteHeader(http.StatusOK)
		case asset + "?log":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"action":"log"}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(s.Close)

	h := Handler{
		logger: zaptest.NewLogger(t),
		crowdsec: testutils.NewCrowdSecModule(t, t.Context(), fmt.Sprintf(
			`{"api_key":"test","appsec_url":%q,"appsec_fail_open":true,"appsec_max_body_bytes":5}`, s.URL)),
	}
	newRequest := func(method, path string, body io.Reader) *http.Request {
		ctx := context.WithValue(t.Context(), caddyhttp.VarsCtxKey, map[string]any{})
		caddyhttp.SetVar(ctx, caddyhttp.ClientIPVarKey, "192.0.2.1")
		return httptest.NewRequestWithContext(ctx, method, "https://example.org"+path, body)
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			assert.Equal(t, "/ordinary", r.URL.Path)
			_, err := io.WriteString(w, "origin")
			return err
		}))
		require.NoError(t, err)
		return w
	}

	// HTTP/2 submissions may omit Content-Length. Only a complete proof may be sent.
	proof := newRequest(http.MethodPost, submit, strings.NewReader("proof"))
	proof.ProtoMajor = 2
	proof.ContentLength = -1
	result := serve(proof)
	assert.Equal(t, http.StatusOK, result.Code)
	assert.Equal(t, "ok", result.Body.String())
	assert.Equal(t, "challenge", caddyhttp.GetVar(proof.Context(), httputils.RemediationVarKey))
	assert.Equal(t, []string{"__crowdsec_challenge=opaque; Path=/; HttpOnly; Secure", "other=b; Secure"}, result.Header().Values("Set-Cookie"))

	tooLarge := newRequest(http.MethodPost, submit, strings.NewReader("proof-extra"))
	tooLarge.ProtoMajor = 2
	tooLarge.ContentLength = -1
	oversized := serve(tooLarge)
	assert.Equal(t, http.StatusRequestEntityTooLarge, oversized.Code)
	assert.Empty(t, oversized.Header().Values("Set-Cookie"))

	// Internal challenge URLs must never reach the origin.
	assert.Equal(t, http.StatusForbidden, serve(newRequest(http.MethodGet, asset, nil)).Code)
	assert.Equal(t, http.StatusForbidden, serve(newRequest(http.MethodGet, asset+"?log", nil)).Code)
	assert.Equal(t, http.StatusForbidden, serve(newRequest(http.MethodGet, asset+"?unavailable", nil)).Code)
	assert.Equal(t, "origin", serve(newRequest(http.MethodGet, "/ordinary", nil)).Body.String())
}
