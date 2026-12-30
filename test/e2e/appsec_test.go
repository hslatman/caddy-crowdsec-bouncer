//go:build e2e

package e2e

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/testutils"
)

const (
	// appSecAttackPath trips the installed virtual-patching collection: it
	// simulates the JetBrains TeamCity auth bypass, CVE-2023-42793. Same payload
	// the existing integration test uses, so it is known to be caught by the
	// rules installed into the container.
	appSecAttackPath = "/app/rest/rpc2"

	// appSecSQLiPath and appSecSQLiBody simulate Ivanti EPM SQLi, CVE-2024-29824,
	// which is matched on the request body rather than the path.
	appSecSQLiPath = "/wsstatusevents/eventhandler.asmx"
	appSecSQLiBody = "blabla 'xp_cmdshell' blabla"
)

func TestAppSecAllowsBenignRequest(t *testing.T) {
	container := sharedAppSec(t)
	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container, withAppSec(container.AppSecUrl())))

	resp, body := h.Get(t, "/", testutils.NextTestIP(t))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, allowedBody, body)
}

func TestAppSecBlocksAttackPath(t *testing.T) {
	container := sharedAppSec(t)
	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container, withAppSec(container.AppSecUrl())))

	resp, _ := h.Get(t, appSecAttackPath, testutils.NextTestIP(t))

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestAppSecBlocksMaliciousBody(t *testing.T) {
	container := sharedAppSec(t)
	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container, withAppSec(container.AppSecUrl())))

	resp, _ := h.Post(t, appSecSQLiPath, "text/plain",
		strings.NewReader(appSecSQLiBody), testutils.NextTestIP(t))

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

// TestAppSecPreservesRequestBody guards the body reassembly in
// internal/core/appsec.go: the body is read in order to forward it to AppSec,
// then r.Body is rebuilt from the buffered prefix and the unread remainder.
// A handler further down the chain must still see the whole thing.
func TestAppSecPreservesRequestBody(t *testing.T) {
	container := sharedAppSec(t)
	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container, withAppSec(container.AppSecUrl()), withEcho()))

	// large enough that a truncated or partially consumed body is obvious
	payload := strings.Repeat("caddy-crowdsec-bouncer.", 500)

	resp, body := h.Post(t, "/", "text/plain", strings.NewReader(payload), testutils.NextTestIP(t))

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, payload, body, "the handler after appsec must receive the complete request body")
}

// TestAppSecAllowsWebSocketHandshake guards the hop-by-hop header stripping from
// 9e35b21. Forwarding "Connection: Upgrade" to an HTTP/2 AppSec endpoint gets the
// check rejected outright, which with the default fail-closed posture turns every
// WebSocket handshake into a blocked request.
func TestAppSecAllowsWebSocketHandshake(t *testing.T) {
	container := sharedAppSec(t)
	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container, withAppSec(container.AppSecUrl())))

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+h.HTTPAddr+"/", http.NoBody)
	require.NoError(t, err)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

	resp, _ := h.Do(t, req, testutils.NextTestIP(t))

	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"a WebSocket handshake must survive the AppSec check")
}

func TestAppSecMaxBodyBytesTruncatesForwardedBody(t *testing.T) {
	container := sharedAppSec(t)
	h := testutils.NewHarness(t)

	ip := testutils.NextTestIP(t)

	// hide the payload behind enough padding that a truncated body cannot
	// contain it
	padding := strings.Repeat("a", 128)
	body := padding + appSecSQLiBody

	t.Run("full body is inspected", func(t *testing.T) {
		h.Load(t, config(t, h, container, withAppSec(container.AppSecUrl())))

		resp, _ := h.Post(t, appSecSQLiPath, "text/plain", strings.NewReader(body), ip)
		require.Equal(t, http.StatusForbidden, resp.StatusCode,
			"without a limit the payload should reach AppSec and be blocked")
	})

	t.Run("truncated body hides the payload", func(t *testing.T) {
		h.Load(t, config(t, h, container,
			withAppSec(container.AppSecUrl()), withAppSecMaxBodyBytes(len(padding)/2)))

		resp, _ := h.Post(t, appSecSQLiPath, "text/plain", strings.NewReader(body), ip)
		assert.Equal(t, http.StatusOK, resp.StatusCode,
			"with the body truncated below the payload, AppSec cannot match it")
	})
}

// TestAppSecUnreadableBodyHasStatus guards that a request body the AppSec
// check cannot read is a Caddy error with a status. A plain error left
// {http.error.status_code} and {http.error.message} empty, so the error route
// below failed and the client got a bare 500. Fail open does not apply: the
// AppSec component is never asked.
func TestAppSecUnreadableBodyHasStatus(t *testing.T) {
	container := sharedCrowdSec(t)
	unreachable := "http://" + testutils.FreeAddr(t)

	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container,
		withAppSec(unreachable), withAppSecFailOpen(true),
		withErrorPage("{http.error.status_code}|{http.error.message}")))

	conn, err := net.Dial("tcp", h.HTTPAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	// a chunked body whose chunk size is not hexadecimal fails to be read
	// while the connection stays open, so the response can be seen
	_, err = io.WriteString(conn, "POST / HTTP/1.1\r\n"+
		"Host: "+h.HTTPAddr+"\r\n"+
		"X-Forwarded-For: "+testutils.NextTestIP(t)+"\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n"+
		"zz\r\n")
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.True(t, strings.HasPrefix(string(body), "400|reading request body for AppSec: "),
		"the error route should see the status and message, got %q", body)
}

// TestAppSecCheckedAtStartup guards that the appsec handler marks AppSec as
// used when it's provisioned, so that the connectivity check at startup reaches
// the AppSec component; without a handler that uses it, AppSec isn't checked.
// The check is told apart from other requests by the benign request it has
// AppSec check.
func TestAppSecCheckedAtStartup(t *testing.T) {
	container := sharedCrowdSec(t)

	var checks atomic.Int32
	appSec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Crowdsec-Appsec-Ip") == "127.0.0.1" &&
			r.Header.Get("X-Crowdsec-Appsec-Uri") == "/" &&
			r.Header.Get("X-Crowdsec-Appsec-User-Agent") == "caddy-cs-bouncer" {
			checks.Add(1)
		}
		_, _ = io.WriteString(w, `{"action":"allow","http_status":200}`)
	}))
	t.Cleanup(appSec.Close)

	h := testutils.NewHarness(t)
	h.Load(t, config(t, h, container, withAppSec(appSec.URL)))

	testutils.WaitFor(t, 5*time.Second, func() bool { return checks.Load() == 1 },
		"the AppSec component should be checked at startup")
}

// TestAppSecHandlerWithoutURL guards that a config in which a route uses the
// appsec handler while appsec_url is empty, such as when it's an environment
// variable that isn't set, is rejected with fail open disabled: the handler
// would let every request through without AppSec checking it. With fail open
// enabled, that's what's asked for, so the config is loaded.
func TestAppSecHandlerWithoutURL(t *testing.T) {
	container := sharedCrowdSec(t)

	t.Run("fail closed rejects the config", func(t *testing.T) {
		h := testutils.NewHarness(t)

		err := h.LoadExpectingError(t, config(t, h, container,
			withAppSec("{env.CADDY_CROWDSEC_E2E_UNSET_APPSEC_URL}")))
		assert.ErrorContains(t, err, "a route uses the appsec handler, but appsec_url is empty")
	})

	t.Run("fail open lets requests through", func(t *testing.T) {
		h := testutils.NewHarness(t)
		h.Load(t, config(t, h, container,
			withAppSec("{env.CADDY_CROWDSEC_E2E_UNSET_APPSEC_URL}"), withAppSecFailOpen(true)))

		resp, body := h.Get(t, "/", testutils.NextTestIP(t))
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, allowedBody, body)
	})
}

// TestAppSecFailOpen covers what happens when the AppSec component cannot be
// reached at all.
//
// Note the failure mode when fail-open is off: checkRequest returns a Caddy
// error with status 503 rather than an AppSecError, so the handler hands it to
// Caddy and the client sees 503 rather than a 403 block.
func TestAppSecFailOpen(t *testing.T) {
	container := sharedCrowdSec(t)
	unreachable := "http://" + testutils.FreeAddr(t)

	t.Run("fail open allows the request", func(t *testing.T) {
		h := testutils.NewHarness(t)
		h.Load(t, config(t, h, container,
			withAppSec(unreachable), withAppSecFailOpen(true), withAppSecTimeout("1s")))

		resp, body := h.Get(t, "/", testutils.NextTestIP(t))
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, allowedBody, body)
	})

	t.Run("fail closed rejects the request", func(t *testing.T) {
		h := testutils.NewHarness(t)
		h.Load(t, config(t, h, container,
			withAppSec(unreachable), withAppSecFailOpen(false), withAppSecTimeout("1s")))

		resp, _ := h.Get(t, "/", testutils.NextTestIP(t))
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode,
			"an unreachable AppSec component surfaces as a Caddy error, not a block")
	})

	// A plain error left {http.error.status_code} and {http.error.message}
	// empty, so an error route that responds with the status failed.
	t.Run("fail closed has a status for the error route", func(t *testing.T) {
		h := testutils.NewHarness(t)
		h.Load(t, config(t, h, container,
			withAppSec(unreachable), withAppSecFailOpen(false), withAppSecTimeout("1s"),
			withErrorPage("{http.error.status_code}|{http.error.message}")))

		resp, body := h.Get(t, "/", testutils.NextTestIP(t))
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.Equal(t, "503|appsec component unavailable", body,
			"the error route should see the status and message, without the AppSec address")
	})
}
