package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/httputils"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/metrics"
)

type appsec struct {
	apiURL          string
	apiKey          string
	maxBodySize     int
	failOpen        bool
	logger          *zap.Logger
	client          *http.Client
	metricsProvider *metrics.Provider
}

func newAppSec(apiURL, apiKey string, maxBodySize int, timeout time.Duration, failOpen bool, logger *zap.Logger, metricsProvider *metrics.Provider) *appsec {
	return &appsec{
		apiURL:      apiURL,
		apiKey:      apiKey,
		maxBodySize: maxBodySize,
		failOpen:    failOpen,
		logger:      logger,
		client: &http.Client{
			Timeout: timeout,
			// The AppSec component doesn't redirect, so a redirect is an
			// unexpected status, as for a wrong path. Following it would send the
			// API key in X-Crowdsec-Appsec-Api-Key to wherever it points, also to
			// another host, and drop the request body for a 301, 302 or 303.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   timeout,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          100,
				IdleConnTimeout:       60 * time.Second,
				TLSHandshakeTimeout:   timeout,
				ExpectContinueTimeout: 1 * time.Second,
			},
		},
		metricsProvider: metricsProvider,
	}
}

type appsecResponse struct {
	Action     string `json:"action"`
	StatusCode int    `json:"http_status"`
}

// hopByHopHeaders are connection-specific headers that must not be forwarded to
// the AppSec component. Forwarding these (e.g. "Connection: Upgrade" from a
// WebSocket handshake) is meaningless to the check and is rejected outright by
// an HTTP/2 AppSec endpoint. Keys are in canonical (textproto) form. See
// RFC 7230, section 6.1.
var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func (a *appsec) checkRequest(ctx context.Context, r *http.Request) error {
	if a.apiURL == "" {
		return nil // AppSec component not enabled; skip check
	}

	originalIP, ok := httputils.FromContext(ctx)
	if !ok {
		// not a problem with the AppSec component, so fail open doesn't apply
		return caddyhttp.Error(http.StatusInternalServerError, errors.New("could not retrieve netip.Addr from context"))
	}

	var method = http.MethodGet
	var body io.ReadCloser = http.NoBody
	var contentLength = 0
	switch {
	case isBodyUnreadable(r):
		a.logger.Warn("dropping request body from AppSec check as it can't be buffered")
	case r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0:
		// a non-positive maxBodySize means no limit; only cap the read when set
		bodyReader := io.Reader(r.Body)
		if a.maxBodySize > 0 {
			bodyReader = io.LimitReader(r.Body, int64(a.maxBodySize))
		}

		data, err := io.ReadAll(bodyReader)

		// reset the original request body: buffered prefix + unread remainder.
		// This is also done when reading failed, so that the body is unchanged
		// for whatever handles the request after the error.
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(data), r.Body))

		if err != nil {
			return bodyReadError(ctx, fmt.Errorf("reading request body for AppSec: %w", err))
		}

		method = http.MethodPost
		body = io.NopCloser(bytes.NewReader(data))
		contentLength = len(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, a.apiURL, body)
	if err != nil {
		// the error contains the AppSec URL, so it's only logged
		a.logger.Error("invalid appsec component URL", zap.Error(err), zap.String("appsec_url", a.apiURL))
		// The AppSec component can't be used, so fail open applies, as for a wrong
		// path in appsec_url. Validate already rejects such a URL, though.
		return a.failOpenOrErr(http.StatusInternalServerError, errors.New("invalid appsec component URL"))
	}

	// tokens named in the Connection header are themselves hop-by-hop and must
	// be dropped as well (e.g. "Connection: Upgrade" also removes Upgrade).
	connectionHeaders := map[string]struct{}{}
	for _, value := range r.Header["Connection"] {
		for token := range strings.SplitSeq(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				connectionHeaders[http.CanonicalHeaderKey(token)] = struct{}{}
			}
		}
	}

	for key, headers := range r.Header {
		if _, ok := hopByHopHeaders[key]; ok {
			continue
		}
		if _, ok := connectionHeaders[key]; ok {
			continue
		}
		for _, value := range headers {
			req.Header.Add(key, value)
		}
	}
	// only the origin-form (path and query) is forwarded; absolute-form request
	// targets result in a URI with a scheme, which CrowdSec (1.8.3+) rejects.
	a.setAppSecHeaders(req, originalIP.String(), r.URL.RequestURI(), r.Host, r.Method, r.Header.Get("User-Agent"))

	// explicitly setting the content length results in CrowdSec (1.6.4) properly
	// accepting the request body. Without this the Content-Length header won't be
	// set to the correct value, resulting in CrowdSec skipping its evaluation. The
	// PR at https://github.com/crowdsecurity/crowdsec/pull/3342 makes it work, but
	// that's not merged yet, and will thus require the release of CrowdSec that
	// includes the patch.
	req.ContentLength = int64(contentLength)

	a.metricsProvider.IncrementTotalAppSecCalls()
	resp, err := a.client.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return clientWentAwayError()
		}

		a.metricsProvider.IncrementTotalAppSecErrors()
		a.logger.Error("appsec component unavailable", zap.Error(err), zap.String("appsec_url", a.apiURL))

		// The error contains the AppSec URL, which must not end up in
		// {http.error.message}; it's logged above instead. Both are a 503, but
		// the messages tell them apart.
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return a.failOpenOrErr(http.StatusServiceUnavailable, errors.New("appsec component timed out"))
		}
		return a.failOpenOrErr(http.StatusServiceUnavailable, errors.New("appsec component unavailable"))
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusForbidden {
		decision, ok, _, err := readAppSecResponse(resp)
		if errors.Is(err, context.Canceled) {
			return clientWentAwayError()
		}
		if !ok {
			// The AppSec component responds with 403 (its default blocked_http_code)
			// when the request has to be blocked; only the details are missing, so
			// the request is banned with the default status. Fail open doesn't apply:
			// it covers an AppSec component that can't be used, not a block.
			a.metricsProvider.IncrementTotalAppSecErrors()
			a.logger.Error("no decision in appsec component response; blocking request", zap.Error(err), zap.String("appsec_url", a.apiURL))
			return &AppSecError{Err: errors.New("appsec rule triggered"), Action: "ban", Duration: "", StatusCode: http.StatusForbidden}
		}

		return &AppSecError{Err: errors.New("appsec rule triggered"), Action: decision.Action, Duration: "", StatusCode: decision.StatusCode}
	}

	// The AppSec component sends its decision with any status, so that a custom
	// passed_http_code or blocked_http_code is honored, also when it's a status
	// the AppSec component uses for its own errors, such as 401 or 500. Those
	// errors come without a body. That's a 200 too, which the AppSec component
	// sends with its decision.
	decision, ok, empty, err := readAppSecResponse(resp)
	if errors.Is(err, context.Canceled) {
		return clientWentAwayError()
	}
	if ok {
		if decision.Action == "allow" {
			return nil
		}

		return &AppSecError{Err: errors.New("appsec rule triggered"), Action: decision.Action, Duration: "", StatusCode: decision.StatusCode}
	}

	if isEmptyPass(resp.StatusCode, empty) {
		return nil
	}

	// Without a decision, the request wasn't checked.
	a.metricsProvider.IncrementTotalAppSecErrors()
	is2xx := resp.StatusCode >= 200 && resp.StatusCode < 300
	switch {
	case is2xx && err != nil:
		// the decision may have been cut off
		a.logger.Error("failed reading appsec component response", zap.Error(err), zap.String("code", resp.Status), zap.String("appsec_url", a.apiURL))
		return a.failOpenOrErr(http.StatusServiceUnavailable, fmt.Errorf("failed reading appsec component response: %s", resp.Status))
	case is2xx:
		// such as a web page or an empty 200, which means appsec_url points
		// somewhere else
		a.logger.Error("appsec component responded without a decision", zap.String("code", resp.Status), zap.String("appsec_url", a.apiURL))
		return a.failOpenOrErr(http.StatusInternalServerError, fmt.Errorf("appsec component responded without a decision: %s", resp.Status))
	case resp.StatusCode == http.StatusUnauthorized:
		a.logger.Error("appsec component not authenticated", zap.String("code", resp.Status), zap.String("appsec_url", a.apiURL))
		return a.failOpenOrErr(http.StatusInternalServerError, fmt.Errorf("appsec component not authenticated: %s", resp.Status))
	case resp.StatusCode == http.StatusInternalServerError:
		a.logger.Error("appsec component internal error", zap.String("code", resp.Status), zap.String("appsec_url", a.apiURL))
		return a.failOpenOrErr(http.StatusInternalServerError, fmt.Errorf("appsec component internal error: %s", resp.Status))
	case isTemporarilyUnavailable(resp.StatusCode):
		// such as from a proxy in front of the AppSec component that rate limits
		// or can't reach it
		a.logger.Error("appsec component returned unexpected status", zap.String("code", resp.Status), zap.String("appsec_url", a.apiURL))
		return a.failOpenOrErr(http.StatusServiceUnavailable, fmt.Errorf("appsec component returned unexpected status: %s", resp.Status))
	default:
		// such as the 404 for a wrong path in appsec_url, which means the bouncer
		// is misconfigured
		a.logger.Error("appsec component returned unexpected status", zap.String("code", resp.Status), zap.String("appsec_url", a.apiURL))
		return a.failOpenOrErr(http.StatusInternalServerError, fmt.Errorf("appsec component returned unexpected status: %s", resp.Status))
	}
}

// setAppSecHeaders sets the headers that describe the request to check to the
// AppSec component, and authenticate with it.
func (a *appsec) setAppSecHeaders(req *http.Request, ip, uri, host, verb, userAgent string) {
	req.Header.Set("X-Crowdsec-Appsec-Ip", ip)
	req.Header.Set("X-Crowdsec-Appsec-Uri", uri)
	req.Header.Set("X-Crowdsec-Appsec-Host", host)
	req.Header.Set("X-Crowdsec-Appsec-Verb", verb)
	req.Header.Set("X-Crowdsec-Appsec-Api-Key", a.apiKey)
	req.Header.Set("X-Crowdsec-Appsec-User-Agent", userAgent)
	req.Header.Set("User-Agent", userAgentName)
}

// ping checks whether the AppSec component can be used, by having it check a
// benign request, so that a wrong appsec_url or api_key shows up at startup
// instead of on each request. It works if it responds with a decision, or with
// an empty 204 (a passed_http_code that can't have a body). A failure that may
// resolve by itself, such as an AppSec component that's still starting, is an
// [unreachableError]. Unlike checkRequest, it doesn't update the AppSec
// metrics, and the error it returns can contain the AppSec URL, as it's only
// logged.
func (a *appsec) ping(ctx context.Context) error {
	if a.apiURL == "" {
		return nil // AppSec component not enabled
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.apiURL, http.NoBody)
	if err != nil {
		return fmt.Errorf("invalid appsec component URL: %w", err)
	}
	a.setAppSecHeaders(req, "127.0.0.1", "/", "localhost", http.MethodGet, userAgentName)

	resp, err := a.client.Do(req)
	if err != nil {
		return unreachableError{fmt.Errorf("appsec component unavailable: %w", err)}
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

	_, ok, empty, err := readAppSecResponse(resp)
	if err != nil {
		return unreachableError{fmt.Errorf("reading appsec component response: %w", err)}
	}
	if ok {
		return nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// The AppSec component sends its decision with a 2xx, unless it's a
		// passed_http_code of 204, which can't have a body. Anything else, such
		// as a web page or an empty 200, means appsec_url points somewhere else,
		// and every request would fail, or be allowed without being checked with
		// fail open enabled.
		if isEmptyPass(resp.StatusCode, empty) {
			return nil
		}
		return fmt.Errorf("appsec component responded without a decision: %s", resp.Status)
	}
	if isTemporarilyUnavailable(resp.StatusCode) {
		return unreachableError{fmt.Errorf("appsec component temporarily unavailable: %s", resp.Status)}
	}
	if resp.StatusCode == http.StatusUnauthorized {
		// The AppSec component also responds with 401 when it can't reach the
		// LAPI to check an API key it hasn't cached yet. That's not necessarily
		// temporary, and every request it checks fails until it can.
		return fmt.Errorf("appsec component not authenticated: %s; the api_key is wrong, or the AppSec component can't reach the CrowdSec LAPI to check it", resp.Status)
	}

	return fmt.Errorf("appsec component returned unexpected status: %s", resp.Status)
}

// clientWentAwayError is returned when the downstream client went away during
// the AppSec check, which net/http signals by canceling the request context.
// That's not a problem with the AppSec component, so it's not counted as an
// AppSec error, but the request wasn't checked either, so it must not be
// handled further, also with fail open enabled. The status is 499, as for a
// client that went away while its body was read.
func clientWentAwayError() error {
	return caddyhttp.Error(statusClientClosedRequest, fmt.Errorf("client went away during AppSec check: %w", context.Canceled))
}

// isEmptyPass reports whether a response without a body passes the request.
// The AppSec component sends its decision with any status, except for a
// passed_http_code of 204, which can't have a body, and for its own errors,
// such as a 401 or 500. An empty 200 isn't from the AppSec component, but
// such as from Caddy when no route handles the request.
func isEmptyPass(statusCode int, empty bool) bool {
	return empty && statusCode == http.StatusNoContent
}

// readAppSecResponse reads the decision the AppSec component sends in its
// response body. ok reports whether the body holds one, and empty whether there
// is no body, as for a passed_http_code of 204, which can't have one. The error
// is only for failing to read the body.
func readAppSecResponse(resp *http.Response) (decision appsecResponse, ok, empty bool, err error) {
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return decision, false, false, err
	}
	if len(bytes.TrimSpace(responseBody)) == 0 {
		return decision, false, true, nil
	}

	ok = json.Unmarshal(responseBody, &decision) == nil && decision.Action != ""
	return decision, ok, false, nil
}

// isBodyUnreadable reports whether the request body cannot be buffered before
// forwarding it to the Appsec component. An HTTP/2 or HTTP/3 request without a
// Content-Length (typically a bidirectional gRPC stream) keeps its body open
// for the whole life of the stream and never reaches EOF, so reading it with
// io.ReadAll would block until the request times out and is wrongly turned into
// a 403. This mirrors the reference lua-cs-bouncer behavior, which refuses to
// read the body of an HTTP/2+ request that has no Content-Length.
//
// This function was taken from https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/bouncer.go#L735
func isBodyUnreadable(httpReq *http.Request) bool {
	return httpReq.Body != nil && httpReq.Body != http.NoBody && httpReq.ProtoMajor >= 2 && httpReq.ContentLength < 0
}

// failOpenOrErr returns nil when fail open is enabled, and a
// [caddyhttp.HandlerError] with statusCode otherwise. Caddy sets
// {http.error.status_code} and {http.error.message} only for a HandlerError;
// a plain error leaves both empty, so a handle_errors route that responds with
// the status fails. The AppSec component is a dependency of the bouncer, not
// an upstream it proxies to, so an AppSec component that is temporarily
// unavailable (unreachable, timed out, or a 429, 502, 503 or 504) is a 503,
// and one that fails otherwise (wrong API key, internal error, unexpected
// status) or a misconfigured bouncer is a 500.
func (a *appsec) failOpenOrErr(statusCode int, err error) error {
	if a.failOpen {
		return nil
	}

	return caddyhttp.Error(statusCode, err)
}

// statusClientClosedRequest is the non-standard status code Caddy's
// reverse_proxy reports when the client went away before it was served.
const statusClientClosedRequest = 499

// bodyReadError turns an error reading a request body into a
// [caddyhttp.HandlerError], so that Caddy responds with a status code and
// sets {http.error.status_code} and {http.error.message} for handle_errors
// and the access log; a plain error leaves both empty. An error that already
// is a [caddyhttp.HandlerError], such as the 413 of Caddy's request_body
// handler, keeps its status. A read timeout, such as Caddy's read_body
// timeout, is a 408; the client is still connected and sees it. If the client
// went away, which net/http signals by canceling the request context, the
// status is 499, as in Caddy's reverse_proxy. For HTTP/1, net/http cancels
// the context on a read timeout too, so that's checked first. Any other read
// error, such as a malformed chunked body or an HTTP/2 body shorter than its
// Content-Length, is a 400.
func bodyReadError(ctx context.Context, err error) error {
	statusCode := http.StatusBadRequest
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		statusCode = http.StatusRequestTimeout
	case errors.Is(ctx.Err(), context.Canceled):
		statusCode = statusClientClosedRequest
	}

	return caddyhttp.Error(statusCode, err)
}

func (b *Core) logAppSecStatus() {
	switch {
	case b.appsec.apiURL == "" && b.appSecHandlerUsed.Load():
		// such as when appsec_url is a placeholder for an environment variable
		// that isn't set; the appsec handler then lets every request through
		// without checking it, also with fail open disabled
		b.logger.Warn("a route uses the appsec handler, but appsec_url is empty; requests aren't inspected by AppSec")
	case b.appsec.apiURL == "":
		b.logger.Info("appsec disabled")
	case !b.appSecHandlerUsed.Load():
		// such as when the appsec handler was left out of the routes, or isn't
		// ordered; requests are then not inspected by AppSec at all
		b.logger.Warn("appsec_url is set, but no route uses the appsec handler", zap.String("appsec_url", b.appsec.apiURL))
	default:
		b.logger.Info("appsec enabled")
	}
}
