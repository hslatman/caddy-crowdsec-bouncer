// Copyright 2020 Herman Slatman
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"github.com/hslatman/caddy-crowdsec-bouncer/internal/command"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/core"
)

func init() {
	caddy.RegisterModule(CrowdSec{})
	httpcaddyfile.RegisterGlobalOption("crowdsec", parseCrowdSec)
	command.Register()
}

// CaddyModule returns the Caddy module information.
func (CrowdSec) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "crowdsec",
		New: func() caddy.Module { return new(CrowdSec) },
	}
}

// CrowdSec is a Caddy App that functions as a CrowdSec bouncer. It acts
// as a CrowdSec API client as well as a local cache for CrowdSec decisions,
// which can be used by the HTTP handler and Layer4 matcher to decide if
// a request or connection is allowed or not.
type CrowdSec struct {
	// APIUrl for the CrowdSec Local API. Defaults to http://127.0.0.1:8080/.
	APIUrl string `json:"api_url,omitempty"`
	// APIKey for the CrowdSec Local API.
	APIKey string `json:"api_key"`
	// TickerInterval is the interval the StreamBouncer uses for querying
	// the CrowdSec Local API. Defaults to "60s".
	TickerInterval string `json:"ticker_interval,omitempty"`
	// MetricsInterval is the interval with which the metrics get pushed
	// to the CrowdSec Local API. Disabled by default.
	MetricsInterval caddy.Duration `json:"metrics_interval,omitempty"`
	// EnableStreaming indicates whether the StreamBouncer should be used.
	// If it's false, the LiveBouncer is used. The StreamBouncer keeps
	// CrowdSec decisions in memory, resulting in quicker lookups. The
	// LiveBouncer will perform an API call to your CrowdSec instance.
	// Defaults to true.
	EnableStreaming *bool `json:"enable_streaming,omitempty"`
	// EnableHardFails indicates whether calls to the CrowdSec API should
	// result in hard failures, resulting in Caddy quitting vs.
	// Caddy continuing operation (with a chance of not performing)
	// validations. Defaults to false.
	EnableHardFails *bool `json:"enable_hard_fails,omitempty"`
	// EnableCaddyError indicates whether access denied responses should be
	// propagated as Caddy errors (allowing for custom error pages via handle_errors)
	// instead of writing a raw HTTP response directly. Defaults to false.
	// SECURITY NOTE: Raw writes are optimized for mitigating floods.
	// Delegating to Caddy's error handler increases attack surface if
	// the configured error route executes dynamic logic.
	EnableCaddyError bool `json:"enable_caddy_error,omitempty"`
	// EnableCaddyMetrics enables metrics maintained by the CrowdSec
	// module to be emitted at Caddy's /metrics endpoint.
	EnableCaddyMetrics *bool `json:"enable_caddy_metrics,omitempty"`
	// AppSecUrl is the URL of the AppSec component served by your
	// CrowdSec installation. Disabled by default. It's required when a
	// route uses the appsec handler, unless AppSecFailOpen is enabled.
	AppSecUrl string `json:"appsec_url,omitempty"`
	// AppSecMaxBodySize is the maximum number of request body bytes that
	// will be sent to your AppSec component.
	AppSecMaxBodySize int `json:"appsec_max_body_bytes,omitempty"`
	// AppSecTimeout is the maximum time to wait for a response from the
	// AppSec component. Defaults to 2s. Keep it short relative to
	// acceptable request latency.
	AppSecTimeout caddy.Duration `json:"appsec_timeout,omitempty"`
	// AppSecFailOpen indicates whether requests should be allowed
	// through when the AppSec component can't decide on them: it's
	// unreachable, times out, or responds without a decision (such as a
	// 401, a 500, a 404 for a wrong path, or a 200 with a web page or
	// without a body from something that isn't the AppSec component). When
	// false (the default), such requests fail with a Caddy error that
	// handle_errors routes can respond to: 503 when the AppSec component
	// is temporarily unavailable (unreachable, timed out, or a 429, 502,
	// 503 or 504), 500 otherwise. A block is always enforced, also when its
	// response can't be parsed. It also allows a route to use the appsec
	// handler while AppSecUrl is empty, in which case requests aren't
	// checked at all; when false, such a config is rejected.
	AppSecFailOpen *bool `json:"appsec_fail_open,omitempty"`
	// LAPITimeout is the maximum time to wait for a response from the
	// CrowdSec Local API. Defaults to 10s. It applies to delta decision
	// pulls, live lookups and metrics pushes; the startup decision pull gets
	// a larger derived budget, because it is a full dump rather than a
	// request-path call.
	LAPITimeout caddy.Duration `json:"lapi_timeout,omitempty"`

	ctx    caddy.Context
	logger *zap.Logger
	core   *core.Core
}

// Provision sets up the CrowdSec app.
func (c *CrowdSec) Provision(ctx caddy.Context) error {
	c.ctx = ctx
	c.logger = ctx.Logger(c)
	defer func() {
		_ = c.logger.Sync()
	}()

	repl := caddy.NewReplacer() // create replacer with the default, global replacement functions, including ".env" env var reading
	c.APIUrl = repl.ReplaceKnown(c.APIUrl, "")
	c.APIKey = repl.ReplaceKnown(c.APIKey, "")
	c.TickerInterval = repl.ReplaceKnown(c.TickerInterval, "")
	c.AppSecUrl = repl.ReplaceKnown(c.AppSecUrl, "")

	if c.APIUrl == "" {
		c.APIUrl = "http://127.0.0.1:8080/"
	}
	if c.TickerInterval == "" {
		c.TickerInterval = "60s"
	}

	var registry *prometheus.Registry
	if c.enableCaddyMetrics() {
		registry = ctx.GetMetricsRegistry()
	}

	instance, err := core.New(core.Config{
		APIKey:               c.APIKey,
		APIURL:               c.APIUrl,
		StreamingEnabled:     c.isStreamingEnabled(),
		AppSecURL:            c.AppSecUrl,
		AppSecMaxBodySize:    c.appSecMaxBodySize(),
		AppSecTimeout:        c.appSecTimeout(),
		AppSecFailOpen:       c.isAppSecFailOpenEnabled(),
		TickerInterval:       c.tickerInterval(),
		LAPITimeout:          c.lapiTimeout(),
		ShouldFailHard:       c.shouldFailHard(),
		Logger:               c.logger,
		CaddyMetricsRegistry: registry,
		MetricsInterval:      c.metricsInterval(),
	})
	if err != nil {
		return err
	}

	c.core = instance

	return nil
}

// Validate ensures the app's configuration is valid.
func (c *CrowdSec) Validate() error {
	if c.APIKey == "" {
		return errors.New("crowdsec API key must not be empty")
	}
	if c.core == nil {
		return errors.New("core instance not available due to (potential) misconfiguration")
	}
	if err := c.checkModules(); err != nil {
		return fmt.Errorf("failed checking CrowdSec modules: %w", err)
	}
	if interval := c.TickerInterval; interval != "" {
		d, err := time.ParseDuration(interval)
		if err != nil {
			return fmt.Errorf("invalid ticker interval %q", interval)
		}
		if d <= 0 {
			return errors.New("ticker interval must be positive")
		}
	}
	if err := c.validateLAPITimeout(); err != nil {
		return err
	}
	if err := c.validateAppSecURL(); err != nil {
		return err
	}

	return nil
}

const (
	appSecHandlerName = "http.handlers.appsec"
	httpHandlerName   = "http.handlers.crowdsec"
	matcherName       = "layer4.matchers.crowdsec"
)

var crowdSecModules = []string{httpHandlerName, appSecHandlerName, matcherName}

func (c *CrowdSec) checkModules() error {
	modules, err := matchModules(crowdSecModules...)
	if err != nil {
		return fmt.Errorf("failed retrieving CrowdSec modules: %w", err)
	}

	layer4, err := matchModules("layer4")
	if err != nil {
		return fmt.Errorf("failed retrieving layer4 module: %w", err)
	}

	hasLayer4 := len(layer4) > 0
	switch {
	case hasLayer4 && len(modules) == 0:
		c.logger.Warn(fmt.Sprintf("%s and %s modules are not available", httpHandlerName, matcherName))
	case hasLayer4 && hasModule(modules, matcherName) && !hasModule(modules, httpHandlerName):
		c.logger.Warn(fmt.Sprintf("%s module is not available", httpHandlerName))
	case hasLayer4 && hasModule(modules, httpHandlerName) && !hasModule(modules, matcherName):
		c.logger.Warn(fmt.Sprintf("%s module is not available", matcherName))
	case len(modules) == 0:
		c.logger.Warn(fmt.Sprintf("%s module is not available", httpHandlerName))
	}

	// check if running combined with docker_proxy, and trigger warning log if event throttle interval is low
	if dockerProxy, err := matchModules("docker_proxy"); err == nil && len(dockerProxy) > 0 && c.isStreamingEnabled() {
		if dockerProxyUsesLowEventThrottleInterval() {
			c.logger.Warn("using docker_proxy module with a low event throttle interval (<2s) can result in errors; see https://github.com/hslatman/caddy-crowdsec-bouncer/issues/61")
		}
	}

	return nil
}

func dockerProxyUsesLowEventThrottleInterval() bool {
	if v := os.Getenv("CADDY_DOCKER_EVENT_THROTTLE_INTERVAL"); v != "" {
		if interval, err := time.ParseDuration(v); err == nil {
			return interval < 2*time.Second
		}
	}

	return true
}

type moduleInfo struct {
	caddyModuleID string
	standard      bool
	goModule      *debug.Module
	err           error
}

func hasModule(modules []moduleInfo, moduleIdentifier string) bool {
	for _, m := range modules {
		if m.caddyModuleID == moduleIdentifier {
			return true
		}
	}
	return false
}

func matchModules(moduleIdentifiers ...string) (modules []moduleInfo, err error) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		err = errors.New("no build info")
		return
	}

	for _, modID := range caddy.Modules() {
		if !slices.Contains(moduleIdentifiers, modID) {
			continue
		}

		modInfo, err := caddy.GetModule(modID)
		if err != nil {
			modules = append(modules, moduleInfo{caddyModuleID: modID, err: err})
			continue
		}

		// to get the Caddy plugin's version info, we need to know
		// the package that the Caddy module's value comes from; we
		// can use reflection but we need a non-pointer value (I'm
		// not sure why), and since New() should return a pointer
		// value, we need to dereference it first
		iface := any(modInfo.New())
		if rv := reflect.ValueOf(iface); rv.Kind() == reflect.Pointer {
			iface = reflect.New(reflect.TypeOf(iface).Elem()).Elem().Interface()
		}
		modPkgPath := reflect.TypeOf(iface).PkgPath()

		// now we find the Go module that the Caddy module's package
		// belongs to; we assume the Caddy module package path will
		// be prefixed by its Go module path, and we will choose the
		// longest matching prefix in case there are nested modules
		var matched *debug.Module
		for _, dep := range bi.Deps {
			if strings.HasPrefix(modPkgPath, dep.Path) {
				if matched == nil || len(dep.Path) > len(matched.Path) {
					matched = dep
				}
			}
		}

		standard := strings.HasPrefix(modPkgPath, caddy.ImportPath)
		modules = append(modules, moduleInfo{caddyModuleID: modID, standard: standard, goModule: matched})
	}
	return
}

func (c *CrowdSec) Cleanup() error {
	if err := c.core.Shutdown(); err != nil {
		return fmt.Errorf("failed cleaning up: %w", err)
	}

	if c.logger == nil {
		return nil
	}

	_ = c.logger.Sync()

	return nil
}

// Start starts the CrowdSec Caddy app
func (c *CrowdSec) Start() error {
	if err := c.core.Init(); err != nil {
		return err
	}

	c.core.Run(context.Background())

	return nil
}

// Stop stops the CrowdSec Caddy app
func (c *CrowdSec) Stop() error {
	return c.core.Shutdown()
}

// IsAllowed is used by the CrowdSec HTTP handler to check if
// an IP is allowed to perform a request.
func (c *CrowdSec) IsAllowed(ctx context.Context, ip netip.Addr) (bool, *models.Decision, error) {
	return c.core.IsAllowed(ctx, ip, false, "")
}

// MarkAppSecHandlerUsed records that an AppSec handler uses the CrowdSec app,
// so that AppSec is only checked at startup when something uses it. The
// AppSec handler calls it when it's provisioned, which is before the app
// starts, and after the app is provisioned, as it gets the app through
// [caddy.Context.App]. It returns an error when the app isn't provisioned, or
// when appsec_url is empty with fail open disabled, which fails provisioning
// of the handler, so that the config is rejected.
func (c *CrowdSec) MarkAppSecHandlerUsed() error {
	if c.core == nil {
		// a bug: without it, AppSec wouldn't be checked at startup, and a
		// misleading warning that no route uses the handler would be logged
		return errors.New("crowdsec app not provisioned")
	}
	if c.AppSecUrl == "" && !c.isAppSecFailOpenEnabled() {
		// The handler would let every request through without checking it,
		// which is what fail open is for. It's likely a mistake, such as an
		// environment variable that isn't set, as placeholders in appsec_url
		// are replaced when the app is provisioned.
		return errors.New("a route uses the appsec handler, but appsec_url is empty; set appsec_url, or enable appsec_fail_open to let requests through without AppSec checking them")
	}
	c.core.MarkAppSecHandlerUsed()

	return nil
}

// CheckRequest checks the incoming request against AppSec.
func (c *CrowdSec) CheckRequest(ctx context.Context, r *http.Request) error {
	return c.core.CheckRequest(ctx, r)
}

func (c *CrowdSec) IncrementProcessedRequests(ctx context.Context, server, module string, isIPv6 bool) context.Context {
	return c.core.IncrementProcessedRequests(ctx, server, module, isIPv6)
}

func (c *CrowdSec) IncrementBlockedRequests(server, origin, remediation string, isIPv6 bool) {
	c.core.IncrementBlockedRequests(server, origin, remediation, isIPv6)
}

func (c *CrowdSec) metricsInterval() time.Duration {
	return time.Duration(c.MetricsInterval)
}

func (c *CrowdSec) tickerInterval() time.Duration {
	if interval := c.TickerInterval; interval != "" {
		if d, err := time.ParseDuration(interval); err == nil {
			return d
		}
	}

	return 60 * time.Second // return the default in case parsing fails
}

func (c *CrowdSec) enableCaddyMetrics() bool {
	return c.EnableCaddyMetrics != nil && *c.EnableCaddyMetrics
}

func (c *CrowdSec) appSecTimeout() time.Duration {
	if c.AppSecTimeout == 0 {
		return 2 * time.Second
	}

	return time.Duration(c.AppSecTimeout)
}

func (c *CrowdSec) lapiTimeout() time.Duration {
	if c.LAPITimeout == 0 {
		return 10 * time.Second
	}

	return time.Duration(c.LAPITimeout)
}

// validateLAPITimeout rejects a negative lapi_timeout. Zero cannot be rejected
// here because it is indistinguishable from "unset" in JSON; the Caddyfile
// parser rejects a non-positive literal at parse time instead.
func (c *CrowdSec) validateLAPITimeout() error {
	if c.LAPITimeout < 0 {
		return errors.New("lapi timeout must be positive")
	}

	return nil
}

// validateAppSecURL rejects an appsec_url that a request can't be made to, so
// that it's caught when the config is loaded, also by caddy validate, instead
// of failing every request that the AppSec handler checks.
func (c *CrowdSec) validateAppSecURL() error {
	if c.AppSecUrl == "" {
		return nil // AppSec disabled
	}

	u, err := url.Parse(c.AppSecUrl)
	if err != nil {
		return fmt.Errorf("invalid appsec_url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("invalid appsec_url %q: scheme must be http or https", c.AppSecUrl)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid appsec_url %q: host must not be empty", c.AppSecUrl)
	}

	return nil
}

func (c *CrowdSec) isAppSecFailOpenEnabled() bool {
	return c.AppSecFailOpen != nil && *c.AppSecFailOpen
}

func (c *CrowdSec) appSecMaxBodySize() int {
	return c.AppSecMaxBodySize
}

func (c *CrowdSec) isStreamingEnabled() bool {
	return c.EnableStreaming == nil || *c.EnableStreaming
}

func (c *CrowdSec) shouldFailHard() bool {
	return c.EnableHardFails != nil && *c.EnableHardFails
}

// Interface guards
var (
	_ caddy.Module       = (*CrowdSec)(nil)
	_ caddy.App          = (*CrowdSec)(nil)
	_ caddy.Provisioner  = (*CrowdSec)(nil)
	_ caddy.Validator    = (*CrowdSec)(nil)
	_ caddy.CleanerUpper = (*CrowdSec)(nil)
)
