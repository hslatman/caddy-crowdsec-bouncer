package bouncer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewTransportKeepsDefaultsExceptHTTP2 guards §4.4: a zero-value
// http.Transport has no proxy support, no dial or TLS handshake timeout and no
// idle connection tuning, so a stalled connection to a LAPI that is still
// starting up consumes the entire request budget instead of failing fast.
// HTTP/2 is the deliberate exception: http.DefaultTransport.Clone() carries
// ForceAttemptHTTP2: true, but this bouncer forces it back off so HTTPS LAPI
// traffic stays on HTTP/1.1 -- the large chunked startup=true dump should not
// silently switch protocols as a side effect of this timeout fix.
func TestNewTransportKeepsDefaultsExceptHTTP2(t *testing.T) {
	tlsConfig := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test only

	transport := newTransport(tlsConfig)

	require.Same(t, tlsConfig, transport.TLSClientConfig)
	require.NotNil(t, transport.Proxy, "proxy support must come from http.DefaultTransport")
	require.NotNil(t, transport.DialContext, "dial timeout must come from http.DefaultTransport")
	require.False(t, transport.ForceAttemptHTTP2, "HTTP/2 must be forced off to keep LAPI traffic on HTTP/1.1")
	require.NotZero(t, transport.TLSHandshakeTimeout)
	require.NotZero(t, transport.IdleConnTimeout)
	require.NotZero(t, transport.MaxIdleConns)
}

// TestNewAPIClientDoesntFollowRedirects guards that the LAPI client doesn't
// follow redirects. The CrowdSec client adds the API key to every request it
// sends, also when following a redirect, so the key would be sent to wherever
// the redirect points, also to another host. The LAPI doesn't redirect.
func TestNewAPIClientDoesntFollowRedirects(t *testing.T) {
	certPath, keyPath := writeClientCertificate(t)
	skipVerify := true

	logger := logrus.New()
	logger.SetOutput(io.Discard)

	tests := []struct {
		name      string
		newServer func(http.Handler) *httptest.Server
		apiKey    string
		certPath  string
		keyPath   string
	}{
		{"api key over http", httptest.NewServer, "test-apikey", "", ""},
		{"api key over https", httptest.NewTLSServer, "test-apikey", "", ""},
		{"client certificate", httptest.NewTLSServer, "", certPath, keyPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var redirected atomic.Bool
			target := tt.newServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				redirected.Store(true)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, "null")
			}))
			t.Cleanup(target.Close)

			redirecting := tt.newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusFound)
			}))
			t.Cleanup(redirecting.Close)

			client, err := NewAPIClient(redirecting.URL, tt.apiKey, "test", "", tt.certPath, tt.keyPath, &skipVerify, logger)
			require.NoError(t, err)

			_, _, err = client.Decisions.List(t.Context(), apiclient.DecisionsListOpts{IPEquals: "127.0.0.1"})
			require.ErrorContains(t, err, "http code 302")
			assert.False(t, redirected.Load(), "the redirect must not be followed")
		})
	}
}

// writeClientCertificate writes a self-signed client certificate and its key
// to PEM files, and returns their paths.
func writeClientCertificate(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-bouncer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	return certPath, keyPath
}
