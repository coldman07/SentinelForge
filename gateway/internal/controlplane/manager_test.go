package controlplane

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestOPAHTTPClientUsesConfiguredTrustForHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	caPath := filepath.Join(t.TempDir(), "opa-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	listenerAddress := server.Listener.Addr().String()
	endpoint := fmt.Sprintf("https://example.com:%d", server.Listener.Addr().(*net.TCPAddr).Port)
	t.Setenv("SF_OPA_CA_FILE", caPath)
	t.Setenv("SF_OPA_CERT_FILE", "")
	t.Setenv("SF_OPA_KEY_FILE", "")

	client, err := newOPAHTTPClient(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport)
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS minimum = %d, want TLS 1.3", transport.TLSClientConfig.MinVersion)
	}
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listenerAddress)
	}
	response, err := client.Get(endpoint)
	if err != nil {
		t.Fatalf("HTTPS request with configured OPA CA failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
}

func TestOPAHTTPClientFailsClosedOnTLSConfigurationError(t *testing.T) {
	t.Setenv("SF_OPA_CA_FILE", "missing-opa-ca.pem")
	t.Setenv("SF_OPA_CERT_FILE", "")
	t.Setenv("SF_OPA_KEY_FILE", "")
	if _, err := newOPAHTTPClient("https://opa.example:8181"); err == nil {
		t.Fatal("newOPAHTTPClient accepted an unreadable configured CA")
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	caPath := filepath.Join(t.TempDir(), "opa-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SF_OPA_CA_FILE", caPath)
	if _, err := newOPAHTTPClient("http://opa:8181"); err == nil {
		t.Fatal("newOPAHTTPClient accepted TLS credentials with an HTTP endpoint")
	}
}
