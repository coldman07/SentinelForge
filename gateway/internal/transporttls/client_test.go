package transporttls

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestClientConfigTrustsConfiguredCAAndRequiresTLS13(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	caPath := filepath.Join(t.TempDir(), "service-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := ClientConfig(caPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if config == nil || config.MinVersion != tls.VersionTLS13 || config.RootCAs == nil {
		t.Fatalf("unexpected TLS config: %+v", config)
	}

	response, err := (&http.Client{Transport: HTTPTransport(config)}).Get(server.URL)
	if err != nil {
		t.Fatalf("HTTPS request with configured CA failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
}

func TestClientConfigRejectsIncompleteOrInvalidTrust(t *testing.T) {
	if _, err := ClientConfig("", "client.crt", ""); err == nil {
		t.Fatal("ClientConfig accepted a certificate without its key")
	}
	if _, err := ClientConfig("missing-ca.pem", "", ""); err == nil {
		t.Fatal("ClientConfig accepted a missing CA file")
	}
	caPath := filepath.Join(t.TempDir(), "invalid-ca.pem")
	if err := os.WriteFile(caPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ClientConfig(caPath, "", ""); err == nil {
		t.Fatal("ClientConfig accepted a CA file without certificates")
	}
}
