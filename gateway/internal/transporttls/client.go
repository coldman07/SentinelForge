// Package transporttls builds fail-closed client TLS configuration for internal services.
package transporttls

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
)

// ClientConfig loads explicit trust and optional mutual-TLS credentials. When
// configured, the server chain must verify and TLS 1.3 is required.
func ClientConfig(caFile, certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile != "" || certFile != "" && keyFile == "" {
		return nil, fmt.Errorf("client TLS certificate and key must be configured together")
	}
	if caFile == "" {
		if certFile != "" {
			return nil, fmt.Errorf("client TLS CA file is required when a client certificate is configured")
		}
		return nil, nil
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read service CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("service CA file %q contains no certificates", caFile)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	if certFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load service client identity: %w", err)
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

// HTTPTransport clones Go's default transport and applies the supplied TLS
// configuration without dropping proxy, dial, or connection-pool defaults.
func HTTPTransport(config *tls.Config) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if config != nil {
		transport.TLSClientConfig = config
	}
	return transport
}
