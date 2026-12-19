package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coldman07/SentinelForge/gateway/internal/bus"
	"github.com/coldman07/SentinelForge/gateway/internal/ingest"
	"github.com/coldman07/SentinelForge/gateway/internal/store"
	"github.com/coldman07/SentinelForge/gateway/internal/transporttls"
)

func main() {
	address := os.Getenv("SF_GATEWAY_ADDR")
	agentAddr := os.Getenv("SF_AGENT_ADDR")
	if address == "" {
		address = "127.0.0.1:8080"
	}
	if agentAddr != "" {
		host, _, err := net.SplitHostPort(address)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			log.Fatal("SF_AGENT_ADDR requires a numeric loopback SF_GATEWAY_ADDR for the console")
		}
	}
	natsURL := os.Getenv("SF_NATS_URL")
	if natsURL == "" {
		natsURL = "nats://127.0.0.1:4222"
	}
	clickHouseURL := os.Getenv("SF_CLICKHOUSE_URL")
	if clickHouseURL == "" {
		clickHouseURL = "http://127.0.0.1:8123"
	}
	clickHouseStore, err := store.NewClickHouseStoreWithTLS(
		clickHouseURL,
		os.Getenv("SF_CLICKHOUSE_USER"),
		os.Getenv("SF_CLICKHOUSE_PASSWORD"),
		os.Getenv("SF_CLICKHOUSE_CA_FILE"),
		os.Getenv("SF_CLICKHOUSE_CERT_FILE"),
		os.Getenv("SF_CLICKHOUSE_KEY_FILE"),
	)
	if err != nil {
		log.Fatal(err)
	}
	publisher, connection, err := bus.Connect(natsURL)
	if err != nil {
		log.Fatal(err)
	}
	defer connection.Drain()

	var consolePublisher ingest.Publisher = publisher
	if agentAddr != "" {
		consolePublisher = nil
	}
	assistant := &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if evidenceAddr := os.Getenv("SF_EVIDENCE_ADDR"); evidenceAddr != "" {
		host, _, err := net.SplitHostPort(evidenceAddr)
		if err != nil || !net.ParseIP(host).IsLoopback() || !strings.HasPrefix(os.Getenv("SF_ASSISTANT_URL"), "https://") {
			log.Fatal("private evidence endpoint requires a numeric loopback address and an HTTPS assistant")
		}
		identity := func(prefix string) *tls.Config {
			cfg, err := transporttls.ClientConfig(os.Getenv(prefix+"_CA_FILE"), os.Getenv(prefix+"_CERT_FILE"), os.Getenv(prefix+"_KEY_FILE"))
			if err != nil || cfg == nil || len(cfg.Certificates) != 1 {
				log.Fatalf("incomplete %s mutual TLS identity: %v", prefix, err)
			}
			return cfg
		}
		transport := transporttls.HTTPTransport(identity("SF_ASSISTANT"))
		transport.Proxy = nil
		assistant.Transport = transport
		id := identity("SF_EVIDENCE")
		evidence := &http.Server{
			Addr: evidenceAddr, Handler: ingest.NewEvidenceHandler(clickHouseStore, clickHouseStore, clickHouseStore),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: id.RootCAs, Certificates: id.Certificates},
		}
		go func() {
			if err := evidence.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
	} else if os.Getenv("SF_ASSISTANT_CERT_FILE") != "" || os.Getenv("SF_ASSISTANT_CA_FILE") != "" || os.Getenv("SF_ASSISTANT_KEY_FILE") != "" {
		log.Fatal("assistant TLS credentials require SF_EVIDENCE_ADDR")
	}
	console := ingest.NewConsole(consolePublisher, clickHouseStore, clickHouseStore, clickHouseStore, assistant)
	server := &http.Server{
		Addr: address,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
			if agentAddr != "" {
				host, _, err := net.SplitHostPort(r.Host)
				if err != nil {
					host = r.Host
				}
				if !net.ParseIP(host).IsLoopback() && host != "localhost" {
					http.Error(w, "invalid console host", http.StatusForbidden)
					return
				}
			}
			if r.URL.Path == "/readyz" && r.Method == http.MethodGet {
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				defer cancel()
				if publisher.Ready(ctx) != nil || clickHouseStore.Ready(ctx) != nil {
					http.Error(w, "dependencies unavailable", http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			console.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("gateway listening on %s", address)
	if agentAddr != "" || os.Getenv("SF_MTLS_REQUIRED") == "true" {
		certFile, keyFile, caFile := os.Getenv("SF_GATEWAY_CERT_FILE"), os.Getenv("SF_GATEWAY_KEY_FILE"), os.Getenv("SF_CLIENT_CA_FILE")
		if certFile == "" || keyFile == "" || caFile == "" {
			log.Fatal("mTLS needs SF_GATEWAY_CERT_FILE, SF_GATEWAY_KEY_FILE, and SF_CLIENT_CA_FILE")
		}
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			log.Fatalf("read client CA: %v", err)
		}
		clientCAs := x509.NewCertPool()
		if !clientCAs.AppendCertsFromPEM(caPEM) {
			log.Fatal("client CA file contains no certificates")
		}
		if agentAddr != "" {
			go func() {
				if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					log.Fatal(err)
				}
			}()
		}
		secure := server
		if agentAddr != "" {
			log.Printf("mTLS agent ingestion listening on %s", agentAddr)
			secure = &http.Server{Addr: agentAddr, Handler: ingest.NewAgentHandler(publisher, clickHouseStore),
				ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
		}
		secure.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
		if err := secure.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
		return
	}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
