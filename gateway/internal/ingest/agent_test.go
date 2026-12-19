package ingest

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAgentBoundary(t *testing.T) {
	t.Setenv("SF_TRUST_LOOPBACK_HOST_HEADER", "true")
	for _, tc := range []struct {
		method, path, identity string
		status                 int
	}{
		{"POST", "/v1/events", "", 403},
		{"POST", "/v1/events", "another-host", 403},
		{"POST", "/v1/events", "win-lab-01", 202},
		{"GET", "/v1/events", "win-lab-01", 405},
		{"GET", "/v1/overview", "win-lab-01", 404},
		{"GET", "/v1/audit", "win-lab-01", 404},
		{"GET", "/", "win-lab-01", 404},
	} {
		p := &recordingPublisher{}
		r := httptest.NewRequest(tc.method, "https://localhost"+tc.path, strings.NewReader(validProcessEvent))
		r.Header.Set("Content-Type", "application/json")
		if tc.identity != "" {
			u, _ := url.Parse("urn:sentinelforge:host:" + tc.identity)
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{URIs: []*url.URL{u}}}}}
		}
		w := httptest.NewRecorder()
		NewAgentHandler(p, nil).ServeHTTP(w, r)
		if w.Code != tc.status || (p.calls == 1) != (tc.status == 202) {
			t.Errorf("%+v: received status %d, published %d events", tc, w.Code, p.calls)
		}
	}
}

func TestBatchBoundary(t *testing.T) {
	u, _ := url.Parse("urn:sentinelforge:host:win-lab-01")
	for _, tc := range []struct {
		body          string
		status, calls int
	}{
		{"[" + validProcessEvent + "," + validProcessEvent + "]", 202, 2},
		{"[" + validProcessEvent + "," + strings.ReplaceAll(validProcessEvent, "win-lab-01", "other") + "]", 403, 0},
		{"[]", 400, 0},
		{"[" + strings.Repeat(validProcessEvent+",", 64) + validProcessEvent + "]", 400, 0},
		{"[" + validProcessEvent + "] {}", 400, 0},
	} {
		p := &recordingPublisher{}
		r := httptest.NewRequest("POST", "https://localhost/v1/events/batch", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{URIs: []*url.URL{u}}}}}
		w := httptest.NewRecorder()
		NewAgentHandler(p, nil).ServeHTTP(w, r)
		if w.Code != tc.status || p.calls != tc.calls {
			t.Errorf("expected %d/%d got %d/%d", tc.status, tc.calls, w.Code, p.calls)
		}
	}
}

func TestConsoleBoundary(t *testing.T) {
	h := NewHandler(nil)
	for _, tc := range []struct {
		method, path, ip string
		status           int
	}{
		{"POST", "/v1/events", "127.0.0.1:123", 405},
		{"GET", "/v1/overview", "192.0.2.1:123", 403},
		{"GET", "/v1/overview?hours=2161", "127.0.0.1:123", 400},
		{"GET", "/v1/overview?hours=1&offset=-1", "127.0.0.1:123", 400},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = tc.ip
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%+v: status %d", tc, w.Code)
		}
	}
}
