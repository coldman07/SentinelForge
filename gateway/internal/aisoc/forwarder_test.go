package aisoc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testAlert = `{"event_id":"evt-123","event":{"event_id":"evt-123","timestamp":"2026-11-13T10:00:00Z","host":{"host_id":"endpoint-01"},"category":"process","action":"create","process":{"name":"powershell.exe","command_line":"powershell.exe -enc ..."},"user":{"name":"analyst-test"}},"matches":[{"rule_id":"rule-low","title":"Low signal","level":"informational","tags":[]},{"rule_id":"rule-critical","title":"Critical signal","level":"critical","tags":["attack.execution"]}]}`

func TestNewFromEnvUsesGenericSentinelForgeConnectorDefaults(t *testing.T) {
	t.Setenv("SF_AISOC_INGEST_URL", "http://localhost:8081/v1/ingest/batch")
	t.Setenv("SF_AISOC_INGEST_TOKEN", "test-token")
	t.Setenv("SF_AISOC_CONNECTOR_ID", "")
	t.Setenv("SF_AISOC_CONNECTOR_TYPE", "")

	forwarder, err := NewFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if forwarder == nil || forwarder.connector != "sentinelforge" || forwarder.connectorType != "sentinelforge" {
		t.Fatalf("forwarder defaults = %+v", forwarder)
	}
}

func TestNewFromEnvRejectsPartialConfiguration(t *testing.T) {
	t.Setenv("SF_AISOC_INGEST_URL", "http://localhost:8081/v1/ingest/batch")
	t.Setenv("SF_AISOC_INGEST_TOKEN", "")
	if _, err := NewFromEnv(); err == nil {
		t.Fatal("NewFromEnv() succeeded with a URL but no token")
	}
}

func TestForwardAlertSendsAiSOCBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/ingest/batch" {
			t.Errorf("request = %s %s, want POST /v1/ingest/batch", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-ingest-token" {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		var body struct {
			ConnectorID   string `json:"connector_id"`
			ConnectorType string `json:"connector_type"`
			SourceFormat  string `json:"source_format"`
			Events        []struct {
				EventID  string          `json:"event_id"`
				Severity string          `json:"severity"`
				Title    string          `json:"title"`
				Host     string          `json:"host"`
				Matches  []match         `json:"sentinelforge_matches"`
				Event    json.RawMessage `json:"sentinelforge_event"`
			} `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.ConnectorID != "sf-prod" || body.ConnectorType != "sentinelforge" || body.SourceFormat != "json" {
			t.Errorf("connector metadata = %+v", body)
		}
		if len(body.Events) != 1 {
			t.Fatalf("event count = %d, want 1", len(body.Events))
		}
		got := body.Events[0]
		if got.EventID != "evt-123" || got.Severity != "high" || got.Host != "endpoint-01" {
			t.Errorf("forwarded event summary = %+v", got)
		}
		if !strings.Contains(got.Title, "Critical signal") || len(got.Matches) != 2 || !json.Valid(got.Event) {
			t.Errorf("forwarded evidence is incomplete: %+v", got)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	forwarder, err := New(server.URL+"/v1/ingest/batch", "test-ingest-token", "sf-prod", "sentinelforge")
	if err != nil {
		t.Fatal(err)
	}
	if err := forwarder.ForwardAlert(context.Background(), []byte(testAlert)); err != nil {
		t.Fatalf("ForwardAlert() error = %v", err)
	}
}

func TestForwardAlertReturnsErrorForRejectedIngest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	forwarder, err := New(server.URL, "bad-token", "sf-prod", "edr")
	if err != nil {
		t.Fatal(err)
	}
	if err := forwarder.ForwardAlert(context.Background(), []byte(testAlert)); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("ForwardAlert() error = %v, want HTTP 401", err)
	}
}

func TestForwardAlertRejectsInvalidEnvelope(t *testing.T) {
	forwarder, err := New("http://localhost:8081/v1/ingest/batch", "token", "sf-prod", "edr")
	if err != nil {
		t.Fatal(err)
	}
	if err := forwarder.ForwardAlert(context.Background(), []byte(`{"event_id":"evt-123"}`)); err == nil {
		t.Fatal("ForwardAlert() succeeded with an incomplete alert")
	}
}
