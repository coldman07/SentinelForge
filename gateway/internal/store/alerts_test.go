package store

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInsertAlertPreservesEngineForSharedEvent(t *testing.T) {
	type row struct {
		EventID string  `json:"event_id"`
		Engine  *string `json:"detection_type"`
		Alert   string  `json:"alert_json"`
	}
	rows := make(chan row, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var stored row
		if err := json.NewDecoder(r.Body).Decode(&stored); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rows <- stored
	}))
	defer server.Close()
	store, err := NewClickHouseStore(server.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"", "ueba"} {
		alert := `{"event_id":"same","event":{"event_id":"same","host":{"host_id":"lab"},"timestamp":"2026-01-01T12:00:00Z"},`
		if engine != "" {
			alert += `"detection_type":"ueba",`
		}
		alert += `"matches":[{"rule_id":"test"}]}`
		if err := store.InsertAlert(context.Background(), []byte(alert)); err != nil {
			t.Fatal(err)
		}
		got := <-rows
		if got.EventID != "same" || got.Engine == nil || *got.Engine != engine || got.Alert != alert {
			t.Fatalf("wrong engine key or evidence for %q: %+v", engine, got)
		}
	}
}
