package ingest

import (
	"context"
	"encoding/json"
	"mime"
	"net/http"

	"github.com/coldman07/SentinelForge/gateway/internal/store"
)

type SensorStore interface {
	RecordHeartbeat(context.Context, store.Heartbeat) error
	Sensors(context.Context) ([]store.Sensor, error)
}

func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	if media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); media != "application/json" {
		http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	var beat store.Heartbeat
	if decoder.Decode(&beat) != nil || ensureSingleJSONValue(decoder) != nil ||
		len(beat.HostID) == 0 || len(beat.HostID) > 256 || len(beat.Version) == 0 || len(beat.Version) > 64 ||
		(beat.OS != "linux" && beat.OS != "windows") {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	if !agentIdentityMatches(r, beat.HostID) {
		http.Error(w, "host identity mismatch", http.StatusForbidden)
		return
	}
	if h.sensors == nil || h.sensors.RecordHeartbeat(r.Context(), beat) != nil {
		http.Error(w, "heartbeat storage unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listSensors(w http.ResponseWriter, r *http.Request) {
	if !h.requireLoopback(w, r) {
		return
	}
	if h.sensors == nil {
		http.Error(w, "sensor store unavailable", http.StatusServiceUnavailable)
		return
	}
	rows, err := h.sensors.Sensors(r.Context())
	if err != nil {
		http.Error(w, "cannot load sensor health", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rows)
}
