package ingest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coldman07/SentinelForge/gateway/internal/controlplane"
	"github.com/coldman07/SentinelForge/gateway/internal/dashboard"
	"github.com/coldman07/SentinelForge/gateway/internal/store"
)

const maxEventBytes = 1 << 20
const maxAssistantRequestBytes = 64 << 10
const maxAssistantResponseBytes = 2 << 20

// Publisher is implemented by the event-bus integration. Publish must return
// only after it has accepted responsibility for the event.
type Publisher interface {
	Publish(event Event) error
}

// EventReader provides recent stored events to the local dashboard.
type EventReader interface {
	ListRecentEvents(ctx context.Context, limit int, filter store.Filter) ([]store.EventSummary, error)
	Overview(ctx context.Context, hours int) (store.Overview, error)
}

// AlertReader provides recent stored detections to the local dashboard.
type AlertReader interface {
	ListRecentAlerts(ctx context.Context, limit int, filter store.Filter) ([]store.AlertSummary, error)
}

// IncidentReader provides current incident snapshots to the local dashboard and assistant.
type IncidentReader interface {
	ListRecentIncidents(ctx context.Context, limit int, filter store.Filter) ([]store.IncidentSummary, error)
}

// Event is the JSON representation of sentinelforge.events.v1.Event. The
// protobuf contract remains authoritative for the eventual gRPC transport.
type Event struct {
	EventID        string          `json:"event_id"`
	Timestamp      string          `json:"timestamp"`
	Host           Host            `json:"host"`
	Category       string          `json:"category"`
	Action         string          `json:"action"`
	SchemaVersion  string          `json:"schema_version"`
	CorrelationID  string          `json:"correlation_id,omitempty"`
	User           User            `json:"user,omitempty"`
	Raw            RawSource       `json:"raw,omitempty"`
	Process        json.RawMessage `json:"process,omitempty"`
	Authentication json.RawMessage `json:"authentication,omitempty"`
	File           json.RawMessage `json:"file,omitempty"`
	Service        json.RawMessage `json:"service,omitempty"`
	Persistence    json.RawMessage `json:"persistence,omitempty"`
	Network        json.RawMessage `json:"network,omitempty"`
}

type Host struct {
	HostID       string `json:"host_id"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
}

type User struct {
	Name      string `json:"name"`
	SID       string `json:"sid"`
	Privilege string `json:"privilege"`
}

type RawSource struct {
	Source   string `json:"source"`
	Provider string `json:"provider"`
}

type Handler struct {
	publisher       Publisher
	eventReader     EventReader
	alertReader     AlertReader
	incidentReader  IncidentReader
	assistantURL    string
	assistantClient *http.Client
	requireIdentity bool
	sensors         SensorStore
}

func NewHandler(publisher Publisher) http.Handler {
	return NewHandlerWithData(publisher, nil, nil)
}

func NewHandlerWithEvents(publisher Publisher, eventReader EventReader) http.Handler {
	return NewHandlerWithData(publisher, eventReader, nil)
}

func NewHandlerWithData(publisher Publisher, eventReader EventReader, alertReader AlertReader) http.Handler {
	return NewHandlerWithServices(publisher, eventReader, alertReader, nil)
}

func NewHandlerWithServices(publisher Publisher, eventReader EventReader, alertReader AlertReader, incidentReader IncidentReader) http.Handler {
	return NewConsole(publisher, eventReader, alertReader, incidentReader, &http.Client{Timeout: 90 * time.Second})
}

func NewConsole(publisher Publisher, eventReader EventReader, alertReader AlertReader, incidentReader IncidentReader, assistant *http.Client) http.Handler {
	assistantURL := os.Getenv("SF_ASSISTANT_URL")
	if assistantURL == "" {
		assistantURL = "http://127.0.0.1:8090"
	}
	h := &Handler{
		publisher:       publisher,
		eventReader:     eventReader,
		alertReader:     alertReader,
		incidentReader:  incidentReader,
		assistantURL:    strings.TrimRight(assistantURL, "/"),
		assistantClient: assistant,
	}
	h.sensors, _ = eventReader.(SensorStore)
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", dashboard.Handler())
	mux.Handle("GET /assets/", dashboard.Handler())
	mux.HandleFunc("GET /healthz", h.health)
	mux.HandleFunc("GET /v1/events", h.events)
	mux.HandleFunc("GET /v1/alerts", h.alerts)
	mux.HandleFunc("GET /v1/incidents", h.incidents)
	mux.HandleFunc("GET /v1/overview", h.overview)
	mux.HandleFunc("GET /v1/sensors", h.listSensors)
	mux.HandleFunc("POST /v1/assistant/investigate", h.assistantProxy("/v1/investigate"))
	mux.HandleFunc("POST /v1/assistant/explain-alert", h.assistantProxy("/v1/explain-alert"))
	mux.HandleFunc("POST /v1/assistant/investigate-incident", h.assistantProxy("/v1/investigate-incident"))
	if publisher != nil {
		mux.HandleFunc("POST /v1/events", h.ingest)
	}
	controlplane.NewFromEnv().Mount(mux)
	return mux
}

// The assistant's certificate grants read access only to these three APIs.
func NewEvidenceHandler(events EventReader, alerts AlertReader, incidents IncidentReader) http.Handler {
	h := &Handler{eventReader: events, alertReader: alerts, incidentReader: incidents}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/events", h.events)
	mux.HandleFunc("GET /v1/alerts", h.alerts)
	mux.HandleFunc("GET /v1/incidents", h.incidents)
	return mux
}

// NewAgentHandler is the only handler exposed on the dedicated mTLS listener.
// Keep this separate from the console even when a client supplies a local Host.
func NewAgentHandler(publisher Publisher, sensors SensorStore) http.Handler {
	h := &Handler{publisher: publisher, requireIdentity: true, sensors: sensors}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", h.ingest)
	mux.HandleFunc("POST /v1/events/batch", h.ingest)
	mux.HandleFunc("POST /v1/heartbeat", h.heartbeat)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-SentinelForge-Host")
		if id == "" || !agentIdentityMatches(r, id) {
			http.Error(w, "agent certificate does not identify this host", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// Bound memory for concurrent decoders, including HTTP/2 streams.
	slots := make(chan struct{}, 64)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			mux.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "ingestion busy", http.StatusTooManyRequests)
		}
	})
}

func agentIdentityMatches(r *http.Request, hostID string) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return false
	}
	for _, uri := range r.TLS.VerifiedChains[0][0].URIs {
		if uri.String() == "urn:sentinelforge:host:"+hostID {
			return true
		}
	}
	return false
}

func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) overview(w http.ResponseWriter, r *http.Request) {
	if !h.requireLoopback(w, r) {
		return
	}
	filter, ok := requestedFilter(w, r)
	if !ok {
		return
	}
	if h.eventReader == nil {
		http.Error(w, "event store is not configured", http.StatusServiceUnavailable)
		return
	}
	if filter.Hours == 0 {
		filter.Hours = 24
	}
	data, err := h.eventReader.Overview(r.Context(), filter.Hours)
	if err != nil {
		log.Printf("overview: %v", err)
		http.Error(w, "could not load overview", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(struct {
		store.Overview
		LabExamples bool `json:"lab_examples,omitempty"`
	}{data, h.labExamplesEnabled()})
}

func (h *Handler) labExamplesEnabled() bool {
	return h.publisher != nil && os.Getenv("SF_LAB_EXAMPLES") == "true"
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	if !h.requireLoopback(w, r) {
		return
	}
	if h.eventReader == nil {
		http.Error(w, "event store is not configured", http.StatusServiceUnavailable)
		return
	}
	limit, ok := requestedLimit(w, r)
	if !ok {
		return
	}
	filter, ok := requestedFilter(w, r)
	if !ok {
		return
	}
	events, err := h.eventReader.ListRecentEvents(r.Context(), limit, filter)
	if err != nil {
		http.Error(w, "could not load event records", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(events); err != nil {
		return
	}
}

func (h *Handler) alerts(w http.ResponseWriter, r *http.Request) {
	if !h.requireLoopback(w, r) {
		return
	}
	if h.alertReader == nil {
		http.Error(w, "alert store is not configured", http.StatusServiceUnavailable)
		return
	}
	limit, ok := requestedLimit(w, r)
	if !ok {
		return
	}
	filter, ok := requestedFilter(w, r)
	if !ok {
		return
	}
	alerts, err := h.alertReader.ListRecentAlerts(r.Context(), limit, filter)
	if err != nil {
		http.Error(w, "could not load alert records", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(alerts); err != nil {
		return
	}
}

func (h *Handler) incidents(w http.ResponseWriter, r *http.Request) {
	if !h.requireLoopback(w, r) {
		return
	}
	if h.incidentReader == nil {
		http.Error(w, "incident store is not configured", http.StatusServiceUnavailable)
		return
	}
	limit, ok := requestedLimit(w, r)
	if !ok {
		return
	}
	filter, ok := requestedFilter(w, r)
	if !ok {
		return
	}
	incidents, err := h.incidentReader.ListRecentIncidents(r.Context(), limit, filter)
	if err != nil {
		http.Error(w, "could not load incident records", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(incidents); err != nil {
		return
	}
}

func (h *Handler) assistantProxy(assistantPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.requireLoopback(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAssistantRequestBytes))
		if err != nil {
			http.Error(w, "assistant request is too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.assistantURL+assistantPath, bytes.NewReader(body))
		if err != nil {
			http.Error(w, "could not prepare assistant request", http.StatusInternalServerError)
			return
		}
		request.Header.Set("Content-Type", "application/json")
		if token := os.Getenv("SF_ASSISTANT_BEARER_TOKEN"); token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := h.assistantClient.Do(request)
		if err != nil {
			http.Error(w, "assistant service is unavailable", http.StatusServiceUnavailable)
			return
		}
		defer response.Body.Close()
		responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxAssistantResponseBytes+1))
		if err != nil {
			http.Error(w, "could not read assistant response", http.StatusBadGateway)
			return
		}
		if len(responseBody) > maxAssistantResponseBytes {
			http.Error(w, "assistant response is too large", http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		contentType := response.Header.Get("Content-Type")
		if contentType == "" {
			contentType = "application/json; charset=utf-8"
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(responseBody)
	}
}

func (h *Handler) requireLoopback(w http.ResponseWriter, r *http.Request) bool {
	if isLoopbackRequest(r) {
		return true
	}
	if token := os.Getenv("SF_INTERNAL_API_BEARER_TOKEN"); token != "" {
		authorization := r.Header.Get("Authorization")
		provided, hasBearer := strings.CutPrefix(authorization, "Bearer ")
		if hasBearer && subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1 {
			return true
		}
	}
	http.Error(w, "dashboard data is available from this machine only", http.StatusForbidden)
	return false
}

func requestedFilter(w http.ResponseWriter, r *http.Request) (store.Filter, bool) {
	q := r.URL.Query()
	f := store.Filter{Host: q.Get("host"), Query: q.Get("q"), Group: q.Get("group")}
	var err error
	if q.Has("hours") {
		f.Hours, err = strconv.Atoi(q.Get("hours"))
		if err != nil || f.Hours < 1 || f.Hours > 2160 {
			http.Error(w, "hours must be between 1 and 2160", http.StatusBadRequest)
			return f, false
		}
	}
	if q.Has("offset") {
		f.Offset, err = strconv.Atoi(q.Get("offset"))
	}
	if err != nil || f.Offset < 0 || f.Offset > 100000 || len(f.Query) > 512 || len(f.Host) > 256 ||
		len(f.Group) > 32 || (r.URL.Path == "/v1/incidents" && f.Host != "") {
		http.Error(w, "invalid record filter", http.StatusBadRequest)
		return f, false
	}
	return f, true
}

func requestedLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	limit := 100
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 {
			http.Error(w, "limit must be a positive integer", http.StatusBadRequest)
			return 0, false
		}
		if parsed < limit {
			limit = parsed
		}
	}
	return limit, true
}

func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.Trim(r.RemoteAddr, "[]")
	}
	address := net.ParseIP(host)
	if address != nil && address.IsLoopback() {
		return true
	}
	if os.Getenv("SF_TRUST_LOOPBACK_HOST_HEADER") != "true" {
		return false
	}
	requestHost, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		requestHost = strings.Trim(r.Host, "[]")
	}
	requestAddress := net.ParseIP(requestHost)
	return requestAddress != nil && requestAddress.IsLoopback() || strings.EqualFold(requestHost, "localhost")
}

func (h *Handler) ingest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxEventBytes)
	if media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); media != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	batch := r.URL.Path == "/v1/events/batch"
	if batch {
		if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
			http.Error(w, "expected an event array", http.StatusBadRequest)
			return
		}
	}
	// Validate every identity and payload before publishing any part of a batch.
	var events []Event
	for !batch || decoder.More() {
		var event Event
		if len(events) == 64 || decoder.Decode(&event) != nil {
			http.Error(w, "invalid event JSON or batch size", http.StatusBadRequest)
			return
		}
		if err := event.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if h.requireIdentity && !agentIdentityMatches(r, event.Host.HostID) {
			http.Error(w, "agent certificate does not identify this host", http.StatusForbidden)
			return
		}
		events = append(events, event)
		if !batch {
			break
		}
	}
	if batch {
		if token, err := decoder.Token(); err != nil || token != json.Delim(']') || len(events) == 0 {
			http.Error(w, "invalid event array", http.StatusBadRequest)
			return
		}
	}
	if err := ensureSingleJSONValue(decoder); err != nil {
		http.Error(w, "unexpected trailing data", http.StatusBadRequest)
		return
	}
	if h.publisher == nil {
		http.Error(w, "event publisher is not configured", http.StatusServiceUnavailable)
		return
	}
	for _, event := range events {
		if r.Context().Err() != nil || h.publisher.Publish(event) != nil {
			http.Error(w, "event could not be accepted", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

func ensureSingleJSONValue(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}
