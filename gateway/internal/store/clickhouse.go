package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coldman07/SentinelForge/gateway/internal/transporttls"
)

const schema = `CREATE TABLE IF NOT EXISTS sentinelforge.events
(
	 event_id String,
	 timestamp DateTime64(9, 'UTC'),
	 host_id String,
	 category LowCardinality(String),
	 action LowCardinality(String),
	 event_json String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (host_id, category, timestamp, event_id)`

const alertSchema = `CREATE TABLE IF NOT EXISTS sentinelforge.alerts
(
	 event_id String,
	 timestamp DateTime64(9, 'UTC'),
	 host_id String,
	 match_count UInt32,
	 rule_ids Array(String),
	 rule_titles Array(String),
	 levels Array(String),
	 alert_json String
)
ENGINE = ReplacingMergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (host_id, timestamp, event_id)`

// Add the key column and extend the sorting key in one metadata change.
// Older parts read as the empty type, also used by implicit Sigma envelopes.
// Redeliveries of one engine must not replace another engine's detection.
const alertEngineKey = `ALTER TABLE sentinelforge.alerts
ADD COLUMN IF NOT EXISTS detection_type String,
MODIFY ORDER BY (host_id, timestamp, event_id, detection_type)`

const incidentSchema = `CREATE TABLE IF NOT EXISTS sentinelforge.incidents
(
	 incident_id String,
	 updated_at DateTime64(9, 'UTC'),
	 severity LowCardinality(String),
	 score Float64,
	 incident_json String
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY incident_id`

// ClickHouseStore writes normalized events using ClickHouse's HTTP interface.
type ClickHouseStore struct {
	endpoint *url.URL
	username string
	password string
	client   *http.Client
}

type eventRow struct {
	EventID   string `json:"event_id"`
	Timestamp string `json:"timestamp"`
	Host      struct {
		HostID string `json:"host_id"`
	} `json:"host"`
	Category  string `json:"category"`
	Action    string `json:"action"`
	EventJSON string `json:"event_json"`
}

type storedEventRow struct {
	EventID   string `json:"event_id"`
	Timestamp string `json:"timestamp"`
	HostID    string `json:"host_id"`
	Category  string `json:"category"`
	Action    string `json:"action"`
	EventJSON string `json:"event_json"`
}

// EventSummary is the searchable event envelope shown by the local dashboard.
type EventSummary struct {
	EventID   string          `json:"event_id"`
	Timestamp string          `json:"timestamp"`
	HostID    string          `json:"host_id"`
	Category  string          `json:"category"`
	Action    string          `json:"action"`
	Event     json.RawMessage `json:"event"`
}

// AlertSummary contains searchable detection fields and the full evidence JSON.
type AlertSummary struct {
	EventID    string          `json:"event_id"`
	Timestamp  string          `json:"timestamp"`
	HostID     string          `json:"host_id"`
	MatchCount uint32          `json:"match_count"`
	RuleIDs    []string        `json:"rule_ids"`
	RuleTitles []string        `json:"rule_titles"`
	Levels     []string        `json:"levels"`
	Alert      json.RawMessage `json:"alert"`
}

// IncidentSummary contains a current incident snapshot and its correlated alerts.
type IncidentSummary struct {
	IncidentID string          `json:"incident_id"`
	UpdatedAt  string          `json:"updated_at"`
	Incident   json.RawMessage `json:"incident"`
}

func NewClickHouseStore(endpoint, username, password string) (*ClickHouseStore, error) {
	return NewClickHouseStoreWithTLS(endpoint, username, password, "", "", "")
}

// NewClickHouseStoreWithTLS creates a ClickHouse client using an optional
// trusted CA and client certificate for HTTPS or mutual-TLS deployments.
func NewClickHouseStoreWithTLS(endpoint, username, password, caFile, certFile, keyFile string) (*ClickHouseStore, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid ClickHouse endpoint %q", endpoint)
	}
	tlsConfig, err := transporttls.ClientConfig(caFile, certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("configure ClickHouse TLS: %w", err)
	}
	if tlsConfig != nil && parsed.Scheme != "https" {
		return nil, fmt.Errorf("ClickHouse TLS credentials require an https:// endpoint")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported ClickHouse URL scheme %q", parsed.Scheme)
	}
	transport := transporttls.HTTPTransport(tlsConfig)
	return &ClickHouseStore{
		endpoint: parsed,
		username: username,
		password: password,
		client:   &http.Client{Timeout: 10 * time.Second, Transport: transport},
	}, nil
}

func (s *ClickHouseStore) EnsureSchema(ctx context.Context) error {
	if err := s.query(ctx, "CREATE DATABASE IF NOT EXISTS sentinelforge"); err != nil {
		return fmt.Errorf("create event database: %w", err)
	}
	if err := s.query(ctx, schema); err != nil {
		return fmt.Errorf("create events table: %w", err)
	}
	if err := s.query(ctx, alertSchema); err != nil {
		return fmt.Errorf("create alerts table: %w", err)
	}
	if err := s.query(ctx, "ALTER TABLE sentinelforge.alerts ADD COLUMN IF NOT EXISTS rule_titles Array(String) AFTER rule_ids"); err != nil {
		return fmt.Errorf("add alert rule titles column: %w", err)
	}
	if err := s.query(ctx, alertEngineKey); err != nil {
		return fmt.Errorf("extend alert key by detection type: %w", err)
	}
	if err := s.query(ctx, incidentSchema); err != nil {
		return fmt.Errorf("create incidents table: %w", err)
	}
	if err := s.query(ctx, sensorSchema); err != nil {
		return fmt.Errorf("create sensor table: %w", err)
	}
	return nil
}

// InsertIncident stores each correlated incident snapshot as a replacing version.
func (s *ClickHouseStore) InsertIncident(ctx context.Context, payload []byte) error {
	var envelope struct {
		UpdatedAt string `json:"updated_at"`
		Incident  struct {
			IncidentID string  `json:"incident_id"`
			Severity   string  `json:"severity"`
			Score      float64 `json:"score"`
		} `json:"incident"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return fmt.Errorf("decode incident snapshot: %w", err)
	}
	if envelope.Incident.IncidentID == "" || envelope.UpdatedAt == "" {
		return fmt.Errorf("incident snapshot is missing incident_id or updated_at")
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, envelope.UpdatedAt)
	if err != nil {
		return fmt.Errorf("parse incident update timestamp: %w", err)
	}
	row := struct {
		IncidentID   string  `json:"incident_id"`
		UpdatedAt    string  `json:"updated_at"`
		Severity     string  `json:"severity"`
		Score        float64 `json:"score"`
		IncidentJSON string  `json:"incident_json"`
	}{
		IncidentID:   envelope.Incident.IncidentID,
		UpdatedAt:    updatedAt.UTC().Format("2006-01-02 15:04:05.999999999"),
		Severity:     envelope.Incident.Severity,
		Score:        envelope.Incident.Score,
		IncidentJSON: string(payload),
	}
	body, err := json.Marshal(row)
	if err != nil {
		return fmt.Errorf("encode incident snapshot row: %w", err)
	}
	return s.request(ctx, "INSERT INTO sentinelforge.incidents FORMAT JSONEachRow", bytes.NewReader(body))
}

// ListRecentIncidents returns the newest deduplicated incident snapshots.
func (s *ClickHouseStore) ListRecentIncidents(ctx context.Context, limit int, filter Filter) ([]IncidentSummary, error) {
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	where, params := filter.where("updated_at", "incident_json", "severity")
	query := fmt.Sprintf(`SELECT incident_id,
	 formatDateTime(updated_at, '%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ', 'UTC') AS observed,
	 incident_json
FROM sentinelforge.incidents FINAL %s
ORDER BY updated_at DESC, incident_id
LIMIT %d OFFSET %d
FORMAT JSONEachRow`, where, limit, filter.Offset)
	body, err := s.requestParams(ctx, query, strings.NewReader(""), params)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	incidents := make([]IncidentSummary, 0, limit)
	for {
		var row struct {
			IncidentID   string `json:"incident_id"`
			UpdatedAt    string `json:"observed"`
			IncidentJSON string `json:"incident_json"`
		}
		if err := decoder.Decode(&row); err != nil {
			if err == io.EOF {
				return incidents, nil
			}
			return nil, fmt.Errorf("decode incident summary: %w", err)
		}
		if !json.Valid([]byte(row.IncidentJSON)) {
			return nil, fmt.Errorf("stored incident %q contains invalid JSON", row.IncidentID)
		}
		incidents = append(incidents, IncidentSummary{
			IncidentID: row.IncidentID,
			UpdatedAt:  row.UpdatedAt,
			Incident:   json.RawMessage(row.IncidentJSON),
		})
	}
}

func (s *ClickHouseStore) InsertEvents(ctx context.Context, events [][]byte) error {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	for _, event := range events {
		if err := encodeEvent(encoder, event); err != nil {
			return err
		}
	}
	return s.request(ctx, "INSERT INTO sentinelforge.events FORMAT JSONEachRow", &body)
}

func encodeEvent(encoder *json.Encoder, event []byte) error {
	var row eventRow
	if err := json.Unmarshal(event, &row); err != nil {
		return fmt.Errorf("decode event envelope: %w", err)
	}
	if row.EventID == "" || row.Timestamp == "" || row.Host.HostID == "" || row.Category == "" || row.Action == "" {
		return fmt.Errorf("event is missing one or more required store columns")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, row.Timestamp)
	if err != nil {
		return fmt.Errorf("parse event timestamp: %w", err)
	}
	row.Timestamp = timestamp.UTC().Format("2006-01-02 15:04:05.999999999")
	storedRow := storedEventRow{
		EventID:   row.EventID,
		Timestamp: row.Timestamp,
		HostID:    row.Host.HostID,
		Category:  row.Category,
		Action:    row.Action,
		EventJSON: string(event),
	}
	if err := encoder.Encode(storedRow); err != nil {
		return fmt.Errorf("encode ClickHouse row: %w", err)
	}
	return nil
}

// ListRecentEvents returns the newest event records for the local dashboard.
func (s *ClickHouseStore) ListRecentEvents(ctx context.Context, limit int, filter Filter) ([]EventSummary, error) {
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	where, params := filter.where("timestamp", "event_json", "category")
	query := fmt.Sprintf(`SELECT
	 event_id,
	 formatDateTime(timestamp, '%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ', 'UTC') AS observed,
	 `+eventHost+` AS resolved_host,
	 category,
	 action,
	 event_json
FROM sentinelforge.events %s
ORDER BY timestamp DESC, event_id
LIMIT %d OFFSET %d
FORMAT JSONEachRow`, where, limit, filter.Offset)
	body, err := s.requestParams(ctx, query, strings.NewReader(""), params)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	events := make([]EventSummary, 0, limit)
	for {
		var row struct {
			EventID   string `json:"event_id"`
			Timestamp string `json:"observed"`
			HostID    string `json:"resolved_host"`
			Category  string `json:"category"`
			Action    string `json:"action"`
			EventJSON string `json:"event_json"`
		}
		if err := decoder.Decode(&row); err != nil {
			if err == io.EOF {
				return events, nil
			}
			return nil, fmt.Errorf("decode ClickHouse event summary: %w", err)
		}
		if !json.Valid([]byte(row.EventJSON)) {
			return nil, fmt.Errorf("stored event %q contains invalid JSON", row.EventID)
		}
		events = append(events, EventSummary{
			EventID:   row.EventID,
			Timestamp: row.Timestamp,
			HostID:    row.HostID,
			Category:  row.Category,
			Action:    row.Action,
			Event:     json.RawMessage(row.EventJSON),
		})
	}
}

// InsertAlert stores a detection result and preserves the matched event as
// evidence. An event can have independent Sigma and UEBA detections.
func (s *ClickHouseStore) InsertAlert(ctx context.Context, alert []byte) error {
	var envelope struct {
		DetectionType string `json:"detection_type"`
		EventID       string `json:"event_id"`
		Event         struct {
			EventID   string `json:"event_id"`
			Timestamp string `json:"timestamp"`
			Host      struct {
				HostID string `json:"host_id"`
			} `json:"host"`
		} `json:"event"`
		Matches []struct {
			RuleID string `json:"rule_id"`
			Title  string `json:"title"`
			Level  string `json:"level"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(alert, &envelope); err != nil {
		return fmt.Errorf("decode alert envelope: %w", err)
	}
	if envelope.EventID == "" || envelope.Event.EventID != envelope.EventID || envelope.Event.Timestamp == "" || envelope.Event.Host.HostID == "" || len(envelope.Matches) == 0 {
		return fmt.Errorf("alert is missing required fields or has mismatched event IDs")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, envelope.Event.Timestamp)
	if err != nil {
		return fmt.Errorf("parse alert timestamp: %w", err)
	}
	row := struct {
		DetectionType string   `json:"detection_type"`
		EventID       string   `json:"event_id"`
		Timestamp     string   `json:"timestamp"`
		HostID        string   `json:"host_id"`
		MatchCount    uint32   `json:"match_count"`
		RuleIDs       []string `json:"rule_ids"`
		RuleTitles    []string `json:"rule_titles"`
		Levels        []string `json:"levels"`
		AlertJSON     string   `json:"alert_json"`
	}{
		DetectionType: envelope.DetectionType,
		EventID:       envelope.EventID,
		Timestamp:     timestamp.UTC().Format("2006-01-02 15:04:05.999999999"),
		HostID:        envelope.Event.Host.HostID,
		MatchCount:    uint32(len(envelope.Matches)),
		RuleIDs:       make([]string, 0, len(envelope.Matches)),
		RuleTitles:    make([]string, 0, len(envelope.Matches)),
		Levels:        make([]string, 0, len(envelope.Matches)),
		AlertJSON:     string(alert),
	}
	for _, match := range envelope.Matches {
		row.RuleIDs = append(row.RuleIDs, match.RuleID)
		row.RuleTitles = append(row.RuleTitles, match.Title)
		row.Levels = append(row.Levels, match.Level)
	}
	body, err := json.Marshal(row)
	if err != nil {
		return fmt.Errorf("encode ClickHouse alert row: %w", err)
	}
	return s.request(ctx, "INSERT INTO sentinelforge.alerts FORMAT JSONEachRow", bytes.NewReader(body))
}

// ListRecentAlerts returns the newest detections with full matched-event evidence.
func (s *ClickHouseStore) ListRecentAlerts(ctx context.Context, limit int, filter Filter) ([]AlertSummary, error) {
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	where, params := filter.where("timestamp", "alert_json", highestLevel)
	query := fmt.Sprintf(`SELECT
	 event_id,
	 formatDateTime(timestamp, '%%Y-%%m-%%dT%%H:%%i:%%S.%%fZ', 'UTC') AS observed,
	 host_id,
	 match_count,
	 rule_ids,
	 rule_titles,
	 levels,
	 alert_json
FROM sentinelforge.alerts FINAL %s
ORDER BY timestamp DESC, event_id, host_id, detection_type
LIMIT %d OFFSET %d
FORMAT JSONEachRow`, where, limit, filter.Offset)
	body, err := s.requestParams(ctx, query, strings.NewReader(""), params)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	alerts := make([]AlertSummary, 0, limit)
	for {
		var row struct {
			EventID    string   `json:"event_id"`
			Timestamp  string   `json:"observed"`
			HostID     string   `json:"host_id"`
			MatchCount uint32   `json:"match_count"`
			RuleIDs    []string `json:"rule_ids"`
			RuleTitles []string `json:"rule_titles"`
			Levels     []string `json:"levels"`
			AlertJSON  string   `json:"alert_json"`
		}
		if err := decoder.Decode(&row); err != nil {
			if err == io.EOF {
				return alerts, nil
			}
			return nil, fmt.Errorf("decode ClickHouse alert summary: %w", err)
		}
		if !json.Valid([]byte(row.AlertJSON)) {
			return nil, fmt.Errorf("stored alert for event %q contains invalid JSON", row.EventID)
		}
		alerts = append(alerts, AlertSummary{
			EventID:    row.EventID,
			Timestamp:  row.Timestamp,
			HostID:     row.HostID,
			MatchCount: row.MatchCount,
			RuleIDs:    row.RuleIDs,
			RuleTitles: row.RuleTitles,
			Levels:     row.Levels,
			Alert:      json.RawMessage(row.AlertJSON),
		})
	}
}

func (s *ClickHouseStore) query(ctx context.Context, query string) error {
	return s.request(ctx, query, strings.NewReader(""))
}

func (s *ClickHouseStore) request(ctx context.Context, query string, body io.Reader) error {
	_, err := s.requestBody(ctx, query, body)
	return err
}

func (s *ClickHouseStore) requestBody(ctx context.Context, query string, body io.Reader) ([]byte, error) {
	return s.requestParams(ctx, query, body, nil)
}

func (s *ClickHouseStore) requestParams(ctx context.Context, query string, body io.Reader, params map[string]string) ([]byte, error) {
	endpoint := *s.endpoint
	parameters := endpoint.Query()
	parameters.Set("query", query)
	parameters.Set("output_format_json_quote_64bit_integers", "0")
	for key, value := range params {
		parameters.Set("param_"+key, value)
	}
	endpoint.RawQuery = parameters.Encode()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), body)
	if err != nil {
		return nil, fmt.Errorf("build ClickHouse request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if s.username != "" {
		request.SetBasicAuth(s.username, s.password)
	}

	response, err := s.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("send ClickHouse request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("ClickHouse returned %s: %s", response.Status, strings.TrimSpace(string(message)))
	}
	result, err := io.ReadAll(io.LimitReader(response.Body, (16<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("read ClickHouse response: %w", err)
	}
	if len(result) > 16<<20 {
		return nil, fmt.Errorf("ClickHouse response exceeded 16 MiB")
	}
	return result, nil
}
