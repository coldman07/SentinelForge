// Package aisoc forwards SentinelForge detections to AiSOC's authenticated ingest API.
package aisoc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const defaultEndpoint = "http://localhost:8081/v1/ingest/batch"

type alertEnvelope struct {
	EventID string `json:"event_id"`
	Event   struct {
		EventID   string `json:"event_id"`
		Timestamp string `json:"timestamp"`
		Host      struct {
			HostID string `json:"host_id"`
		} `json:"host"`
		Category string          `json:"category"`
		Action   string          `json:"action"`
		Process  json.RawMessage `json:"process,omitempty"`
		User     json.RawMessage `json:"user,omitempty"`
	} `json:"event"`
	Matches []struct {
		RuleID string   `json:"rule_id"`
		Title  string   `json:"title"`
		Level  string   `json:"level"`
		Tags   []string `json:"tags,omitempty"`
	} `json:"matches"`
}

type batch struct {
	ConnectorID   string           `json:"connector_id"`
	ConnectorType string           `json:"connector_type"`
	SourceFormat  string           `json:"source_format"`
	Events        []forwardedEvent `json:"events"`
}

type forwardedEvent struct {
	EventID   string          `json:"event_id"`
	Timestamp string          `json:"timestamp"`
	Severity  string          `json:"severity"`
	Title     string          `json:"title"`
	Host      string          `json:"host"`
	Source    string          `json:"source"`
	Category  string          `json:"category,omitempty"`
	Action    string          `json:"action,omitempty"`
	Process   json.RawMessage `json:"process,omitempty"`
	User      json.RawMessage `json:"user,omitempty"`
	Matches   []match         `json:"sentinelforge_matches"`
	RawEvent  json.RawMessage `json:"sentinelforge_event"`
}

type match struct {
	RuleID string   `json:"rule_id"`
	Title  string   `json:"title"`
	Level  string   `json:"level"`
	Tags   []string `json:"tags,omitempty"`
}

// Forwarder sends a matched SentinelForge alert to AiSOC's batch ingest endpoint.
type Forwarder struct {
	endpoint      string
	token         string
	connector     string
	connectorType string
	client        *http.Client
}

// NewFromEnv returns nil when forwarding is disabled. Setting one of the URL or
// token without the other is a configuration error rather than a silent no-op.
func NewFromEnv() (*Forwarder, error) {
	endpoint := strings.TrimSpace(os.Getenv("SF_AISOC_INGEST_URL"))
	token := strings.TrimSpace(os.Getenv("SF_AISOC_INGEST_TOKEN"))
	if endpoint == "" && token == "" {
		return nil, nil
	}
	if endpoint == "" || token == "" {
		return nil, errors.New("SF_AISOC_INGEST_URL and SF_AISOC_INGEST_TOKEN must both be set")
	}
	connector := strings.TrimSpace(os.Getenv("SF_AISOC_CONNECTOR_ID"))
	if connector == "" {
		connector = "sentinelforge"
	}
	connectorType := strings.TrimSpace(os.Getenv("SF_AISOC_CONNECTOR_TYPE"))
	if connectorType == "" {
		connectorType = "sentinelforge"
	}
	return New(endpoint, token, connector, connectorType)
}

// New creates an AiSOC forwarder with an explicit endpoint and ingest token.
func New(endpoint, token, connectorID, connectorType string) (*Forwarder, error) {
	parsed, err := url.ParseRequestURI(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		return nil, fmt.Errorf("invalid AiSOC ingest URL %q", endpoint)
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("AiSOC ingest token is required")
	}
	if strings.TrimSpace(connectorID) == "" || strings.TrimSpace(connectorType) == "" {
		return nil, errors.New("AiSOC connector ID and type are required")
	}
	return &Forwarder{
		endpoint:      endpoint,
		token:         token,
		connector:     connectorID,
		connectorType: connectorType,
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// ForwardAlert maps a SentinelForge detection envelope to AiSOC's documented
// {connector_id, connector_type, source_format, events} ingest contract.
func (f *Forwarder) ForwardAlert(ctx context.Context, payload []byte) error {
	var alert alertEnvelope
	if err := json.Unmarshal(payload, &alert); err != nil {
		return fmt.Errorf("decode SentinelForge alert for AiSOC: %w", err)
	}
	if alert.EventID == "" || alert.Event.EventID != alert.EventID || alert.Event.Timestamp == "" || alert.Event.Host.HostID == "" || len(alert.Matches) == 0 {
		return errors.New("SentinelForge alert is missing required event or rule evidence")
	}

	matches := make([]match, 0, len(alert.Matches))
	for _, item := range alert.Matches {
		matches = append(matches, match{RuleID: item.RuleID, Title: item.Title, Level: item.Level, Tags: item.Tags})
	}
	topMatch := 0
	for index := 1; index < len(alert.Matches); index++ {
		if severityRank(alert.Matches[index].Level) > severityRank(alert.Matches[topMatch].Level) {
			topMatch = index
		}
	}
	firstTitle := alert.Matches[topMatch].Title
	if firstTitle == "" {
		firstTitle = alert.Matches[topMatch].RuleID
	}
	if firstTitle == "" {
		firstTitle = "Sigma rule match"
	}
	title := "SentinelForge detection: " + firstTitle
	if len(alert.Matches) > 1 {
		title = fmt.Sprintf("%s (+%d matched rules)", title, len(alert.Matches)-1)
	}

	event := forwardedEvent{
		EventID:   alert.EventID,
		Timestamp: alert.Event.Timestamp,
		Severity:  highestSeverity(alert.Matches),
		Title:     title,
		Host:      alert.Event.Host.HostID,
		Source:    "SentinelForge",
		Category:  alert.Event.Category,
		Action:    alert.Event.Action,
		Process:   alert.Event.Process,
		User:      alert.Event.User,
		Matches:   matches,
		RawEvent:  rawEvent(payload),
	}
	body, err := json.Marshal(batch{
		ConnectorID:   f.connector,
		ConnectorType: f.connectorType,
		SourceFormat:  "json",
		Events:        []forwardedEvent{event},
	})
	if err != nil {
		return fmt.Errorf("encode AiSOC ingest batch: %w", err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create AiSOC ingest request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+f.token)
	response, err := f.client.Do(request)
	if err != nil {
		return fmt.Errorf("send alert to AiSOC: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("AiSOC ingest returned HTTP %d", response.StatusCode)
	}
	return nil
}

func highestSeverity(matches []struct {
	RuleID string   `json:"rule_id"`
	Title  string   `json:"title"`
	Level  string   `json:"level"`
	Tags   []string `json:"tags,omitempty"`
}) string {
	severity := "medium"
	weight := -1
	for _, item := range matches {
		current := severityRank(item.Level)
		if current > weight {
			weight = current
			switch current {
			case 3:
				severity = "high"
			case 2:
				severity = "medium"
			case 1:
				severity = "low"
			default:
				severity = "info"
			}
		}
	}
	return severity
}

func severityRank(level string) int {
	switch strings.ToLower(level) {
	case "critical", "high":
		return 3
	case "low":
		return 1
	case "informational", "info":
		return 0
	case "medium":
		return 2
	default:
		return 2
	}
}

func rawEvent(payload []byte) json.RawMessage {
	var envelope struct {
		Event json.RawMessage `json:"event"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return nil
	}
	return envelope.Event
}
