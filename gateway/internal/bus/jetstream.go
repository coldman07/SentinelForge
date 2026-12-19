package bus

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/coldman07/SentinelForge/gateway/internal/ingest"
	"github.com/coldman07/SentinelForge/gateway/internal/transporttls"
	"github.com/nats-io/nats.go"
)

const (
	eventStreamName     = "SENTINELFORGE_EVENTS"
	eventSubjectRoot    = "sentinelforge.events.v1"
	alertStreamName     = "SENTINELFORGE_ALERTS"
	alertSubjectRoot    = "sentinelforge.alerts.v1"
	incidentStreamName  = "SENTINELFORGE_INCIDENTS"
	incidentSubjectRoot = "sentinelforge.incidents.v1"
)

// JetStreamPublisher publishes validated events to a durable NATS stream.
type JetStreamPublisher struct {
	js nats.JetStreamContext
}

func Connect(url string) (*JetStreamPublisher, *nats.Conn, error) {
	options := []nats.Option{
		nats.Name("sentinelforge-gateway"),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
	}
	if os.Getenv("SF_MTLS_REQUIRED") == "true" {
		caFile, certFile, keyFile := os.Getenv("SF_NATS_CA_FILE"), os.Getenv("SF_NATS_CERT_FILE"), os.Getenv("SF_NATS_KEY_FILE")
		if caFile == "" || certFile == "" || keyFile == "" {
			return nil, nil, fmt.Errorf("SF_MTLS_REQUIRED needs SF_NATS_CA_FILE, SF_NATS_CERT_FILE, and SF_NATS_KEY_FILE")
		}
		config, err := transporttls.ClientConfig(caFile, certFile, keyFile)
		if err != nil {
			return nil, nil, err
		}
		options = append(options, nats.Secure(config))
		if strings.HasPrefix(url, "nats://") {
			url = "tls://" + strings.TrimPrefix(url, "nats://")
		}
		if !strings.HasPrefix(url, "tls://") {
			return nil, nil, fmt.Errorf("mutual TLS requires a tls:// NATS URL")
		}
	}
	conn, err := nats.Connect(url, options...)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to NATS: %w", err)
	}

	js, err := conn.JetStream()
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("initialize JetStream client: %w", err)
	}
	streams := []nats.StreamConfig{
		{
			Name:      eventStreamName,
			Subjects:  []string{eventSubjectRoot + ".>"},
			Retention: nats.LimitsPolicy,
			Storage:   nats.FileStorage,
		},
		{
			Name:      alertStreamName,
			Subjects:  []string{alertSubjectRoot + ".>"},
			Retention: nats.LimitsPolicy,
			Storage:   nats.FileStorage,
		},
		{
			Name:      incidentStreamName,
			Subjects:  []string{incidentSubjectRoot + ".>"},
			Retention: nats.LimitsPolicy,
			Storage:   nats.FileStorage,
		},
	}
	for _, config := range streams {
		if _, err := js.StreamInfo(config.Name); errors.Is(err, nats.ErrStreamNotFound) {
			if _, addErr := js.AddStream(&config); addErr != nil {
				conn.Close()
				return nil, nil, fmt.Errorf("ensure JetStream stream %s: %w", config.Name, addErr)
			}
		} else if err != nil {
			conn.Close()
			return nil, nil, fmt.Errorf("inspect JetStream stream %s: %w", config.Name, err)
		}
	}

	return &JetStreamPublisher{js: js}, conn, nil
}

func (p *JetStreamPublisher) Ready(ctx context.Context) error {
	_, err := p.js.ConsumerInfo(eventStreamName, "EVENT_STORE", nats.Context(ctx))
	return err
}

func (p *JetStreamPublisher) Publish(event ingest.Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(event.Host.HostID+"\x00"+event.EventID)))
	if _, err := p.js.Publish(eventSubjectRoot+"."+event.Category, body, nats.Context(ctx), nats.MsgId(id)); err != nil {
		return fmt.Errorf("publish event: %w", err)
	}
	return nil
}

// ConsumeEvents groups bursts into one ClickHouse insert. Keep the byte bound
// independent of the message count for unusually large process records.
func (p *JetStreamPublisher) ConsumeEvents(
	ctx context.Context,
	durableName string,
	handler func(context.Context, [][]byte) error,
) error {
	return p.consumeBatches(ctx, eventSubjectRoot+".>", durableName, 256, handler)
}

// ConsumeSubject delivers a durable subject to handler. Messages are
// acknowledged only after handler succeeds; failures are retried after a delay.
func (p *JetStreamPublisher) ConsumeSubject(
	ctx context.Context,
	subject string,
	durableName string,
	handler func(context.Context, []byte) error,
) error {
	return p.consumeSubject(ctx, subject, durableName, handler)
}

// ConsumeNewSubject creates a durable consumer that begins with messages
// published after the consumer is first created.
func (p *JetStreamPublisher) ConsumeNewSubject(
	ctx context.Context,
	subject string,
	durableName string,
	handler func(context.Context, []byte) error,
) error {
	return p.consumeSubject(ctx, subject, durableName, handler, nats.DeliverNew())
}

func (p *JetStreamPublisher) consumeSubject(
	ctx context.Context,
	subject string,
	durableName string,
	handler func(context.Context, []byte) error,
	options ...nats.SubOpt,
) error {
	return p.consumeBatches(ctx, subject, durableName, 1, func(ctx context.Context, batch [][]byte) error {
		return handler(ctx, batch[0])
	}, options...)
}

func (p *JetStreamPublisher) consumeBatches(
	ctx context.Context,
	subject, durableName string,
	size int,
	handler func(context.Context, [][]byte) error,
	options ...nats.SubOpt,
) error {
	options = append(options, nats.ManualAck(), nats.AckWait(30*time.Second))
	subscription, err := p.js.PullSubscribe(
		subject,
		durableName,
		options...,
	)
	if err != nil {
		return fmt.Errorf("subscribe to JetStream: %w", err)
	}

	fetchOpts := []nats.PullOpt{nats.MaxWait(time.Second)}
	if size > 1 {
		fetchOpts = []nats.PullOpt{nats.MaxWait(250 * time.Millisecond), nats.PullMaxBytes(4 << 20)}
	}
	for ctx.Err() == nil {
		messages, err := subscription.Fetch(size, fetchOpts...)
		if errors.Is(err, nats.ErrTimeout) {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("fetch JetStream message: %w", err)
		}

		if len(messages) == 0 {
			continue
		}
		payloads := make([][]byte, len(messages))
		for i, message := range messages {
			payloads[i] = message.Data
		}
		writeErr := handler(ctx, payloads)
		if writeErr != nil {
			log.Printf("processing %d messages on %s failed; retrying in five seconds: %v", len(messages), subject, writeErr)
		}
		for _, message := range messages {
			if writeErr != nil {
				if nakErr := message.NakWithDelay(5 * time.Second); nakErr != nil {
					return fmt.Errorf("reject failed message write: %w (handler error: %v)", nakErr, writeErr)
				}
				continue
			}
			if err := message.Ack(); err != nil {
				return fmt.Errorf("acknowledge stored event: %w", err)
			}
		}
	}
	return nil
}
