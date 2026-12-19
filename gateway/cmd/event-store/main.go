package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/coldman07/SentinelForge/gateway/internal/aisoc"
	"github.com/coldman07/SentinelForge/gateway/internal/bus"
	"github.com/coldman07/SentinelForge/gateway/internal/store"
)

func main() {
	natsURL := envOr("SF_NATS_URL", "nats://127.0.0.1:4222")
	clickHouseURL := envOr("SF_CLICKHOUSE_URL", "http://127.0.0.1:8123")
	clickHouseUser := os.Getenv("SF_CLICKHOUSE_USER")
	clickHousePassword := os.Getenv("SF_CLICKHOUSE_PASSWORD")
	aisocForwarder, err := aisoc.NewFromEnv()
	if err != nil {
		log.Fatal(err)
	}

	store, err := store.NewClickHouseStoreWithTLS(
		clickHouseURL,
		clickHouseUser,
		clickHousePassword,
		os.Getenv("SF_CLICKHOUSE_CA_FILE"),
		os.Getenv("SF_CLICKHOUSE_CERT_FILE"),
		os.Getenv("SF_CLICKHOUSE_KEY_FILE"),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := store.EnsureSchema(ctx); err != nil {
		log.Fatalf("initialize ClickHouse event store: %v", err)
	}

	publisher, connection, err := bus.Connect(natsURL)
	if err != nil {
		log.Fatal(err)
	}
	defer connection.Drain()
	log.Printf("event store consuming events, alerts, and incidents and writing to %s", clickHouseURL)
	consumerErrors := make(chan error, 4)
	go func() {
		consumerErrors <- publisher.ConsumeEvents(ctx, "EVENT_STORE", store.InsertEvents)
	}()
	go func() {
		consumerErrors <- publisher.ConsumeSubject(
			ctx,
			"sentinelforge.incidents.v1.>",
			"INCIDENT_STORE",
			store.InsertIncident,
		)
	}()
	if aisocForwarder != nil {
		log.Print("forwarding new SentinelForge alerts to AiSOC")
		go func() {
			consumerErrors <- publisher.ConsumeNewSubject(
				ctx,
				"sentinelforge.alerts.v1.>",
				"AISOC_FORWARDER",
				aisocForwarder.ForwardAlert,
			)
		}()
	}
	go func() {
		consumerErrors <- publisher.ConsumeSubject(
			ctx,
			"sentinelforge.alerts.v1.>",
			"ALERT_STORE",
			store.InsertAlert,
		)
	}()

	select {
	case <-ctx.Done():
		log.Print("event store shutting down")
	case err := <-consumerErrors:
		stop()
		if err != nil {
			log.Fatalf("event-store consumer stopped: %v", err)
		}
	}
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
