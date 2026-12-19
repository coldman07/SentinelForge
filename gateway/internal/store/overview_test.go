package store

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestFilterBindings(t *testing.T) {
	filter := Filter{Hours: 24, Host: `pc'01`, Query: `C:\Windows`, Group: "process"}
	sql, params := filter.where("timestamp", "event_json", "category")
	if strings.Contains(sql, filter.Host) || strings.Contains(sql, filter.Query) ||
		params["host"] != filter.Host || params["q"] != `C:\\Windows` || params["group"] != "process" {
		t.Fatal("expected typed parameters with an escaped literal path")
	}
}

// Opt-in read-only compatibility check against an initialized store.
func TestClickHouseDashboard(t *testing.T) {
	endpoint := os.Getenv("SF_TEST_CLICKHOUSE_URL")
	if endpoint == "" {
		t.Skip("set SF_TEST_CLICKHOUSE_URL to run the ClickHouse test")
	}
	s, err := NewClickHouseStore(endpoint, os.Getenv("SF_CLICKHOUSE_USER"), os.Getenv("SF_CLICKHOUSE_PASSWORD"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	o, err := s.Overview(ctx, 2160)
	if err != nil {
		t.Fatal(err)
	}
	if o.HostCount < uint64(len(o.Hosts)) {
		t.Fatal("incorrect inventory count")
	}
	for _, b := range o.Buckets {
		if b.Slot < 0 || b.Slot >= o.Slots {
			t.Fatal("time bucket out of bounds")
		}
	}
	t.Logf("%d endpoints, %d nonempty buckets", o.HostCount, len(o.Buckets))
	events, err := s.ListRecentEvents(ctx, 1, Filter{Hours: 2160})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) > 0 {
		e := events[0]
		if e.HostID == "" || len(o.Hosts) == 0 || o.Hosts[0].HostID == "" {
			t.Fatal("stored event is missing endpoint identity")
		}
		matches, err := s.ListRecentEvents(ctx, 1, Filter{Hours: 2160, Host: e.HostID, Group: e.Category, Query: e.EventID})
		if err != nil || len(matches) != 1 || matches[0].Timestamp == "" {
			t.Fatalf("filtered event: %v", err)
		}
	}
	if _, err := s.ListRecentAlerts(ctx, 10, Filter{Hours: 2160, Group: "informational"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListRecentIncidents(ctx, 10, Filter{Hours: 2160, Group: "high"}); err != nil {
		t.Fatal(err)
	}
}
