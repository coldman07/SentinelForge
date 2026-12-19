package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// The timeline covers the selected window, independently of the page of
// evidence currently being inspected. Empty buckets are filled by the client.
const Buckets = 72

type Bucket struct {
	Slot  int    `json:"slot"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

type Endpoint struct {
	HostID   string   `json:"host_id"`
	LastSeen int64    `json:"last_seen"`
	OS       string   `json:"os"`
	Version  string   `json:"version"`
	Sources  []string `json:"sources"`
	Events   uint64   `json:"events"`
}

type Overview struct {
	Start     int64      `json:"start"`
	End       int64      `json:"end"`
	Slots     int        `json:"slots"`
	Buckets   []Bucket   `json:"buckets"`
	Hosts     []Endpoint `json:"hosts"`
	HostCount uint64     `json:"host_count"`
	Latest    int64      `json:"latest"`
}

const highestLevel = `coalesce(nullIf(arrayFirst(x -> has(arrayMap(l -> lower(l), levels), x),
 ['critical','high','medium','low','informational']), ''), 'unknown')`

// Early event-store versions left the indexed host column blank. Resolve
// those rows from the immutable envelope without rewriting stored evidence.
const eventHost = `if(empty(host_id), JSONExtractString(event_json, 'host', 'host_id'), host_id)`

func (s *ClickHouseStore) Overview(ctx context.Context, hours int) (Overview, error) {
	now := time.Now().UTC()
	result := Overview{
		Start: now.Add(-time.Duration(hours) * time.Hour).UnixMilli(), End: now.UnixMilli(),
		Slots: Buckets, Buckets: []Bucket{}, Hosts: []Endpoint{},
	}
	// Only numeric timestamps from the gateway clock are rendered into SQL.
	bounds := fmt.Sprintf(`WITH %d AS first_ms, %d AS last_ms,
		fromUnixTimestamp64Milli(first_ms) AS t0, fromUnixTimestamp64Milli(last_ms) AS t1,
		(t -> intDiv((toUnixTimestamp64Milli(t) - first_ms) * %d, last_ms - first_ms)) AS bucket
	`, result.Start, result.End, Buckets)
	query := bounds + `
	SELECT bucket(timestamp) AS slot, 'events' AS kind, category AS name, count() AS count
	FROM sentinelforge.events WHERE timestamp >= t0 AND timestamp < t1 GROUP BY slot, name
	UNION ALL
	SELECT bucket(timestamp), 'alerts', ` + highestLevel + ` AS level, count()
	FROM sentinelforge.alerts FINAL WHERE timestamp >= t0 AND timestamp < t1 GROUP BY bucket(timestamp), level
	UNION ALL
	SELECT bucket(updated_at), 'incidents', '', count()
	FROM sentinelforge.incidents FINAL WHERE updated_at >= t0 AND updated_at < t1 GROUP BY bucket(updated_at)
	UNION ALL
	SELECT 0, 'hosts', '', uniqExact(` + eventHost + `) FROM sentinelforge.events WHERE timestamp >= t0 AND timestamp < t1
	UNION ALL
	SELECT 0, 'latest', '', toUInt64(greatest(toUnixTimestamp64Milli(max(timestamp)), 0))
	FROM sentinelforge.events WHERE timestamp < t1
	FORMAT JSONEachRow`
	body, err := s.requestBody(ctx, query, strings.NewReader(""))
	if err != nil {
		return result, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	for {
		var b Bucket
		if err := decoder.Decode(&b); err == io.EOF {
			break
		} else if err != nil {
			return result, err
		}
		switch b.Kind {
		case "hosts":
			result.HostCount = b.Count
		case "latest":
			result.Latest = int64(b.Count)
		default:
			result.Buckets = append(result.Buckets, b)
		}
	}
	if result.HostCount == 0 {
		return result, nil
	}
	query = bounds + `
	SELECT ` + eventHost + ` AS resolved_host, toUnixTimestamp64Milli(max(timestamp)) AS last_seen,
		JSONExtractString(argMax(event_json, timestamp), 'host', 'os') AS os,
		JSONExtractString(argMax(event_json, timestamp), 'host', 'agent_version') AS version,
		groupUniqArray(16)(JSONExtractString(event_json, 'raw', 'source')) AS sources, count() AS events
	FROM sentinelforge.events WHERE timestamp >= t0 AND timestamp < t1
	GROUP BY resolved_host ORDER BY last_seen DESC, resolved_host LIMIT 500 FORMAT JSONEachRow`
	body, err = s.requestBody(ctx, query, strings.NewReader(""))
	if err != nil {
		return result, err
	}
	decoder = json.NewDecoder(bytes.NewReader(body))
	for {
		var host struct {
			Endpoint
			ResolvedHost string `json:"resolved_host"`
		}
		if err := decoder.Decode(&host); err == io.EOF {
			return result, nil
		} else if err != nil {
			return result, err
		}
		host.HostID = host.ResolvedHost
		result.Hosts = append(result.Hosts, host.Endpoint)
	}
}

type Filter struct {
	Hours, Offset      int
	Query, Host, Group string
}

// Column expressions are constants supplied by the store. All user text is
// passed as typed ClickHouse parameters, including search terms and host IDs.
func (f Filter) where(timestamp, evidence, group string) (string, map[string]string) {
	parts := []string{"1"}
	params := map[string]string{}
	host := "host_id"
	if evidence == "event_json" {
		host = eventHost
	}
	if f.Hours > 0 {
		parts = append(parts, fmt.Sprintf("%s >= now64(3) - INTERVAL %d HOUR AND %s < now64(3)", timestamp, f.Hours, timestamp))
	}
	for _, p := range []struct{ name, value, expr string }{
		{"q", f.Query, "positionCaseInsensitiveUTF8(" + evidence + ", {q:String}) > 0"},
		{"host", f.Host, host + " = {host:String}"},
		{"group", f.Group, group + " = {group:String}"},
	} {
		if p.value != "" {
			params[p.name] = strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`).Replace(p.value)
			parts = append(parts, p.expr)
		}
	}
	return " WHERE " + strings.Join(parts, " AND "), params
}
