package store

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
)

const sensorSchema = `CREATE TABLE IF NOT EXISTS sentinelforge.sensors
(
	host_id String, os LowCardinality(String), version String,
	queued UInt64, delivered UInt64, dropped UInt64, degraded Bool,
	received DateTime64(3,'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(received) ORDER BY host_id
TTL toDateTime(received) + INTERVAL 30 DAY DELETE`

type Heartbeat struct {
	HostID    string `json:"host_id"`
	OS        string `json:"os"`
	Version   string `json:"version"`
	Queued    uint64 `json:"queued"`
	Delivered uint64 `json:"delivered"`
	Dropped   uint64 `json:"dropped"`
	Degraded  bool   `json:"degraded"`
}

type Sensor struct {
	Heartbeat
	Received int64 `json:"received"`
	Stale    bool  `json:"stale"`
}

func (s *ClickHouseStore) RecordHeartbeat(ctx context.Context, beat Heartbeat) error {
	data, err := json.Marshal(beat)
	if err != nil {
		return err
	}
	return s.request(ctx, `INSERT INTO sentinelforge.sensors (host_id,os,version,queued,delivered,dropped,degraded)
		SETTINGS async_insert=1,wait_for_async_insert=1,async_insert_busy_timeout_ms=200 FORMAT JSONEachRow`, bytes.NewReader(data))
}

func (s *ClickHouseStore) Sensors(ctx context.Context) ([]Sensor, error) {
	body, err := s.requestBody(ctx, `SELECT host_id,os,version,queued,delivered,dropped,degraded,
		toUnixTimestamp64Milli(received) AS received_ms,
		toBool(received < now64(3) - INTERVAL 120 SECOND) AS stale
		FROM sentinelforge.sensors FINAL WHERE received >= now64(3) - INTERVAL 30 DAY
		ORDER BY received DESC,host_id LIMIT 500 FORMAT JSONEachRow`, strings.NewReader(""))
	if err != nil {
		return nil, err
	}
	rows := []Sensor{}
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		var r struct {
			Sensor
			MS int64 `json:"received_ms"`
		}
		if err := dec.Decode(&r); err == io.EOF {
			return rows, nil
		} else if err != nil {
			return nil, err
		}
		r.Received = r.MS
		rows = append(rows, r.Sensor)
	}
}

func (s *ClickHouseStore) Ready(ctx context.Context) error {
	return s.query(ctx, `SELECT 1 FROM sentinelforge.events LIMIT 0
		UNION ALL SELECT length(detection_type) FROM sentinelforge.alerts LIMIT 0
		UNION ALL SELECT 1 FROM sentinelforge.incidents LIMIT 0
		UNION ALL SELECT 1 FROM sentinelforge.sensors LIMIT 0`)
}
