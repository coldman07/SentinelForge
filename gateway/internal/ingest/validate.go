package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var categories = map[string]bool{
	"process": true, "authentication": true, "file": true,
	"service": true, "persistence": true, "network": true,
}

func (e Event) Validate() error {
	if strings.TrimSpace(e.EventID) == "" || len(e.EventID) > 256 {
		return errors.New("event_id is required")
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Timestamp); err != nil {
		return errors.New("timestamp must be RFC3339")
	}
	if strings.TrimSpace(e.Host.HostID) == "" || len(e.Host.HostID) > 256 || e.Host.OS == "" || e.Host.AgentVersion == "" {
		return errors.New("host.host_id, host.os, and host.agent_version are required")
	}
	if !categories[e.Category] {
		return fmt.Errorf("unsupported category %q", e.Category)
	}
	if strings.TrimSpace(e.Action) == "" {
		return errors.New("action is required")
	}
	if e.SchemaVersion != "1.0" {
		return errors.New("schema_version must be 1.0")
	}

	details := map[string]json.RawMessage{
		"process": e.Process, "authentication": e.Authentication, "file": e.File,
		"service": e.Service, "persistence": e.Persistence, "network": e.Network,
	}
	count := 0
	for _, value := range details {
		if len(value) != 0 {
			count++
		}
	}
	if count != 1 || !bytes.HasPrefix(bytes.TrimSpace(details[e.Category]), []byte("{")) {
		return errors.New("exactly one details object matching category is required")
	}
	return nil
}
