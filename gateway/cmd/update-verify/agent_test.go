//go:build linux || windows

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the real filesystem and signature path with a service double.
// No live endpoint is stopped, even when the test runs as root.
type fakeService struct {
	dir    string
	stops  int
	reject string
}

func (s *fakeService) stop() error       { s.stops++; return nil }
func (s *fakeService) pid() (int, error) { return 123, nil }
func (s *fakeService) start() error {
	record, _, err := checked(filepath.Join(s.dir, "agent.json"), filepath.Join(s.dir, "binary"))
	if err != nil {
		return err
	}
	if record.Version == s.reject {
		return errors.New("failed to attach")
	}
	return os.WriteFile(filepath.Join(s.dir, "ready"), []byte("123 "+record.Version+"\n"), 0600)
}

func fixture(t *testing.T, target string) (installation, *fakeService, string) {
	t.Helper()
	dir := t.TempDir()
	stage := t.TempDir()
	s := &fakeService{dir: dir}
	a := installation{dir, filepath.Join(dir, "binary"), filepath.Join(dir, "ready"), target, s}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old := []byte("old sensor")
	must(a.replacePair(pin("v0.1.0-rc.2", old), old))
	must(s.start())
	must(run([]string{"keygen", a.file("private.key"), a.file("release.pub")}))
	payload := []byte("new sensor")
	var buf bytes.Buffer
	if target == "linux-agent" {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		must(tw.WriteHeader(&tar.Header{Name: "./sentinelforge-agent", Mode: 0755, Size: int64(len(payload))}))
		_, err := tw.Write(payload)
		must(err)
		must(tw.Close())
		must(gz.Close())
	} else {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("sentinelforge-windows-sensor.exe")
		must(err)
		_, err = w.Write(payload)
		must(err)
		must(zw.Close())
	}
	name := packages[target]
	must(os.WriteFile(filepath.Join(stage, name), buf.Bytes(), 0600))
	sums := filepath.Join(stage, "SHA256SUMS")
	must(os.WriteFile(sums, []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(buf.Bytes()), name)), 0600))
	must(run([]string{"sign", sums, "v0.1.0-rc.10", a.file("private.key"), sums + ".json"}))
	return a, s, stage
}

func TestUpgradeAndRollback(t *testing.T) {
	for _, target := range []string{"linux-agent", "windows-agent"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			a, s, stage := fixture(t, target)
			next := "v0.1.0-rc.10"
			for _, tag := range []string{"v0.1.0-rc.1", "v0.1.0-rc.2", "v0.1.0-rc.03", "v0.1.0-rc.9", "v1.0.0", "../"} {
				if a.apply(tag, stage) == nil || s.stops > 0 {
					t.Fatalf("accepted %q", tag)
				}
			}
			assertInstalled := func(want string) {
				t.Helper()
				_, data, err := checked(a.file("agent.json"), a.binary)
				if err != nil || string(data) != want {
					t.Fatalf("installation: %q, %v", data, err)
				}
				for _, file := range []string{"pending.json", "previous.bin"} {
					if _, err := os.Stat(a.file(file)); !os.IsNotExist(err) {
						t.Fatal("left rollback material", file)
					}
				}
			}
			s.reject = next
			if err := a.apply(next, stage); err == nil || !strings.Contains(err.Error(), "restored") {
				t.Fatalf("rollback: %v", err)
			}
			assertInstalled("old sensor")
			s.reject = ""
			if err := a.apply(next, stage); err != nil {
				t.Fatal(err)
			}
			assertInstalled("new sensor")
			if a.apply(next, stage) == nil || a.recover() == nil {
				t.Fatal("permitted replay or arbitrary rollback")
			}
		})
	}
}

func TestInvalidCandidateCannotStopService(t *testing.T) {
	a, s, stage := fixture(t, "linux-agent")
	change := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("modified"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	change(filepath.Join(stage, packages[a.target]))
	if a.apply("v0.1.0-rc.10", stage) == nil || s.stops != 0 {
		t.Fatal("accepted tampered candidate")
	}
	change(a.marker)
	if a.healthy("v0.1.0-rc.2", time.Millisecond, 0) == nil {
		t.Fatal("accepted stale marker")
	}
	change(a.binary)
	if _, _, err := checked(a.file("agent.json"), a.binary); err == nil {
		t.Fatal("missed local modification")
	}
}

func TestInterruptedUpgrade(t *testing.T) {
	t.Parallel()
	a, s, stage := fixture(t, "windows-agent")
	old, body, err := checked(a.file("agent.json"), a.binary)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(old)
	if err = replace(a.file("pending.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if a.apply("v0.1.0-rc.10", stage) == nil || a.recover() == nil || s.stops != 0 {
		t.Fatal("accepted incomplete journal")
	}
	if err = replace(a.file("previous.bin"), body, 0600); err != nil {
		t.Fatal(err)
	}
	if err = replace(a.binary, []byte("interrupted"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = a.recover(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = checked(a.file("agent.json"), a.binary); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentUpdaterIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first, err := lockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if other, err := lockFile(path); err == nil {
		other.Close()
		t.Fatal("acquired duplicate lock")
	}
}
