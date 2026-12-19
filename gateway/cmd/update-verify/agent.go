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
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const maxSensor = 64 << 20

type service interface {
	stop() error
	start() error
	pid() (int, error)
}

type installation struct {
	config, binary, marker, target string
	service                        service
}

func (a installation) file(name string) string { return filepath.Join(a.config, name) }

func readBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("expected bounded regular file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return limited(f, limit)
}

func limited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("empty or oversized package member")
	}
	return b, nil
}

// Read only the fixed executable entry into memory. No path from the archive
// becomes a filesystem destination, and package scripts are never run.
func executable(pkg []byte, target string) ([]byte, error) {
	var result []byte
	if target == "windows-agent" {
		z, err := zip.NewReader(bytes.NewReader(pkg), int64(len(pkg)))
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			if f.Name != "sentinelforge-windows-sensor.exe" {
				continue
			}
			if result != nil || !f.Mode().IsRegular() {
				return nil, errors.New("invalid ZIP sensor entry")
			}
			r, err := f.Open()
			if err != nil {
				return nil, err
			}
			result, err = limited(r, maxSensor)
			r.Close()
			if err != nil {
				return nil, err
			}
		}
	} else if target == "linux-agent" {
		gz, err := gzip.NewReader(bytes.NewReader(pkg))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		tr := tar.NewReader(io.LimitReader(gz, 128<<20))
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if strings.TrimPrefix(h.Name, "./") != "sentinelforge-agent" {
				continue
			}
			if result != nil || h.Typeflag != tar.TypeReg {
				return nil, errors.New("invalid tar sensor entry")
			}
			result, err = limited(tr, maxSensor)
			if err != nil {
				return nil, err
			}
		}
	}
	if result == nil {
		return nil, errors.New("missing platform sensor")
	}
	return result, nil
}

func (a installation) candidate(tag, dir string) ([]byte, error) {
	keys, err := readBounded(a.file("release.pub"), 4096)
	if err != nil {
		return nil, err
	}
	sums, err := readBounded(filepath.Join(dir, "SHA256SUMS"), 4096)
	if err != nil {
		return nil, err
	}
	sig, err := readBounded(filepath.Join(dir, "SHA256SUMS.json"), 4096)
	if err != nil {
		return nil, err
	}
	m, err := verify(sums, keys, sig)
	if err != nil {
		return nil, err
	}
	if tag != m.Version {
		return nil, errors.New("signed release differs from requested version")
	}
	name := packages[a.target]
	payload, err := readBounded(filepath.Join(dir, name), 128<<20)
	if err != nil {
		return nil, err
	}
	if !matchesPackage(name, payload, sums) {
		return nil, errors.New("package digest or target mismatch")
	}
	return executable(payload, a.target)
}

func pin(version string, binary []byte) signedFields {
	return signedFields{Version: version, SHA256: fmt.Sprintf("%x", sha256.Sum256(binary))}
}

func checked(pinPath, binaryPath string) (signedFields, []byte, error) {
	var approved signedFields
	data, err := readBounded(pinPath, 1024)
	if err != nil {
		return approved, nil, err
	}
	if json.Unmarshal(data, &approved) != nil || !validVersion(approved.Version) {
		return approved, nil, errors.New("invalid local version pin")
	}
	body, err := readBounded(binaryPath, maxSensor)
	if err != nil {
		return approved, nil, err
	}
	if pin(approved.Version, body) != approved {
		return approved, nil, errors.New("executable integrity check failed")
	}
	return approved, body, nil
}

// Stage on the same filesystem and replace one file at a time. The durable
// pending pin protects the interval between replacing the executable and pin.
func replace(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sf-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return commitFile(tmp.Name(), path)
}

func (a installation) replacePair(record signedFields, binary []byte) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err = replace(a.binary, binary, 0755); err != nil {
		return err
	}
	return replace(a.file("agent.json"), data, 0600)
}

func (a installation) restart(record signedFields) error {
	if err := os.Remove(a.marker); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := a.service.start(); err != nil {
		return err
	}
	return a.healthy(record.Version, 30*time.Second, 5*time.Second)
}

func (a installation) healthy(version string, timeout, stable time.Duration) error {
	deadline := time.Now().Add(timeout)
	var since time.Time
	var observed int
	for time.Now().Before(deadline) {
		pid, err := a.service.pid()
		if err != nil {
			return err
		}
		b, err := readBounded(a.marker, 128)
		if err == nil && pid > 0 && strings.TrimSpace(string(b)) == fmt.Sprintf("%d %s", pid, version) {
			if observed != pid {
				observed = pid
				since = time.Now()
			}
			if time.Since(since) >= stable {
				return nil
			}
		} else {
			observed = 0
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("sensor did not report stable kernel session readiness")
}

func (a installation) finish() error {
	if err := os.Remove(a.file("pending.json")); err != nil {
		return err
	}
	if err := syncDirectory(a.config); err != nil {
		return err
	}
	return os.Remove(a.file("previous.bin"))
}

func (a installation) recover() error {
	old, binary, err := checked(a.file("pending.json"), a.file("previous.bin"))
	if err != nil {
		return fmt.Errorf("no valid interrupted transaction: %w", err)
	}
	if err = a.service.stop(); err != nil {
		return err
	}
	if err = a.replacePair(old, binary); err != nil {
		return err
	}
	if err = a.restart(old); err != nil {
		return err
	}
	return a.finish()
}

func (a installation) apply(tag, dir string) error {
	if _, err := os.Lstat(a.file("pending.json")); !os.IsNotExist(err) {
		return errors.New("unresolved transaction; run recover before another update")
	}
	old, current, err := checked(a.file("agent.json"), a.binary)
	if err != nil {
		return err
	}
	if !validVersion(tag) || semver.Compare(tag, old.Version) <= 0 {
		return errors.New("target must be a newer semantic version than the installed pin")
	}
	next, err := a.candidate(tag, dir)
	if err != nil {
		return err
	}
	if err = a.healthy(old.Version, 2*time.Second, 0); err != nil {
		return fmt.Errorf("current sensor: %w", err)
	}
	if err = replace(a.file("previous.bin"), current, 0600); err != nil {
		return err
	}
	journal, err := json.Marshal(old)
	if err != nil {
		return err
	}
	if err = replace(a.file("pending.json"), journal, 0600); err != nil {
		return err
	}
	newPin := pin(tag, next)
	if err = a.service.stop(); err == nil {
		if err = a.replacePair(newPin, next); err == nil {
			err = a.restart(newPin)
		}
	}
	if err != nil {
		if rollback := a.recover(); rollback != nil {
			return fmt.Errorf("upgrade failed: %v; recovery incomplete, retry recover: %w", err, rollback)
		}
		return fmt.Errorf("restored %s after failed upgrade: %w", old.Version, err)
	}
	return a.finish()
}

func manage(args []string) error {
	if runtime.GOARCH != "amd64" {
		return errors.New("native releases require x86-64")
	}
	a, err := localInstallation()
	if err != nil {
		return err
	}
	if args[0] == "check-installed" && len(args) == 1 {
		p, _, err := checked(a.file("agent.json"), a.binary)
		if err == nil {
			fmt.Println("verified installed agent", p.Version)
		}
		return err
	}
	if !(args[0] == "recover" && len(args) == 1 || args[0] == "apply" && len(args) == 3) {
		return errors.New("usage: sf-update apply TAG STAGED_DIRECTORY | recover | check-installed")
	}
	lock, err := lockFile(a.file("update.lock"))
	if err != nil {
		return fmt.Errorf("cannot lock installed agent: %w", err)
	}
	defer lock.Close()
	if args[0] == "recover" {
		return a.recover()
	}
	return a.apply(args[1], args[2])
}
