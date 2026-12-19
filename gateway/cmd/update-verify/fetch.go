package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

var packages = map[string]string{
	"linux-agent":   "sentinelforge-agent-linux-x86_64.tar.gz",
	"windows-agent": "sentinelforge-agent-windows-x86_64.zip",
	"mainframe":     "sentinelforge-mainframe-linux-x86_64.tar.gz",
}

var versionSyntax = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$`)

func validVersion(tag string) bool {
	return len(tag) <= 64 && versionSyntax.MatchString(tag) && semver.IsValid(tag)
}

func matchesPackage(name string, body, sums []byte) bool {
	digest := sha256.Sum256(body)
	expected := hex.EncodeToString(digest[:]) + "  " + name
	return strings.Count(string(sums), "  "+name+"\n") == 1 && strings.Contains("\n"+string(sums), "\n"+expected+"\n")
}

// Fetch only stages an explicitly selected version. Keep the signed metadata
// so the privileged installer can verify everything again with local trust.
func fetch(tag, target, keys, out string) error {
	name, ok := packages[target]
	if !ok || !validVersion(tag) {
		return errors.New("expected a version tag and linux-agent, windows-agent or mainframe")
	}
	keyData, err := os.ReadFile(keys)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.Hostname() != "release-assets.githubusercontent.com" {
			return errors.New("unexpected release redirect")
		}
		return nil
	}}
	download := func(file string, limit int64) ([]byte, error) {
		res, err := client.Get("https://github.com/coldman07/SentinelForge/releases/download/" + tag + "/" + file)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", file, res.Status)
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > limit {
			return nil, errors.New("release file exceeds size limit")
		}
		return body, nil
	}
	sums, err := download("SHA256SUMS", 4096)
	if err != nil {
		return err
	}
	signature, err := download("SHA256SUMS.json", 4096)
	if err != nil {
		return err
	}
	m, err := verify(sums, keyData, signature)
	if err != nil {
		return err
	}
	if m.Version != tag {
		return errors.New("release version mismatch")
	}
	body, err := download(name, 128<<20)
	if err != nil {
		return err
	}
	if !matchesPackage(name, body, sums) {
		return errors.New("download does not match signed package name and digest")
	}
	if err := os.Mkdir(out, 0700); err != nil {
		return err
	}
	for file, data := range map[string][]byte{"SHA256SUMS": sums, "SHA256SUMS.json": signature, name: body} {
		if err := writeNew(filepath.Join(out, file), data, 0600); err != nil {
			return err
		}
	}
	return nil
}
