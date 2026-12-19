package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateTrustRotation(t *testing.T) {
	dir := t.TempDir()
	p := func(file string) string { return filepath.Join(dir, file) }
	if err := os.WriteFile(p("data"), []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} {
		if err := run([]string{"keygen", p(id + ".key"), p(id + ".pub")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := run([]string{"sign", p("data"), "v0.1.0-rc.1", p("second.key"), p("signed")}); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(p(name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	data, manifest := read("data"), read("signed")
	first, second := read("first.pub"), read("second.pub")
	if _, err := verify(data, first, manifest); err == nil {
		t.Fatal("untrusted key accepted")
	}
	if _, err := verify(data, append(first, second...), manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(data, second, manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := verify([]byte("modified"), second, manifest); err == nil {
		t.Fatal("modified data accepted")
	}
	if err := fetch("../", "linux-agent", p("first.pub"), dir); err == nil {
		t.Fatal("invalid version accepted")
	}
}
