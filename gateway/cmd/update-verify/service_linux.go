package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type systemd struct{}

func localInstallation() (installation, error) {
	if os.Geteuid() != 0 {
		return installation{}, fmt.Errorf("agent maintenance requires root")
	}
	return installation{
		config: "/etc/sentinelforge-agent", binary: "/usr/local/sbin/sentinelforge-agent",
		marker: "/var/lib/sentinelforge-agent/sensor.ready", target: "linux-agent", service: systemd{},
	}, nil
}

func systemctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", append(args, "sentinelforge-agent.service")...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LANG=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("systemctl %s: %w: %s", args[0], err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func (systemd) stop() error  { _, err := systemctl("stop"); return err }
func (systemd) start() error { _, err := systemctl("start"); return err }
func (systemd) pid() (int, error) {
	out, err := systemctl("show", "--property=MainPID", "--value")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(out)
}

func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func commitFile(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(to))
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
