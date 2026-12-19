package main

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type scm struct{}

func localInstallation() (installation, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return installation{}, errors.New("run agent maintenance as administrator")
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return installation{}, err
	}
	root := filepath.Join(base, "SentinelForge Agent")
	return installation{config: root, binary: filepath.Join(root, "sentinelforge-windows-sensor.exe"),
		marker: filepath.Join(root, "sensor.ready"), target: "windows-agent", service: scm{}}, nil
}

func withService(action func(*mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	s, err := manager.OpenService("SentinelForgeWindowsSensor")
	if err != nil {
		return err
	}
	defer s.Close()
	return action(s)
}

func (scm) stop() error {
	return withService(func(s *mgr.Service) error {
		deadline := time.Now().Add(45 * time.Second)
		sent := false
		for time.Now().Before(deadline) {
			status, err := s.Query()
			if err != nil {
				return err
			}
			if status.State == svc.Stopped {
				return nil
			}
			if status.State == svc.Running && !sent {
				if _, err = s.Control(svc.Stop); err != nil {
					return err
				}
				sent = true
			}
			time.Sleep(250 * time.Millisecond)
		}
		return errors.New("timeout stopping Windows sensor")
	})
}
func (scm) start() error { return withService(func(s *mgr.Service) error { return s.Start() }) }
func (scm) pid() (int, error) {
	pid := 0
	err := withService(func(s *mgr.Service) error {
		state, err := s.Query()
		if err == nil && state.State == svc.Running {
			pid = int(state.ProcessId)
		}
		return err
	})
	return pid, err
}

func lockFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

func commitFile(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func syncDirectory(string) error { return nil }
