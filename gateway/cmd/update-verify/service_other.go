//go:build !linux && !windows

package main

import (
	"errors"
	"os"
)

var unsupported = errors.New("service management requires Windows or Linux")

func localInstallation() (installation, error) { return installation{}, unsupported }
func lockFile(string) (*os.File, error)        { return nil, unsupported }
func commitFile(from, to string) error         { return os.Rename(from, to) }
func syncDirectory(string) error               { return nil }
