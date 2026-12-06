//go:build ios

package main

// crashOutput {path}: where the Go runtime writes a fatal panic. In the packet tunnel a Go panic ends the process with
// exit status 2 and no iOS crash report (stderr goes nowhere): the tunnel just vanished and iOS started a new one.
// The tunnel reads the file at its next start and copies it into diag.log.

import (
	"encoding/json"
	"errors"
	"os"
	"runtime/debug"
)

var crashFile *os.File

func init() {
	extraCmds["crashOutput"] = func(st *state, req request) (map[string]any, error) {
		var a struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(req.Raw, &a); err != nil {
			return nil, err
		}
		if a.Path == "" {
			return nil, errors.New("no path")
		}
		f, err := os.OpenFile(a.Path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
			f.Close()
			return nil, err
		}
		if crashFile != nil {
			crashFile.Close()
		}
		crashFile = f
		return nil, nil
	}
}
