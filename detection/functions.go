// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024 CyberHotline - Mohab Gabber

package detection

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

//go:embed vendors.json
var vendorData []byte

type Rule struct {
	Name   string   `json:"name"`
	Labels []string `json:"labels"`
}

func Rules() ([]Rule, error) {
	var rules []Rule
	err := json.Unmarshal(vendorData, &rules)
	return rules, err
}

func Collect(ctx context.Context) (ComputerSystem, error) {
	if runtime.GOOS != "windows" {
		return ComputerSystem{}, errors.New("Windows inventory is unavailable on this platform")
	}

	// Query only the three public CIM properties required for the report.
	root := os.Getenv("SystemRoot")
	if !filepath.IsAbs(root) {
		return ComputerSystem{}, errors.New("Windows SystemRoot is unavailable")
	}
	shell := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	script := "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " +
		"Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | " +
		"Select-Object Manufacturer,Model,HypervisorPresent | ConvertTo-Json -Compress"
	out, err := exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return ComputerSystem{}, fmt.Errorf("query Windows inventory: %w", err)
	}
	var system ComputerSystem
	if err := json.Unmarshal(out, &system); err != nil {
		return ComputerSystem{}, fmt.Errorf("decode Windows inventory: %w", err)
	}
	return system, nil
}
