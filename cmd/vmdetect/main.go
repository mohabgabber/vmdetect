// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024 CyberHotline - Mohab Gabber

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mohabgabber/vmdetect/detection"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("vmdetect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "table", "output format: table or json")
	virtualBox := flags.Bool("vbchk", false, "limit guest signature checks to VirtualBox")
	vmware := flags.Bool("vmchk", false, "limit guest signature checks to VMware")
	all := flags.Bool("all", false, "check all bundled guest signatures (default)")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 || (*format != "table" && *format != "json") {
		fmt.Fprintln(stderr, "Usage: vmdetect [-format table|json] [-vbchk] [-vmchk]")
		return 2
	}

	rules, err := detection.Rules()
	if err != nil {
		fmt.Fprintln(stderr, "Cannot read bundled guest signature rules:", err)
		return 1
	}
	if !*all && (*virtualBox || *vmware) {
		selected := make([]detection.Rule, 0, 2)
		for _, rule := range rules {
			if (rule.Name == "VirtualBox" && *virtualBox) || (rule.Name == "VMware" && *vmware) {
				selected = append(selected, rule)
			}
		}
		rules = selected
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	system, collectErr := detection.Collect(ctx)
	if err := detection.Print(stdout, detection.Evaluate(system, rules), *format); err != nil {
		fmt.Fprintln(stderr, "Write report:", err)
		return 1
	}
	if collectErr != nil {
		fmt.Fprintln(stderr, collectErr)
		return 1
	}
	return 0
}
