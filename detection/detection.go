// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024 CyberHotline - Mohab Gabber

package detection

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

type Status string

const (
	Observed    Status = "Observed"
	Absent      Status = "Absent"
	Unavailable Status = "Unavailable"
)

type Evidence struct {
	Signal string `json:"signal"`
	Status Status `json:"status"`
	Note   string `json:"note"`
}

type Report struct {
	Schema   int        `json:"schema"`
	Summary  string     `json:"summary"`
	Evidence []Evidence `json:"evidence"`
}

type ComputerSystem struct {
	Manufacturer      string
	Model             string
	HypervisorPresent *bool
}

func Evaluate(system ComputerSystem, rules []Rule) Report {
	report := Report{Schema: 1, Summary: "No supported virtual-machine signature observed"}
	if system.HypervisorPresent == nil {
		report.Evidence = append(report.Evidence, Evidence{
			"Hypervisor present", Unavailable, "Windows did not return this field",
		})
	} else if *system.HypervisorPresent {
		report.Summary = "Hypervisor reported by Windows; guest status is uncertain"
		report.Evidence = append(report.Evidence, Evidence{
			"Hypervisor present", Observed, "Can also occur on a physical Windows host",
		})
	} else {
		report.Evidence = append(report.Evidence, Evidence{
			"Hypervisor present", Absent, "Windows reported no running hypervisor",
		})
	}

	identity := strings.ToLower(strings.TrimSpace(system.Manufacturer + " " + system.Model))
	if identity == "" {
		report.Summary = "Insufficient Windows inventory to determine guest status"
	}

	for _, rule := range rules {
		evidence := Evidence{rule.Name + " guest signature", Absent, "No matching inventory label"}
		if identity == "" {
			evidence.Status = Unavailable
			evidence.Note = "Manufacturer and model are unavailable"
		}
		for _, label := range rule.Labels {
			if strings.Contains(identity, label) {
				evidence.Status = Observed
				evidence.Note = "Matches a supported manufacturer or model label"
				report.Summary = "Virtual-machine inventory signature: " + rule.Name
				break
			}
		}
		report.Evidence = append(report.Evidence, evidence)
	}
	return report
}

func Print(w io.Writer, report Report, format string) error {
	switch format {
	case "json":
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	case "table":
		if _, err := fmt.Fprintf(w, "VMDetect · Windows virtualization inventory\n\n%s\n\n", report.Summary); err != nil {
			return err
		}
		table := tabwriter.NewWriter(w, 0, 4, 3, ' ', 0)
		fmt.Fprintln(table, "SIGNAL\tSTATUS\tEVIDENCE")
		for _, check := range report.Evidence {
			fmt.Fprintf(table, "%s\t%s\t%s\n", check.Signal, check.Status, check.Note)
		}
		return table.Flush()
	default:
		return fmt.Errorf("format must be table or json")
	}
}
