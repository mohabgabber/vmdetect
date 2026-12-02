package detection

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestInventoryOutcomes(t *testing.T) {
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	for _, tc := range []struct {
		name string
		host ComputerSystem
		want string
	}{
		{"guest", ComputerSystem{"VMware, Inc.", "VMware Virtual Platform", &yes}, "VMware"},
		{"physical", ComputerSystem{"Example Hardware", "Example Workstation", &no}, "No supported"},
		{"incomplete", ComputerSystem{}, "Insufficient"},
		{"host hypervisor", ComputerSystem{"Example Hardware", "Example Workstation", &yes}, "uncertain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Evaluate(tc.host, rules)
			if !strings.Contains(report.Summary, tc.want) || len(report.Evidence) != len(rules)+1 {
				t.Fatalf("%+v", report)
			}
			var buf bytes.Buffer
			if err := Print(&buf, report, "json"); err != nil || !json.Valid(buf.Bytes()) {
				t.Fatalf("invalid JSON: %v", err)
			}
			if strings.Contains(buf.String(), tc.host.Model) && tc.host.Model != "" {
				t.Fatal("raw host model appeared in the report")
			}
			if tc.name == "incomplete" && report.Evidence[0].Status != Unavailable {
				t.Fatal("missing property must be unavailable")
			}
		})
	}
}
