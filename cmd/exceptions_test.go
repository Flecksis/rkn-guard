package main

import (
	"bytes"
	"testing"

	"github.com/Flecksis/rkn-guard/internal/service"
	"github.com/spf13/cobra"
)

func TestTrafficRuleCLI(t *testing.T) {
	ban, err := parseTrafficRuleArgs([]string{"add", "AS64496", "tcp", "80,443,8000-8010"}, "drop")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := parseTrafficRuleArgs([]string{"delete", "2001:db8:1::/48"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if ban.Action != "drop" || ban.Protocol != "tcp" || allow.Action != "" || allow.PortSpec() != "" {
		t.Fatalf("unexpected rules: %#v %#v", ban, allow)
	}
	if _, err := parseTrafficRuleArgs([]string{"add", "192.0.2.1", "tcp", ""}, "drop"); err == nil {
		t.Fatal("accepted protocol without ports")
	}
	refresh, err := parseTrafficRuleArgs([]string{"refresh", "AS64496", "tcp", "80,443,8000-8010"}, "drop")
	if err != nil || refresh.IP != ban.IP || refresh.PortSpec() != ban.PortSpec() {
		t.Fatalf("refresh = %#v, %v", refresh, err)
	}

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	entries := []service.Exception{ban, allow}
	printTrafficRules(cmd, entries, "drop", "empty")
	if got := out.String(); got != "AS64496 tcp 80,443,8000-8010\n" {
		t.Fatalf("bans list = %q", got)
	}
	out.Reset()
	printTrafficRules(cmd, entries, "", "empty")
	if got := out.String(); got != "2001:db8:1::/48\n" {
		t.Fatalf("exceptions list = %q", got)
	}
}
