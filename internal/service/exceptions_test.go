package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExceptionValidation(t *testing.T) {
	for _, input := range [][3]string{{"192.0.2.10", "TCP", "443"}, {"2001:db8::10", "udp", "65535"}} {
		if _, err := ParseException(input[0], input[1], input[2]); err != nil {
			t.Fatal(err)
		}
	}
	for _, input := range [][3]string{{"192.0.2.0/33", "tcp", "443"}, {"host", "tcp", "443"}, {"fe80::1%eth0", "tcp", "443"}, {"::ffff:192.0.2.10", "tcp", "443"}, {"192.0.2.10", "icmp", "443"}, {"192.0.2.10", "tcp", "0"}, {"192.0.2.10", "udp", "65536"}, {"192.0.2.10;id", "tcp", "443"}} {
		if _, err := ParseException(input[0], input[1], input[2]); err == nil {
			t.Fatalf("accepted %v", input)
		}
	}
}

func TestExceptionStorageAndRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exceptions.json")
	if entries, err := LoadExceptions(path); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	data := `[{"ip":"192.0.2.10","protocol":"tcp","port":443},{"ip":"2001:db8::10","protocol":"udp","port":53}]`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := LoadExceptions(path)
	if err != nil {
		t.Fatal(err)
	}
	v4, v6 := exceptionLines(entries, IPv4), exceptionLines(entries, IPv6)
	if !strings.Contains(v4, "-s 192.0.2.10 -p tcp --dport 443") || strings.Contains(v4, "2001:") || !strings.Contains(v6, "-s 2001:db8::10 -p udp --dport 53") {
		t.Fatal(v4, v6)
	}
	if strings.Contains(v4+v6, "ACCEPT") || strings.Count(v4+v6, "-j RETURN") != 2 {
		t.Fatal(v4, v6)
	}
	if err := os.WriteFile(path, []byte(`[{"ip":"192.0.2.10","protocol":"tcp","port":443},{"ip":"192.0.2.10","protocol":"TCP","port":443}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExceptions(path); err == nil {
		t.Fatal("duplicate accepted")
	}
	if err := os.WriteFile(path, []byte(`broken`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExceptions(path); err == nil {
		t.Fatal("corrupt file accepted")
	}
}

func TestScopedRules(t *testing.T) {
	allow, err := ParseException("192.0.2.13/24", "TCP", "8000-8100,443,8001,443")
	if err != nil || allow.IP != "192.0.2.0/24" || allow.PortSpec() != "443,8000-8100" {
		t.Fatalf("allow = %+v, %v", allow, err)
	}
	drop, err := normalizeException(Exception{
		IP: "AS64500", Protocol: "udp", Port: 53, Action: "drop",
		Prefixes: []string{"192.0.2.0/24", "192.0.2.5/32", "2001:db8::8/128"},
	}, true)
	if err != nil || len(drop.Prefixes) != 2 || drop.Port != 0 || drop.Ports != "53" {
		t.Fatalf("drop = %+v, %v", drop, err)
	}
	entries := []Exception{drop, allow}
	v4, v6 := exceptionLines(entries, IPv4), exceptionLines(entries, IPv6)
	if !strings.Contains(v4, "--dport 8000:8100") || strings.Index(v4, "-j RETURN") >= strings.Index(v4, "-j DROP") {
		t.Fatal(v4)
	}
	if !strings.Contains(v6, "-s 2001:db8::8 -p udp --dport 53") || strings.Contains(v4+v6, "192.0.2.5") {
		t.Fatal(v4, v6)
	}

	current := "-A SCANNERS-BLOCK -p tcp --dport 22 -m comment --comment rkn-exception-helper -j RETURN\n" +
		"-A SCANNERS-BLOCK -p tcp --dport 23 -m comment --comment \"rkn-exception\" -j RETURN\n"
	batch := exceptionBatch(current, entries, IPv4)
	if strings.Contains(batch, "rkn-exception-helper") || !strings.Contains(batch, "-D SCANNERS-BLOCK -p tcp --dport 23") ||
		!strings.Contains(batch, "-I SCANNERS-BLOCK 2 -s 192.0.2.0/24") {
		t.Fatal(batch)
	}
}

func TestExceptionLoadRequiresExplicitAllTraffic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exceptions.json")
	if err := os.WriteFile(path, []byte(`[{"ip":"192.0.2.10"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExceptions(path); err == nil {
		t.Fatal("accepted implicit all-traffic exception")
	}
	if err := os.WriteFile(path, []byte(`[{"ip":"192.0.2.10","protocol":"all"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := LoadExceptions(path)
	if err != nil || len(entries) != 1 || entries[0].Protocol != "all" {
		t.Fatal(entries, err)
	}
}
