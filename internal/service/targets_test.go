package service

import (
	"reflect"
	"strings"
	"testing"
)

func TestCanonicalTarget(t *testing.T) {
	for input, want := range map[string]string{
		"as003333": "AS3333", "192.0.2.17/24": "192.0.2.0/24",
		"192.0.2.17/32": "192.0.2.17", "2001:db8::1/128": "2001:db8::1",
		"2001:db8:a::20/48": "2001:db8:a::/48",
	} {
		got, err := CanonicalTarget(input)
		if err != nil || got != want {
			t.Errorf("%s: %s (%v)", input, got, err)
		}
	}
	for _, input := range []string{"AS0", "AS-1", "AS4294967296", "::/0", "0.0.0.0/0", "fe80::1%lo", "::ffff:192.0.2.1/128", "192.0.2.0/33"} {
		if _, err := CanonicalTarget(input); err == nil {
			t.Errorf("принята цель %s", input)
		}
	}
}

func TestASNUsesOnlyCurrentPrefixes(t *testing.T) {
	const payload = `{"status":"ok","data":{"resource":"3333","query_endtime":"2026-12-01T08:00:00","prefixes":[
	{"prefix":"192.0.2.0/24","timelines":[{"endtime":"2026-12-01T08:00:00"}]},
	{"prefix":"198.51.100.0/24","timelines":[{"endtime":"2026-11-29T08:00:00"}]},
	{"prefix":"2001:db8::/32","timelines":[{"endtime":"2026-12-01T08:00:00"}]}]}}`
	got, err := readASNPrefixes(strings.NewReader(payload), "AS3333")
	if err != nil || !reflect.DeepEqual(got, []string{"192.0.2.0/24", "2001:db8::/32"}) {
		t.Fatal(got, err)
	}
	for _, broken := range []string{strings.Replace(payload, "3333", "3334", 1), strings.Replace(payload, "192.0.2.0/24", "0.0.0.0/0", 1), strings.Replace(payload, "ok", "error", 1), "{}"} {
		if _, err := readASNPrefixes(strings.NewReader(broken), "AS3333"); err == nil {
			t.Fatal("принят неверный ответ")
		}
	}
}
