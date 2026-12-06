package service

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

func CanonicalTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToUpper(raw), "AS") {
		n, err := strconv.ParseUint(raw[2:], 10, 32)
		if err != nil || n == 0 || n == 4294967295 {
			return "", fmt.Errorf("некорректный ASN: %s", raw)
		}
		return fmt.Sprintf("AS%d", n), nil
	}
	if p, err := netip.ParsePrefix(raw); err == nil && !p.Addr().Is4In6() && p.Bits() > 0 {
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String(), nil
		}
		return p.Masked().String(), nil
	}
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" && !a.Is4In6() {
		return a.String(), nil
	}
	return "", fmt.Errorf("укажите IP, подсеть с ненулевой маской или ASN")
}

func ResolveTarget(raw string) ([]string, error) {
	target, err := CanonicalTarget(raw)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(target, "AS") {
		return []string{target}, nil
	}
	client := http.Client{Timeout: 25 * time.Second}
	response, err := client.Get("https://stat.ripe.net/data/announced-prefixes/data.json?sourceapp=rkn-guard&resource=" + target)
	if err != nil {
		return nil, fmt.Errorf("RIPEstat: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RIPEstat: %s", response.Status)
	}
	return readASNPrefixes(response.Body, target)
}

func readASNPrefixes(body io.Reader, target string) ([]string, error) {
	var result struct {
		Status string
		Data   struct {
			Resource string
			End      string `json:"query_endtime"`
			Prefixes []struct {
				Prefix    string
				Timelines []struct {
					End string `json:"endtime"`
				}
			}
		}
	}
	const limit = 16 << 20
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit || json.Unmarshal(data, &result) != nil || result.Status != "ok" ||
		result.Data.Resource != target[2:] || result.Data.End == "" {
		return nil, fmt.Errorf("некорректный ответ RIPEstat для %s", target)
	}
	seen := make(map[netip.Prefix]bool)
	for _, row := range result.Data.Prefixes {
		for _, span := range row.Timelines {
			if span.End != result.Data.End {
				continue
			}
			p, err := netip.ParsePrefix(row.Prefix)
			if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || p != p.Masked() {
				return nil, fmt.Errorf("RIPEstat вернул некорректную подсеть %q", row.Prefix)
			}
			seen[p] = true
			break
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("RIPEstat не нашёл объявленных подсетей для %s", target)
	}
	var prefixes []string
	for p := range seen {
		prefixes = append(prefixes, p.String())
	}
	sort.Strings(prefixes)
	return prefixes, nil
}
