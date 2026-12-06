package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const ExceptionsPath = "/etc/rkn-guard/exceptions.json"
const exceptionMarker = "rkn-exception"

type Exception struct {
	IP       string   `json:"ip"`
	Protocol string   `json:"protocol,omitempty"`
	Port     int      `json:"port,omitempty"`
	Ports    string   `json:"ports,omitempty"`
	Action   string   `json:"action,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
}

func ParseException(target, protocol, ports string) (Exception, error) {
	target, err := CanonicalTarget(target)
	if err != nil {
		return Exception{}, err
	}
	entry := Exception{IP: target, Protocol: strings.ToLower(protocol)}
	if (entry.Protocol == "" || entry.Protocol == "all") && ports == "" {
		entry.Protocol = "all"
		return entry, nil
	}
	if entry.Protocol != "tcp" && entry.Protocol != "udp" {
		return Exception{}, fmt.Errorf("укажите TCP или UDP")
	}
	ranges, err := parsePortRanges(ports)
	if err != nil {
		return Exception{}, err
	}
	if len(ranges) == 1 && ranges[0].first == ranges[0].last {
		entry.Port = ranges[0].first
	} else {
		parts := make([]string, 0, len(ranges))
		for _, span := range ranges {
			s := strconv.Itoa(span.first)
			if span.last != span.first {
				s += "-" + strconv.Itoa(span.last)
			}
			parts = append(parts, s)
		}
		entry.Ports = strings.Join(parts, ",")
	}
	return entry, nil
}

type portRange struct{ first, last int }

func parsePortRanges(ports string) ([]portRange, error) {
	parsePort := func(raw string) int {
		for _, digit := range raw {
			if digit < '0' || digit > '9' {
				return 0
			}
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 65535 {
			return 0
		}
		return n
	}
	var ranges []portRange
	for _, part := range strings.Split(ports, ",") {
		first, last, isRange := strings.Cut(strings.TrimSpace(part), "-")
		lo := parsePort(first)
		hi := lo
		if isRange {
			hi = parsePort(last)
		}
		if lo == 0 || hi < lo {
			return nil, fmt.Errorf("укажите порт 1–65535 или диапазон, например 22,80,8000-8100")
		}
		ranges = append(ranges, portRange{lo, hi})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].first < ranges[j].first })
	merged := ranges[:0]
	for _, span := range ranges {
		if n := len(merged); n > 0 && span.first <= merged[n-1].last+1 {
			merged[n-1].last = max(merged[n-1].last, span.last)
		} else {
			merged = append(merged, span)
		}
	}
	return merged, nil
}

func (e Exception) PortSpec() string {
	if e.Port != 0 {
		return strconv.Itoa(e.Port)
	}
	return e.Ports
}

func (e Exception) key() [4]string {
	return [4]string{e.IP, e.Protocol, e.PortSpec(), e.Action}
}

func normalizeException(entry Exception, requirePrefixes bool) (Exception, error) {
	if entry.Protocol == "" && entry.PortSpec() == "" {
		return Exception{}, fmt.Errorf("не указан протокол правила")
	}
	if entry.Port != 0 && entry.Ports != "" {
		return Exception{}, fmt.Errorf("указаны два поля портов")
	}
	normalized, err := ParseException(entry.IP, entry.Protocol, entry.PortSpec())
	if err != nil {
		return Exception{}, err
	}
	switch entry.Action {
	case "", "allow":
	case "drop":
		normalized.Action = entry.Action
		if normalized.Port != 0 {
			normalized.Ports = strconv.Itoa(normalized.Port)
			normalized.Port = 0
		}
	default:
		return Exception{}, fmt.Errorf("неизвестное действие правила")
	}
	if !strings.HasPrefix(normalized.IP, "AS") {
		if len(entry.Prefixes) != 0 {
			return Exception{}, fmt.Errorf("снимок подсетей допустим только для ASN")
		}
		return normalized, nil
	}
	if requirePrefixes && len(entry.Prefixes) == 0 {
		return Exception{}, fmt.Errorf("у %s нет сохранённых подсетей", normalized.IP)
	}
	seen := map[string]bool{}
	for _, raw := range entry.Prefixes {
		target, err := CanonicalTarget(raw)
		if err != nil || strings.HasPrefix(target, "AS") {
			return Exception{}, fmt.Errorf("некорректная подсеть %s", raw)
		}
		if !seen[target] {
			normalized.Prefixes = append(normalized.Prefixes, target)
			seen[target] = true
		}
	}
	normalized.Prefixes = compactTargets(normalized.Prefixes)
	return normalized, nil
}
func compactTargets(targets []string) []string {
	prefixFor := func(value string) netip.Prefix {
		if addr, err := netip.ParseAddr(value); err == nil {
			return netip.PrefixFrom(addr, addr.BitLen())
		}
		return netip.MustParsePrefix(value)
	}
	present := make(map[netip.Prefix]bool, len(targets))
	for _, target := range targets {
		present[prefixFor(target)] = true
	}

	result := targets[:0]
	for _, target := range targets {
		prefix := prefixFor(target)
		covered := false
		for bits := prefix.Bits() - 1; bits >= 0; bits-- {
			if present[netip.PrefixFrom(prefix.Addr(), bits).Masked()] {
				covered = true
				break
			}
		}
		if !covered {
			result = append(result, target)
		}
	}
	sort.Strings(result)
	return result
}
func LoadExceptions(path string) ([]Exception, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []Exception
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	seen := map[[4]string]bool{}
	for i, entry := range entries {
		normalized, err := normalizeException(entry, true)
		if err != nil {
			return nil, err
		}
		if seen[normalized.key()] {
			return nil, fmt.Errorf("повтор исключения")
		}
		entries[i] = normalized
		seen[normalized.key()] = true
	}
	return entries, nil
}

func (e Exception) targets(version IPVersion) []string {
	targets := e.Prefixes
	if len(targets) == 0 {
		targets = []string{e.IP}
	}
	var result []string
	for _, target := range targets {
		isV6 := strings.Contains(target, ":")
		if isV6 == (version == IPv6) {
			result = append(result, target)
		}
	}
	return result
}

func orderedExceptions(entries []Exception) []Exception {
	ordered := make([]Exception, 0, len(entries))
	for _, action := range []string{"", "drop"} {
		for _, entry := range entries {
			if entry.Action == action {
				ordered = append(ordered, entry)
			}
		}
	}
	return ordered
}

func (e Exception) rules(version IPVersion) [][]string {
	verdict := "RETURN"
	if e.Action == "drop" {
		verdict = "DROP"
	}
	var rules [][]string
	for _, target := range e.targets(version) {
		for _, port := range strings.Split(e.PortSpec(), ",") {
			args := []string{"-s", target}
			if port != "" {
				args = append(args, "-p", e.Protocol, "--dport", strings.ReplaceAll(port, "-", ":"))
			}
			rules = append(rules, append(args, "-m", "comment", "--comment", exceptionMarker, "-j", verdict))
		}
	}
	return rules
}

func exceptionLines(entries []Exception, version IPVersion) string {
	var out strings.Builder
	for _, entry := range orderedExceptions(entries) {
		for _, rule := range entry.rules(version) {
			fmt.Fprintf(&out, "-A %s %s\n", chainName, strings.Join(rule, " "))
		}
	}
	return out.String()
}

// Заменяем свои правила одной транзакцией.
func (s *IptablesService) syncExceptions(entries []Exception, version IPVersion) error {
	name := s.iptablesCmd.getCommand(version)
	output, err := s.cmdSvc.RunOutput(name, "-w", "-S", chainName)
	if err != nil {
		return err
	}
	batch := exceptionBatch(output, entries, version)
	if batch == "" {
		return nil
	}
	cmd := exec.Command(name+"-restore", "-w", "10", "--noflush")
	cmd.Stdin = strings.NewReader(batch)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s-restore: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func exceptionBatch(current string, entries []Exception, version IPVersion) string {
	var batch strings.Builder
	prefix := "-A " + chainName + " "
	for _, line := range strings.Split(current, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		for _, marker := range []string{exceptionMarker, "\"" + exceptionMarker + "\""} {
			suffix := " --comment " + marker + " -j "
			if strings.HasSuffix(line, suffix+"RETURN") || strings.HasSuffix(line, suffix+"DROP") {
				batch.WriteString("-D " + strings.TrimPrefix(line, "-A ") + "\n")
				break
			}
		}
	}
	position := 2
	for _, entry := range orderedExceptions(entries) {
		for _, rule := range entry.rules(version) {
			fmt.Fprintf(&batch, "-I %s %d %s\n", chainName, position, strings.Join(rule, " "))
			position++
		}
	}
	if batch.Len() == 0 {
		return ""
	}
	return "*filter\n" + batch.String() + "COMMIT\n"
}

// Сначала сохраняем конфигурацию, затем применяем; при ошибке возвращаем прежнюю.
func (s *IptablesService) ChangeException(action string, entry Exception) error {
	entry, err := normalizeException(entry, false)
	if err != nil {
		return err
	}
	old, err := LoadExceptions(ExceptionsPath)
	if err != nil {
		return err
	}
	next := append([]Exception(nil), old...)
	found := -1
	for i, e := range next {
		if e.key() == entry.key() {
			found = i
		}
	}
	switch action {
	case "add", "refresh":
		if action == "add" && found >= 0 {
			return fmt.Errorf("правило уже есть")
		}
		isASN := strings.HasPrefix(entry.IP, "AS")
		if action == "refresh" {
			if !isASN {
				return fmt.Errorf("обновить можно только подсети ASN")
			}
			if found < 0 {
				return fmt.Errorf("правило не найдено")
			}
		}
		if isASN {
			entry.Prefixes, err = ResolveTarget(entry.IP)
			if err != nil {
				return err
			}
			entry, err = normalizeException(entry, true)
			if err != nil {
				return err
			}
		}
		if action == "refresh" {
			if slices.Equal(old[found].Prefixes, entry.Prefixes) {
				return nil
			}
			next[found] = entry
		} else {
			next = append(next, entry)
		}
	case "delete":
		if found < 0 {
			return fmt.Errorf("правило не найдено")
		}
		next = append(next[:found], next[found+1:]...)
	default:
		return fmt.Errorf("неизвестное действие")
	}
	state, err := LoadFirewall()
	if err != nil {
		return err
	}
	if state.Backend == "iptables" && action != "delete" {
		ruleCount := 0
		for _, rule := range next {
			targetCount := max(1, len(rule.Prefixes))
			ruleCount += targetCount * (strings.Count(rule.PortSpec(), ",") + 1)
			if ruleCount > 4096 {
				return fmt.Errorf("для iptables доступно до 4096 правил с учётом подсетей и портов")
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(ExceptionsPath), 0755); err != nil {
		return err
	}
	save := func(entries []Exception) error {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return err
		}
		return atomicWriteFile(ExceptionsPath, data, 0600)
	}
	apply := func(entries []Exception) error {
		if state.Backend != "iptables" {
			return applyNFTRules(s.cmdSvc, state, entries, false)
		}
		for _, version := range []IPVersion{IPv4, IPv6} {
			if err := s.syncExceptions(entries, version); err != nil {
				return err
			}
		}
		return s.Save()
	}
	if err := save(next); err != nil {
		return err
	}
	if err := apply(next); err != nil {
		return errors.Join(err, save(old), apply(old))
	}
	return nil
}
