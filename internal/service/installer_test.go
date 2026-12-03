package service

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestNetfilterPlugins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix permissions")
	}
	dir := t.TempDir()
	v4 := filepath.Join(dir, "15-ip4tables")
	v6 := filepath.Join(dir, "25-ip6tables")
	write := func(path string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	if hasNetfilterPlugins(dir) {
		t.Fatal("accepted missing plugins")
	}
	write(v4, 0755)
	if hasNetfilterPlugins(dir) {
		t.Fatal("accepted missing IPv6 plugin")
	}
	write(v6, 0644)
	if hasNetfilterPlugins(dir) {
		t.Fatal("accepted non-executable IPv6 plugin")
	}
	if err := os.Chmod(v6, 0755); err != nil {
		t.Fatal(err)
	}
	if !hasNetfilterPlugins(dir) {
		t.Fatal("rejected IPv4 and IPv6 plugins")
	}
	if err := os.Remove(v4); err != nil {
		t.Fatal(err)
	}
	if hasNetfilterPlugins(dir) {
		t.Fatal("accepted missing IPv4 plugin")
	}
}
