package service

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rs/zerolog"
)

func TestRemoveManagedIPSetConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipset.conf")
	link := filepath.Join(dir, "linked.conf")
	if err := os.Symlink(filepath.Base(path), link); err != nil {
		t.Fatal(err)
	}
	foreign := "# " + ipsetV4Name + " comment\n\ncreate admin_set hash:ip\nadd admin_set 192.0.2.3\n"
	writePersistenceFixture(t, path, foreign+"create "+ipsetV4Name+" hash:net\n", 0640)
	if err := removeManagedIPSetConfig(link); err != nil {
		t.Fatal(err)
	}
	checkPersistenceFixture(t, path, foreign)
	if target, err := os.Readlink(link); err != nil || target != filepath.Base(path) {
		t.Fatalf("ipset symlink changed: %q, %v", target, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("ipset.conf mode = %v, want 0640", info.Mode().Perm())
	}
	foreign = "# keep this comment\n\n" + foreign + "\n"
	writePersistenceFixture(t, path, foreign, 0640)
	if err := removeManagedIPSetConfig(link); err != nil {
		t.Fatal(err)
	}
	checkPersistenceFixture(t, path, foreign)
	if target, err := os.Readlink(link); err != nil || target != filepath.Base(path) {
		t.Fatalf("ipset symlink changed: %q, %v", target, err)
	}
}

func TestSaveRulesPreservesPreviousDumpsOnCommandFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	writePersistenceFixture(t, filepath.Join(dir, "iptables-save"), "#!/bin/sh\necho new\n", 0700)
	writePersistenceFixture(t, filepath.Join(dir, "ip6tables-save"), "#!/bin/sh\necho partial\nexit 1\n", 0700)
	v4, v6 := filepath.Join(dir, "rules.v4"), filepath.Join(dir, "rules.v6")
	writePersistenceFixture(t, v4, "old v4", 0640)
	writePersistenceFixture(t, v6, "old v6", 0640)
	logger := zerolog.Nop()
	if err := NewIptablesCommandService(logger, NewCommandService(logger)).SaveRules(v4, v6); err == nil {
		t.Fatal("expected save failure")
	}
	checkPersistenceFixture(t, v4, "old v4")
	checkPersistenceFixture(t, v6, "old v6")

	writePersistenceFixture(t, filepath.Join(dir, "ip6tables-save"), "#!/bin/sh\necho new6\n", 0700)
	if err := NewIptablesCommandService(logger, NewCommandService(logger)).SaveRules(v4, v6); err != nil {
		t.Fatal(err)
	}
	checkPersistenceFixture(t, v4, "new\n")
	checkPersistenceFixture(t, v6, "new6\n")
	info, err := os.Stat(v4)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0640 {
		t.Fatalf("rules.v4 mode = %v, want 0640", info.Mode().Perm())
	}
	linkedDir := t.TempDir()
	link := filepath.Join(linkedDir, "linked.v6")
	if err := os.Symlink(v6, link); err != nil {
		t.Fatal(err)
	}
	writePersistenceFixture(t, v6, "old v6", 0640)
	service := NewIptablesCommandService(logger, NewCommandService(logger))
	if err := service.SaveRules(v4, link); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(link); err != nil || target != v6 {
		t.Fatalf("rules symlink changed: %q, %v", target, err)
	}
	checkPersistenceFixture(t, v6, "new6\n")
	info, err = os.Stat(v6)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("linked target metadata = %v, %v", info, err)
	}

	writePersistenceFixture(t, v6, "keep v6", 0640)
	if err := service.SaveRules(v6, link); err == nil {
		t.Fatal("expected save to reject shared destination")
	}
	checkPersistenceFixture(t, v6, "keep v6")

	dangling := filepath.Join(linkedDir, "dangling.v6")
	if err := os.Symlink(filepath.Join(dir, "missing"), dangling); err != nil {
		t.Fatal(err)
	}
	writePersistenceFixture(t, v4, "keep v4", 0640)
	if err := service.SaveRules(v4, dangling); err == nil {
		t.Fatal("expected save to reject dangling symlink")
	}
	checkPersistenceFixture(t, v4, "keep v4")
}
func writePersistenceFixture(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func checkPersistenceFixture(t *testing.T, path, expected string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != expected {
		t.Fatalf("%s: got %q (%v), want %q", path, data, err, expected)
	}
}
