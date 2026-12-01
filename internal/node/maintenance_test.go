package node

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNodeMaintenancePreservesPendingTrafficAndRollback(t *testing.T) {
	base := t.TempDir()
	settings := Settings{Directory: filepath.Join(base, "state"), Executable: filepath.Join(base, "hopx-node")}
	spool := filepath.Join(settings.Directory, "reports")
	if err := os.MkdirAll(spool, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	pending := filepath.Join(settings.Directory, "update.pending")
	previous := settings.Executable + ".previous"
	candidate := settings.Executable + ".candidate"
	report := filepath.Join(spool, "0001-report.json")
	identity := filepath.Join(settings.Directory, "identity.json")
	newTemp := filepath.Join(settings.Directory, ".hopx-12")
	folder := filepath.Join(settings.Directory, ".hopx-13")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(folder, old, old); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(settings.Directory, ".hopx-14")
	if err := os.Symlink(identity, link); err != nil {
		t.Fatal(err)
	}
	orphans := []string{
		filepath.Join(settings.Directory, ".hopx-123"), filepath.Join(settings.Directory, ".hopx-haproxy-123"),
		filepath.Join(spool, ".hopx-123"), filepath.Join(base, ".hopx-upgrade-123"),
	}
	for _, path := range append(orphans, report, identity, previous, candidate, pending, newTemp) {
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		if path != newTemp {
			if err := os.Chtimes(path, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := cleanNodeFiles(settings, spool, now); err != nil {
		t.Fatal(err)
	}
	for _, path := range orphans {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("orphan %q remained: %v", path, err)
		}
	}
	for _, path := range []string{previous, candidate, pending, report, identity, newTemp, folder, link} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("protected file %q was removed: %v", path, err)
		}
	}
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}
	if err := cleanNodeFiles(settings, spool, now); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{candidate, previous} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("old upgrade file %q remained: %v", path, err)
		}
	}
}

func TestPendingReportsSelectsOldestBatchAndSkipsTemps(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"0002-report.json", ".hopx-137", "0001-report.json", "other.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	count, oldest, err := pendingReports(dir)
	if err != nil || count != 2 || oldest != "0001-report.json" {
		t.Fatalf("pending reports = %d, %q, %v", count, oldest, err)
	}
}
