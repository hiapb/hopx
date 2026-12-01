package node

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const nodeMaintenanceInterval = 24 * time.Hour

// Only remove abandoned files created by HopX. The durable report queue,
// active configuration and an in-progress upgrade are left to their owners.
func cleanNodeFiles(settings Settings, spool string, now time.Time) error {
	cutoff := now.Add(-nodeMaintenanceInterval)
	err := errors.Join(
		cleanNodeTemps(settings.Directory, cutoff, ".hopx-", ".hopx-haproxy-"),
		cleanNodeTemps(spool, cutoff, ".hopx-"),
	)
	if settings.Executable == "" {
		return err
	}
	err = errors.Join(err, cleanNodeTemps(filepath.Dir(settings.Executable), cutoff, ".hopx-upgrade-"))
	for _, name := range []string{"update.pending", "update.attempted"} {
		if _, status := os.Lstat(filepath.Join(settings.Directory, name)); !os.IsNotExist(status) {
			return err
		}
	}
	return errors.Join(err,
		removeOldNodeFile(settings.Executable+".candidate", cutoff),
		removeOldNodeFile(settings.Executable+".previous", cutoff),
	)
}

func cleanNodeTemps(directory string, cutoff time.Time, prefixes ...string) error {
	dir, err := os.Open(directory)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer dir.Close()
	var cleanupErr error
	for {
		names, err := dir.Readdirnames(128)
		for _, name := range names {
			for _, prefix := range prefixes {
				suffix, ok := strings.CutPrefix(name, prefix)
				if ok && suffix != "" && strings.Trim(suffix, "0123456789") == "" {
					if err := removeOldNodeFile(filepath.Join(directory, name), cutoff); err != nil && cleanupErr == nil {
						cleanupErr = err
					}
					break
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return cleanupErr
			}
			return errors.Join(cleanupErr, err)
		}
	}
}

func removeOldNodeFile(path string, cutoff time.Time) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() && info.ModTime().Before(cutoff) {
		if err := os.Remove(path); !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
