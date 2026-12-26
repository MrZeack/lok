//go:build !windows

package config

import (
	"fmt"
	"os"
	"syscall"
)

func checkTrusted(path string, _ *os.File, info os.FileInfo) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing config %q: writable by group or others (run: chmod go-w %q)", path, path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("refusing config %q: owned by another user (uid %d)", path, st.Uid)
	}
	return nil
}
