//go:build windows

package config

import "os"

// DEFERRED(D-4)
func checkTrusted(string, os.FileInfo) error {
	return nil
}
