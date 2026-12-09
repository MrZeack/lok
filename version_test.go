package lok_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/MrZeack/lok"
)

func TestVersionMatchesManifest(t *testing.T) {
	raw, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	want := strings.TrimSpace(string(raw))
	got := lok.Version()
	if got != want {
		t.Fatalf("lok.Version() = %q, want %q", got, want)
	}

	semver := regexp.MustCompile(`^\d+\.\d+\.\d+(-rc\.\d+)?$`)
	if !semver.MatchString(got) {
		t.Fatalf("lok.Version() = %q is not valid SemVer", got)
	}
}
