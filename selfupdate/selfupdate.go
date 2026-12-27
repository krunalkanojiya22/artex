// Package selfupdate implements ARTEX's one-click update from the page: it fetches the new
// binary from the GitHub Release, verifies it, stages it, and swaps it in atomically on the next start.
//
// Overall division of labor (see start.sh / start.bat):
//
//	Startup script = simple supervisor loop; it only decides whether to relaunch after the process exits, based on the exit code
//	This package = all the error-prone logic (download / SHA256 verification / smoke test / swap / rollback on failure)
//
// The swap lives in Go rather than in the script because the sha256 check and the smoke test would need two versions
// in sh and bat (sha256sum / shasum / certutil), and that is exactly the step that must not go wrong: if a binary that cannot run gets swapped in,
// the supervisor faithfully keeps relaunching it, and the user can only rescue it by hand on the machine.
//
// A complete upgrade goes through three process starts:
//
//	① The old server receives /api/update/apply → downloads and verifies → stages artex.new → exit 75
//	② The script relaunches the old version → Bootstrap finds artex.new → verify + smoke test → swap → exit 75
//	③ The script relaunches; this time it is the new version → Bootstrap records one attempt → clears the marker after a successful start
//
// If any step fails, fall back to the old version: at ②, if verification fails, delete the staged file and keep running the old version; at ③, if 3 consecutive starts fail to
// clear the marker (crashing on startup), artex.old is swapped back automatically.
package selfupdate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ExitRestart is the exit code meaning "please have the supervisor relaunch me" (EX_TEMPFAIL). When the startup script sees it,
// it reruns immediately without counting toward crash backoff. 0 means the user stopped the process normally (the script exits its loop); anything else is treated as a crash.
const ExitRestart = 75

// maxAttempts is the number of startup attempts allowed after a swap. Each start of the new version increments the count by 1; surviving
// settleDelay clears the marker; crashing maxAttempts times in a row means the new version cannot start at all, so it rolls back automatically.
const maxAttempts = 3

// Paths holds all the files involved in one upgrade, all placed under the **directory containing the executable**.
// CWD is deliberately not used: when running as a service the working directory may be / or any path, and using CWD would put the staged file
// somewhere else and break the swap logic outright.
type Paths struct {
	Dir     string // directory containing the executable
	Current string // currently running binary        artex      / artex.exe
	New     string // staged new version            artex.new  / artex.new.exe
	Sum     string // sha256 (hex) of the new version  artex.new.sha256 / artex.new.exe.sha256
	Old     string // old version backed up before the swap  artex.old  / artex.old.exe
	Marker  string // upgrade state marker            artex.upgrade.json
}

// ResolvePaths derives all upgrade paths from the current executable.
//
// On Windows, .new/.old must also carry the .exe suffix, or the smoke test and running after the swap would both fail,
// so the suffix is stripped before concatenating, which keeps the naming symmetric across both platforms.
func ResolvePaths() (Paths, error) {
	exe, err := os.Executable()
	if err != nil {
		return Paths{}, fmt.Errorf("failed to determine the executable location: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	name := filepath.Base(exe)
	ext := filepath.Ext(name) // ".exe" on Windows; usually empty on Unix
	stem := strings.TrimSuffix(name, ext)

	join := func(suffix string) string { return filepath.Join(dir, stem+suffix+ext) }
	return Paths{
		Dir:     dir,
		Current: exe,
		New:     join(".new"),
		Sum:     join(".new") + ".sha256",
		Old:     join(".old"),
		Marker:  filepath.Join(dir, stem+".upgrade.json"),
	}, nil
}

// marker records the progress of one swap, used to trigger automatic rollback when the new version cannot start.
type marker struct {
	From     string `json:"from"`     // version before the upgrade
	To       string `json:"to"`       // target version
	Attempts int    `json:"attempts"` // number of startup attempts since the swap
	StagedAt int64  `json:"staged_at"`
}

func readMarker(path string) (marker, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return marker{}, false
	}
	var m marker
	if json.Unmarshal(b, &m) != nil {
		return marker{}, false
	}
	return m, true
}

func writeMarker(path string, m marker) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// cleanStaged removes the staged file. It runs on swap success, verification failure, and user cancellation,
// so a leftover artex.new is not retried on the next start.
func cleanStaged(p Paths) {
	_ = os.Remove(p.New)
	_ = os.Remove(p.Sum)
}

// CompareVersions compares two version numbers and returns -1/0/1 (a<b / a==b / a>b).
// ok=false means at least one side is not a comparable version (for example "dev" from a local development build, or
// "0.3.7-2-gabc1234-dirty" from git describe). In that case the caller should disable one-click update,
// otherwise a development build would be "upgraded" to the official release and overwrite uncommitted changes.
func CompareVersions(a, b string) (int, bool) {
	av, aok := parseVersion(a)
	bv, bok := parseVersion(b)
	if !aok || !bok {
		return 0, false
	}
	for i := range 3 {
		if av[i] != bv[i] {
			if av[i] < bv[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// parseVersion parses version numbers of the form "v0.3.7" / "0.3.7" into [3]int.
//
// Only a clean three-part version is accepted: for non-tag builds, build.sh uses git describe, which produces suffixed versions such as
// "0.3.7-2-gabc1234"; these must be judged not comparable, rather than treated as
// 0.3.7. Otherwise a development build would be misjudged as "already up to date" or overwritten by the official release.
func parseVersion(s string) ([3]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return [3]int{}, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// InDocker reports whether the process runs inside a container. Under Docker, the swap writes to the container's writable layer,
// and `docker compose up -d` recreating the container reverts to the version baked into the image. This is expected behavior
// (at that point the user is pulling a new image anyway), but the frontend must be able to explain this clearly.
func InDocker() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	b, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "docker") || strings.Contains(s, "containerd")
}
