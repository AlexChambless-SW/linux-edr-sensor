package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ProcessEvent captures a point-in-time forensic snapshot of a Linux process.
type ProcessEvent struct {
	PID         int       `json:"pid"`
	PPID        int       `json:"ppid"`
	ParentName  string    `json:"parent_name"`
	Name        string    `json:"name"`
	Cmdline     string    `json:"cmdline"`
	ExePath     string    `json:"exe_path"`
	BinaryHash  string    `json:"binary_hash,omitempty"`
	UID         int       `json:"uid"`
	EUID        int       `json:"euid"`
	ObservedAt  time.Time `json:"observed_at"`
}

// Scanner reads process metadata from a procfs root (defaults to "/proc").
type Scanner struct {
	ProcRoot string
}

// NewScanner initializes a Linux /proc telemetry scanner.
func NewScanner(procRoot string) *Scanner {
	if procRoot == "" {
		procRoot = "/proc"
	}
	return &Scanner{ProcRoot: procRoot}
}

// Snapshot enumerates all active numeric PIDs in ProcRoot and returns rich process telemetry.
func (s *Scanner) Snapshot() (map[int]*ProcessEvent, error) {
	entries, err := os.ReadDir(s.ProcRoot)
	if err != nil {
		return nil, fmt.Errorf("read proc root %s: %w", s.ProcRoot, err)
	}

	now := time.Now().UTC()
	procs := make(map[int]*ProcessEvent, len(entries))

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue // Skip non-PID directories like /proc/net or /proc/sys
		}

		ev, err := s.inspectPID(pid, now)
		if err != nil {
			// Processes exit constantly between ReadDir and inspectPID; skip short-lived exits.
			continue
		}
		procs[pid] = ev
	}

	// Second pass: resolve ParentName for process ancestry visibility
	for _, ev := range procs {
		if parent, ok := procs[ev.PPID]; ok {
			ev.ParentName = parent.Name
		}
	}

	return procs, nil
}

func (s *Scanner) inspectPID(pid int, observedAt time.Time) (*ProcessEvent, error) {
	pidDir := filepath.Join(s.ProcRoot, strconv.Itoa(pid))

	// 1. Parse /proc/<pid>/stat for comm name and PPID
	statRaw, err := os.ReadFile(filepath.Join(pidDir, "stat"))
	if err != nil {
		return nil, err
	}
	name, ppid, err := parseStat(string(statRaw))
	if err != nil {
		return nil, err
	}

	// 2. Parse /proc/<pid>/cmdline (null-byte separated arguments)
	cmdRaw, _ := os.ReadFile(filepath.Join(pidDir, "cmdline"))
	cmdline := strings.TrimSpace(string(bytes.ReplaceAll(cmdRaw, []byte{0}, []byte{' '})))
	if cmdline == "" {
		cmdline = "[" + name + "]" // Kernel threads have empty cmdline
	}

	// 3. Resolve /proc/<pid>/exe symlink (may fail without root for other users' processes)
	exePath, _ := os.Readlink(filepath.Join(pidDir, "exe"))

	// 4. Parse /proc/<pid>/status for Uid line (Real, Effective, Saved, Filesystem)
	uid, euid := parseStatusUIDs(filepath.Join(pidDir, "status"))

	return &ProcessEvent{
		PID:        pid,
		PPID:       ppid,
		Name:       name,
		Cmdline:    cmdline,
		ExePath:    exePath,
		UID:        uid,
		EUID:       euid,
		ObservedAt: observedAt,
	}, nil
}

// parseStat extracts the executable name (inside parentheses) and the PPID (field 4).
// Format: "1234 (bash) S 1230 ..." — handles spaces/parentheses inside process names safely.
func parseStat(stat string) (string, int, error) {
	openParen := strings.IndexByte(stat, '(')
	closeParen := strings.LastIndexByte(stat, ')')
	if openParen == -1 || closeParen == -1 || closeParen <= openParen {
		return "", 0, fmt.Errorf("malformed stat format")
	}

	name := stat[openParen+1 : closeParen]
	rest := strings.Fields(stat[closeParen+1:])
	// rest[0] is State (e.g., 'S', 'R'), rest[1] is PPID
	if len(rest) < 2 {
		return "", 0, fmt.Errorf("incomplete stat fields")
	}

	ppid, err := strconv.Atoi(rest[1])
	if err != nil {
		return "", 0, fmt.Errorf("invalid ppid: %w", err)
	}
	return name, ppid, nil
}

func parseStatusUIDs(statusPath string) (int, int) {
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		return -1, -1
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				uid, _ := strconv.Atoi(fields[1])
				euid, _ := strconv.Atoi(fields[2])
				return uid, euid
			}
		}
	}
	return -1, -1
}

// HashBinary computes a SHA-256 digest of the executable on disk for forensic triage.
func HashBinary(exePath string) string {
	if exePath == "" {
		return ""
	}
	// Strip " (deleted)" suffix if an attacker deleted the binary after launching it
	cleanPath := strings.TrimSuffix(exePath, " (deleted)")
	f, err := os.Open(cleanPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}