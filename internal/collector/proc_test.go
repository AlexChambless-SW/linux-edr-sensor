package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScannerSyntheticAndLiveProc(t *testing.T) {
	// 1. Create a synthetic /proc directory to test edge cases deterministically
	fakeProc := t.TempDir()

	// Parent process: PID 100 (nginx) running as root (UID 0)
	p100 := filepath.Join(fakeProc, "100")
	_ = os.MkdirAll(p100, 0755)
	_ = os.WriteFile(filepath.Join(p100, "stat"), []byte("100 (nginx) S 1 100 100 0 -1 4194560"), 0644)
	_ = os.WriteFile(filepath.Join(p100, "cmdline"), []byte("nginx:\x00master\x00process\x00"), 0644)
	_ = os.WriteFile(filepath.Join(p100, "status"), []byte("Name:\tnginx\nUid:\t0\t0\t0\t0\n"), 0644)

	// Child process: PID 205 (bash (reverse)) spawned by PID 100
	p205 := filepath.Join(fakeProc, "205")
	_ = os.MkdirAll(p205, 0755)
	_ = os.WriteFile(filepath.Join(p205, "stat"), []byte("205 (bash (reverse)) R 100 205 100 0 -1 4194560"), 0644)
	_ = os.WriteFile(filepath.Join(p205, "cmdline"), []byte("/bin/bash\x00-i\x00"), 0644)
	_ = os.WriteFile(filepath.Join(p205, "status"), []byte("Name:\tbash\nUid:\t33\t33\t33\t33\n"), 0644)

	scanner := NewScanner(fakeProc)
	procs, err := scanner.Snapshot()
	if err != nil {
		t.Fatalf("synthetic snapshot failed: %v", err)
	}

	child, ok := procs[205]
	if !ok {
		t.Fatal("expected PID 205 in snapshot")
	}
	if child.Name != "bash (reverse)" {
		t.Fatalf("expected name 'bash (reverse)', got %q", child.Name)
	}
	if child.PPID != 100 || child.ParentName != "nginx" {
		t.Fatalf("expected parent 100 (nginx), got %d (%s)", child.PPID, child.ParentName)
	}
	if child.Cmdline != "/bin/bash -i" {
		t.Fatalf("expected cmdline '/bin/bash -i', got %q", child.Cmdline)
	}
	if child.UID != 33 || child.EUID != 33 {
		t.Fatalf("expected UID/EUID 33, got %d/%d", child.UID, child.EUID)
	}

	// 2. Verify live Linux /proc scan finds the current test process itself
	liveScanner := NewScanner("/proc")
	liveProcs, err := liveScanner.Snapshot()
	if err != nil {
		t.Fatalf("live /proc snapshot failed: %v", err)
	}

	myPID := os.Getpid()
	me, ok := liveProcs[myPID]
	if !ok {
		t.Fatalf("expected current test PID %d in live /proc snapshot", myPID)
	}
	if me.BinaryHash = HashBinary(me.ExePath); me.BinaryHash == "" {
		t.Fatalf("expected non-empty SHA-256 hash for test binary %s", me.ExePath)
	}
}