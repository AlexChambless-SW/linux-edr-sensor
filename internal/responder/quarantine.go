package responder

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/AlexChambless-SW/linux-edr-sensor/internal/collector"
	"github.com/AlexChambless-SW/linux-edr-sensor/internal/detector"
)

// Mode controls how the EDR responds to verified high/critical detections.
type Mode string

const (
	ModeDetectOnly Mode = "detect-only" // Log and snapshot forensics without signaling process
	ModeQuarantine Mode = "quarantine"  // Freeze process with SIGSTOP to preserve RAM for triage
	ModeKill       Mode = "kill"        // Immediately terminate process with SIGKILL
)

// IncidentRecord is the persisted JSON forensic bundle written upon detection.
type IncidentRecord struct {
	Alert         detector.Alert `json:"alert"`
	ActionTaken   string         `json:"action_taken"`
	ActionError   string         `json:"action_error,omitempty"`
	ForensicSaved string         `json:"forensic_saved"`
	HandledAt     time.Time      `json:"handled_at"`
}

// Engine executes automated containment and forensic preservation.
type Engine struct {
	Mode        Mode
	ForensicDir string
	Logger      *slog.Logger

	// SignalFunc allows tests to intercept or mock OS process signals safely.
	SignalFunc func(pid int, sig syscall.Signal) error

	mu      sync.Mutex
	seen    map[string]bool
	history []IncidentRecord
}

// NewEngine initializes the active response and forensic triage engine.
func NewEngine(mode Mode, forensicDir string, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	if forensicDir == "" {
		forensicDir = "forensics"
	}
	_ = os.MkdirAll(forensicDir, 0750)

	return &Engine{
		Mode:        mode,
		ForensicDir: forensicDir,
		Logger:      logger,
		SignalFunc: func(pid int, sig syscall.Signal) error {
			return syscall.Kill(pid, sig)
		},
		seen: make(map[string]bool),
	}
}

// Handle processes an alert: deduplicates, hashes the binary, contains the PID, and writes forensics.
func (e *Engine) Handle(alert detector.Alert) (*IncidentRecord, bool) {
	dedupKey := fmt.Sprintf("%d:%s", alert.Process.PID, alert.RuleID)

	e.mu.Lock()
	if e.seen[dedupKey] {
		e.mu.Unlock()
		return nil, false
	}
	e.seen[dedupKey] = true
	e.mu.Unlock()

	// Enrich forensic payload with binary SHA-256 hash if not yet computed
	if alert.Process.BinaryHash == "" && alert.Process.ExePath != "" {
		alert.Process.BinaryHash = collector.HashBinary(alert.Process.ExePath)
	}

	actionTaken := "ALERT_ONLY"
	var actionErrStr string

	// Enforce containment for HIGH and CRITICAL severity alerts
	if alert.Severity == detector.SeverityHigh || alert.Severity == detector.SeverityCritical {
		pid := alert.Process.PID
		if pid <= 1 || pid == os.Getpid() {
			actionTaken = "SKIPPED_PROTECTED_PID"
		} else {
			switch e.Mode {
			case ModeKill:
				if err := e.SignalFunc(pid, syscall.SIGKILL); err != nil {
					actionTaken = "SIGKILL_FAILED"
					actionErrStr = err.Error()
				} else {
					actionTaken = "TERMINATED_SIGKILL"
				}
			case ModeQuarantine:
				if err := e.SignalFunc(pid, syscall.SIGSTOP); err != nil {
					actionTaken = "SIGSTOP_FAILED"
					actionErrStr = err.Error()
				} else {
					actionTaken = "FROZEN_SIGSTOP"
				}
			default:
				actionTaken = "LOGGED_DETECT_ONLY"
			}
		}
	}

	// Write JSON forensic bundle to disk
	forensicPath := filepath.Join(e.ForensicDir, fmt.Sprintf("%s.json", alert.ID))
	record := IncidentRecord{
		Alert:         alert,
		ActionTaken:   actionTaken,
		ActionError:   actionErrStr,
		ForensicSaved: forensicPath,
		HandledAt:     time.Now().UTC(),
	}

	if raw, err := json.MarshalIndent(record, "", "  "); err == nil {
		_ = os.WriteFile(forensicPath, raw, 0600)
	}

	e.Logger.Warn("EDR incident contained",
		"rule_id", alert.RuleID,
		"severity", alert.Severity,
		"pid", alert.Process.PID,
		"process", alert.Process.Name,
		"action", actionTaken,
		"forensics", forensicPath,
	)

	e.mu.Lock()
	e.history = append(e.history, record)
	e.mu.Unlock()

	return &record, true
}

// History returns a thread-safe copy of all handled incidents (used by the live Web UI & API).
func (e *Engine) History() []IncidentRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]IncidentRecord, len(e.history))
	copy(out, e.history)
	return out
}