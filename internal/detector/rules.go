package detector

import (
	"fmt"
	"strings"
	"time"

	"github.com/AlexChambless-SW/linux-edr-sensor/internal/collector"
)

type Severity string

const (
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type Alert struct {
	ID          string                  `json:"id"`
	RuleID      string                  `json:"rule_id"`
	RuleName    string                  `json:"rule_name"`
	MitreTactic string                  `json:"mitre_tactic"`
	Severity    Severity                `json:"severity"`
	Description string                  `json:"description"`
	Process     *collector.ProcessEvent `json:"process"`
	DetectedAt  time.Time               `json:"detected_at"`
}

type Engine struct {
	webParents      map[string]bool
	shellNames      map[string]bool
	stagingPrefixes []string
}

func NewEngine() *Engine {
	return &Engine{
		webParents: map[string]bool{
			"nginx": true, "apache2": true, "httpd": true,
			"node": true, "java": true, "php-fpm": true, "ruby": true,
		},
		shellNames: map[string]bool{
			"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
		},
		stagingPrefixes: []string{"/tmp/", "/var/tmp/", "/dev/shm/"},
	}
}

func (e *Engine) EvaluateSnapshot(procs map[int]*collector.ProcessEvent) []Alert {
	var alerts []Alert
	now := time.Now().UTC()

	for _, proc := range procs {
		alerts = append(alerts, e.EvaluateProcess(proc, procs[proc.PPID], now)...)
	}
	return alerts
}

func (e *Engine) EvaluateProcess(proc, parent *collector.ProcessEvent, now time.Time) []Alert {
	var triggered []Alert

	// Rule 1: Web/App Server Spawning Interactive Shell (MITRE T1059)
	if e.webParents[proc.ParentName] && e.shellNames[proc.Name] {
		triggered = append(triggered, Alert{
			ID:          fmt.Sprintf("alert-%d-%d", proc.PID, now.UnixNano()),
			RuleID:      "EDR-001",
			RuleName:    "Web/Application Service Spawned Shell",
			MitreTactic: "Execution (T1059)",
			Severity:    SeverityCritical,
			Description: fmt.Sprintf("Parent service %q (PID %d) spawned shell %q (PID %d)", proc.ParentName, proc.PPID, proc.Name, proc.PID),
			Process:     proc,
			DetectedAt:  now,
		})
	}

	// Rule 2: Reverse Shell / Interactive Socket Redirection (MITRE T1059.004)
	cmdLower := strings.ToLower(proc.Cmdline)
	if strings.Contains(cmdLower, "/dev/tcp/") ||
		strings.Contains(cmdLower, "bash -i") ||
		strings.Contains(cmdLower, "sh -i") ||
		strings.Contains(cmdLower, "nc -e") ||
		strings.Contains(cmdLower, "pty.spawn") {
		triggered = append(triggered, Alert{
			ID:          fmt.Sprintf("alert-%d-%d", proc.PID, now.UnixNano()),
			RuleID:      "EDR-002",
			RuleName:    "Reverse Shell Command Pattern Detected",
			MitreTactic: "Command and Control (T1059.004)",
			Severity:    SeverityCritical,
			Description: fmt.Sprintf("Suspicious reverse-shell argument signature in PID %d: %q", proc.PID, proc.Cmdline),
			Process:     proc,
			DetectedAt:  now,
		})
	}

	// Rule 3: Binary Execution from Temp/Memory Staging Directory (excluding Go compiler cache)
	isGoBuildCache := strings.HasPrefix(proc.ExePath, "/tmp/go-build") || strings.Contains(proc.Cmdline, "/tmp/go-build")
	if !isGoBuildCache {
		for _, prefix := range e.stagingPrefixes {
			if strings.HasPrefix(proc.ExePath, prefix) || strings.Contains(proc.Cmdline, prefix) {
				triggered = append(triggered, Alert{
					ID:          fmt.Sprintf("alert-%d-%d", proc.PID, now.UnixNano()),
					RuleID:      "EDR-003",
					RuleName:    "Execution from World-Writable Staging Directory",
					MitreTactic: "Defense Evasion (T1036)",
					Severity:    SeverityHigh,
					Description: fmt.Sprintf("Process %q (PID %d) executed from volatile staging path %q", proc.Name, proc.PID, proc.Cmdline),
					Process:     proc,
					DetectedAt:  now,
				})
				break
			}
		}
	}

	// Rule 4: Deleted Binary Execution (MITRE T1070.004)
	if strings.HasSuffix(proc.ExePath, " (deleted)") {
		triggered = append(triggered, Alert{
			ID:          fmt.Sprintf("alert-%d-%d", proc.PID, now.UnixNano()),
			RuleID:      "EDR-004",
			RuleName:    "Fileless / Deleted Binary Execution",
			MitreTactic: "Defense Evasion (T1070.004)",
			Severity:    SeverityHigh,
			Description: fmt.Sprintf("Process %q (PID %d) is running from an unlinked executable: %q", proc.Name, proc.PID, proc.ExePath),
			Process:     proc,
			DetectedAt:  now,
		})
	}

	// Rule 5: Credential / Sensitive File Harvesting (MITRE T1552)
	if strings.Contains(cmdLower, "/etc/shadow") ||
		strings.Contains(cmdLower, "/etc/sudoers") ||
		strings.Contains(cmdLower, ".ssh/id_rsa") {
		triggered = append(triggered, Alert{
			ID:          fmt.Sprintf("alert-%d-%d", proc.PID, now.UnixNano()),
			RuleID:      "EDR-005",
			RuleName:    "Sensitive Credential File Access",
			MitreTactic: "Credential Access (T1552)",
			Severity:    SeverityHigh,
			Description: fmt.Sprintf("Process %q (PID %d) accessed sensitive credential material: %q", proc.Name, proc.PID, proc.Cmdline),
			Process:     proc,
			DetectedAt:  now,
		})
	}

	// Rule 6: Privilege Escalation Transition (Non-Root Parent -> Root Child, excluding container init)
	if parent != nil && parent.UID > 0 && parent.Name != "docker-init" && proc.EUID == 0 {
		triggered = append(triggered, Alert{
			ID:          fmt.Sprintf("alert-%d-%d", proc.PID, now.UnixNano()),
			RuleID:      "EDR-006",
			RuleName:    "Privilege Escalation to Root (EUID 0)",
			MitreTactic: "Privilege Escalation (T1548)",
			Severity:    SeverityCritical,
			Description: fmt.Sprintf("Non-root parent %q (UID 1000) spawned root child %q (PID %d, EUID 0)", parent.Name, proc.Name, proc.PID),
			Process:     proc,
			DetectedAt:  now,
		})
	}

	return triggered
}