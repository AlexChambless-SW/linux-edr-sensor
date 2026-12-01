package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AlexChambless-SW/linux-edr-sensor/internal/collector"
	"github.com/AlexChambless-SW/linux-edr-sensor/internal/detector"
	"github.com/AlexChambless-SW/linux-edr-sensor/internal/responder"
)

func main() {
	modeFlag := flag.String("mode", "kill", "Response mode: detect-only, quarantine, or kill")
	uiAddr := flag.String("ui", "127.0.0.1:9090", "HTTP address for live SOC dashboard")
	interval := flag.Duration("interval", 50*time.Millisecond, "Telemetry scan polling interval")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	scanner := collector.NewScanner("/proc")
	det := detector.NewEngine()
	resp := responder.NewEngine(responder.Mode(*modeFlag), "forensics", logger)

	var activeProcs atomic.Int64
	var totalScans atomic.Int64

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Start the real-time /proc telemetry & detection loop
	go func() {
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				procs, err := scanner.Snapshot()
				if err != nil {
					continue
				}
				activeProcs.Store(int64(len(procs)))
				totalScans.Add(1)

				alerts := det.EvaluateSnapshot(procs)
				for _, alert := range alerts {
					resp.Handle(alert)
				}
			}
		}
	}()

	// 2. Start the embedded SOC Web Dashboard & JSON API
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"mode":         *modeFlag,
			"active_procs": activeProcs.Load(),
			"total_scans":  totalScans.Load(),
			"incidents":    resp.History(),
		})
	})

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, dashboardHTML)
	})

	httpSrv := &http.Server{Addr: *uiAddr, Handler: mux}
	go func() {
		<-ctx.Done()
		_ = httpSrv.Close()
	}()

	logger.Info("Linux EDR Sensor started",
		"mode", *modeFlag,
		"scan_interval", interval.String(),
		"dashboard_url", "http://"+*uiAddr,
	)

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("dashboard server error", "error", err)
		os.Exit(1)
	}
}

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Linux EDR Runtime Sensor — SOC Console</title>
<style>
  body { background: #0d1117; color: #c9d1d9; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 0; padding: 24px; }
  h1 { color: #58a6ff; margin-bottom: 4px; }
  .sub { color: #8b949e; margin-bottom: 24px; font-size: 14px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
  .label { color: #8b949e; font-size: 12px; text-transform: uppercase; }
  .val { font-size: 28px; font-weight: bold; margin-top: 6px; color: #f0f6fc; }
  .crit { color: #ff7b72; }
  .ok { color: #3fb950; }
  table { width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid #21262d; font-size: 13px; }
  th { background: #21262d; color: #8b949e; text-transform: uppercase; font-size: 11px; }
  .badge { padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; }
  .CRITICAL { background: rgba(248,81,73,0.2); color: #ff7b72; border: 1px solid #f85149; }
  .HIGH { background: rgba(210,153,34,0.2); color: #e3b341; border: 1px solid #d29922; }
</style>
</head>
<body>
  <h1>Linux EDR Runtime Sensor</h1>
  <div class="sub">Real-time /proc Telemetry, MITRE ATT&CK Behavioral Detection & Active Containment</div>
  <div class="grid">
    <div class="card"><div class="label">Containment Mode</div><div class="val ok" id="mode">-</div></div>
    <div class="card"><div class="label">Monitored Processes</div><div class="val" id="procs">0</div></div>
    <div class="card"><div class="label">Telemetry Scans</div><div class="val" id="scans">0</div></div>
    <div class="card"><div class="label">Blocked Threats</div><div class="val crit" id="threats">0</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Time (UTC)</th>
        <th>Severity</th>
        <th>MITRE Rule</th>
        <th>PID / Process</th>
        <th>Command Line</th>
        <th>Action Taken</th>
      </tr>
    </thead>
    <tbody id="rows">
      <tr><td colspan="6" style="color:#8b949e;text-align:center;">Monitoring active processes... No threats detected yet.</td></tr>
    </tbody>
  </table>
<script>
async function refresh() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    document.getElementById('mode').textContent = data.mode.toUpperCase();
    document.getElementById('procs').textContent = data.active_procs;
    document.getElementById('scans').textContent = data.total_scans;
    const incidents = data.incidents || [];
    document.getElementById('threats').textContent = incidents.length;
    if (incidents.length > 0) {
      document.getElementById('rows').innerHTML = incidents.slice().reverse().map(inc => {
        const a = inc.alert;
        const p = a.process;
        return '<tr>' +
          '<td>' + new Date(inc.handled_at).toISOString().split('T')[1].replace('Z','') + '</td>' +
          '<td><span class="badge ' + a.severity + '">' + a.severity + '</span></td>' +
          '<td><strong>' + a.rule_id + '</strong> — ' + a.rule_name + '<br><span style="color:#8b949e">' + a.mitre_tactic + '</span></td>' +
          '<td>PID ' + p.pid + ' (' + p.name + ')</td>' +
          '<td><code>' + p.cmdline + '</code></td>' +
          '<td class="ok"><strong>' + inc.action_taken + '</strong></td>' +
        '</tr>';
      }).join('');
    }
  } catch (e) {}
}
setInterval(refresh, 500);
refresh();
</script>
</body>
</html>`