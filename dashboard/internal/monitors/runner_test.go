package monitors

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/router"
)

type mockBatchRunner struct {
	fn func(ctx context.Context, script string, deadline time.Duration, maxBytes int) (router.ProbeBatchResult, error)
}

func (m mockBatchRunner) RunProbeBatch(ctx context.Context, script string, deadline time.Duration, maxBytes int) (router.ProbeBatchResult, error) {
	return m.fn(ctx, script, deadline, maxBytes)
}

func TestBuildProbeBatchScriptQuotingIPv6AndBudgets(t *testing.T) {
	cfg := MonitorConfig{
		Executor: ExecutorRouterCellular,
		Policy:   PolicyAnyPass,
		Probes: []ProbeConfig{
			{
				Type:             ProbeTypeHTTP,
				URL:              "https://[2606:4700:4700::1111]/generate_204?src=mudi&k=1",
				Method:           "HEAD",
				ExpectedStatuses: []int{204},
				HTTPTimeoutSec:   5,
			},
			{
				Type:             ProbeTypeHTTP,
				URL:              "https://cp.cloudflare.com/generate_204",
				Method:           "HEAD",
				ExpectedStatuses: []int{204},
				HTTPTimeoutSec:   5,
			},
			{
				Type:           ProbeTypeICMP,
				Target:         "cp.cloudflare.com",
				Count:          5,
				ICMPTimeoutSec: 3,
				MaxLossPct:     50,
			},
			{
				Type:          ProbeTypeDNS,
				QueryName:     "cp.cloudflare.com",
				RecordType:    "AAAA",
				Server:        "carrier",
				Transport:     "udp",
				DNSTimeoutSec: 4,
			},
		},
	}

	script := BuildProbeBatchScript(cfg)
	if !strings.Contains(script, "/usr/bin/timeout 3 /bin/ubus -t 2 call cellular.modem status") {
		t.Fatalf("expected timeout-wrapped ubus call in script")
	}
	if !strings.Contains(script, `@.inactive["dns-server"][*]`) {
		t.Fatalf("expected inactive dns-server fallback for peerdns=0")
	}
	if !strings.Contains(script, "/usr/bin/curl -q --noproxy '*'") {
		t.Fatalf("expected isolated curl flags -q --noproxy '*'")
	}
	idx0 := strings.Index(script, "IDX=0\n")
	idx1 := strings.Index(script, "IDX=1\n")
	idx2 := strings.Index(script, "IDX=2\n")
	if idx0 < 0 || idx1 < 0 || idx2 < 0 {
		t.Fatalf("missing probe subshells in script")
	}
	sub0 := script[idx0:idx1]
	sub1 := script[idx1:idx2]
	if strings.Contains(sub0, "resolve =") || !strings.Contains(sub0, `interface = "%s"`) {
		t.Fatalf("IPv6-literal HTTP subshell must omit resolve and keep interface: %s", sub0)
	}
	if !strings.Contains(sub1, `RESOLVE_SPEC="$HOST:$PORT:[$RESOLVED_IP]"`) || !strings.Contains(sub1, `resolve = "%s"`) {
		t.Fatalf("hostname HTTP subshell must emit IPv6 bracketed resolve formatting: %s", sub1)
	}
	if !strings.Contains(script, "https://[2606:4700:4700::1111]/generate_204?src=mudi&k=1") {
		t.Fatalf("expected IPv6 query URL in curl config")
	}
	if !strings.Contains(script, "/usr/bin/lua - dns 3") || strings.Contains(script, "/usr/bin/lua -e") {
		t.Fatalf("expected stdin pipe Lua invocation with '-' rather than '-e'")
	}
	if !strings.Contains(script, `DNS_BUDGET=$((TIMEOUT_SEC + 2))`) || !strings.Contains(script, `PING_BUDGET=$(( (COUNT - 1) + TIMEOUT_SEC + 2 ))`) {
		t.Fatalf("expected cushioned DNS_BUDGET and PING_BUDGET in ICMP subshell")
	}
	if strings.Contains(script, "/tmp/") {
		t.Fatalf("script must never touch /tmp files")
	}

	// Budget checks: ICMP with count=5, timeout=3, cellular hostname => (5-1) + 3 + 3 + 2 = 12s
	if b := ProbeEffectiveBudgetSec(ExecutorRouterCellular, cfg.Probes[2]); b != 12 {
		t.Fatalf("expected cellular hostname ICMP budget 12s, got %d", b)
	}
	if b := ProbeEffectiveBudgetSec(ExecutorRouterDefault, cfg.Probes[2]); b != 9 {
		t.Fatalf("expected router_default ICMP budget 9s, got %d", b)
	}
	waitSec, sshDeadline := MonitorRoundTimeout(cfg)
	if waitSec != 19 || sshDeadline != 24*time.Second {
		t.Fatalf("unexpected round timeout: wait=%d ssh=%v", waitSec, sshDeadline)
	}

	// router_default skips modem_cpu gating
	defScript := BuildProbeBatchScript(MonitorConfig{
		Executor: ExecutorRouterDefault,
		Policy:   PolicyAnyPass,
		Probes:   []ProbeConfig{{Type: ProbeTypeTCP, Host: "1.1.1.1", Port: 443, TCPTimeoutSec: 3}},
	})
	if strings.Contains(defScript, "network.interface.modem_cpu") {
		t.Fatalf("router_default must not query network.interface.modem_cpu")
	}
}

func TestParseProbeBatchOutputEdgeCases(t *testing.T) {
	cfg := MonitorConfig{
		Executor: ExecutorRouterCellular,
		Policy:   PolicyAnyPass,
		Probes: []ProbeConfig{
			{Type: ProbeTypeHTTP, URL: "https://cp.cloudflare.com/generate_204", Method: "HEAD", ExpectedStatuses: []int{204}, HTTPTimeoutSec: 5, MaxLatencyMS: 800},
			{Type: ProbeTypeDNS, QueryName: "cp.cloudflare.com", RecordType: "A", Server: "carrier", Transport: "udp", DNSTimeoutSec: 3},
			{Type: ProbeTypeICMP, Target: "1.1.1.1", Count: 3, ICMPTimeoutSec: 2, MaxLossPct: 20, MaxLatencyMS: 500},
		},
	}

	// 1. META_ERR|ubus_timeout -> telemetry_unavailable without transport error
	execTimeout := ParseProbeBatchOutput(cfg, "META_ERR|ubus_timeout\n")
	if execTimeout.PausedReason != PausedTelemetryUnavailable {
		t.Fatalf("expected telemetry_unavailable on META_ERR|ubus_timeout, got %+v", execTimeout)
	}

	// 2. Authoritative interface_down -> all probes fail with interface_down
	execDown := ParseProbeBatchOutput(cfg, "META|2|false|rmnet_data0||||\n")
	if execDown.PausedReason != "" || len(execDown.Probes) != 3 {
		t.Fatalf("unexpected interface_down parse: %+v", execDown)
	}
	for _, p := range execDown.Probes {
		if p.State != "fail" || p.Reason != ReasonInterfaceDown {
			t.Fatalf("expected interface_down fail, got %+v", p)
		}
	}

	// 3. Missing PROBE|2 line on clean SSH exit -> probe 2 classified as timeout, NOT router_unreachable;
	// probe 0 status_mismatch on 302; probe 1 dns_truncated
	out := "META|1|true|rmnet_data1|10.0.0.2||10.0.0.1|\n" +
		"PROBE|0|http|302|45|302||1.1.1.1\n" +
		"PROBE|1|fail|dns_truncated|18|0||\n"
	execPartial := ParseProbeBatchOutput(cfg, out)
	if execPartial.PausedReason != "" || execPartial.Meta.Slot != 1 || execPartial.Meta.Interface != "rmnet_data1" {
		t.Fatalf("unexpected partial meta: %+v", execPartial)
	}
	if execPartial.Probes[0].State != "fail" || execPartial.Probes[0].Reason != "status_mismatch" ||
		execPartial.Probes[1].State != "fail" || execPartial.Probes[1].Reason != "dns_truncated" ||
		execPartial.Probes[2].State != "fail" || execPartial.Probes[2].Reason != "timeout" {
		t.Fatalf("unexpected probe classifications: %+v", execPartial.Probes)
	}

	// 4. Threshold breach -> degraded
	outDeg := "META|1|true|rmnet_data1|10.0.0.2||10.0.0.1|\n" +
		"PROBE|0|http|204|950|204||1.1.1.1\n" +
		"PROBE|1|pass|ok|15|0||1.1.1.1\n" +
		"PROBE|2|icmp|ok|40|0|33|1.1.1.1\n"
	execDeg := ParseProbeBatchOutput(cfg, outDeg)
	if execDeg.Probes[0].State != "degraded" || execDeg.Probes[0].Reason != ReasonHighLatency ||
		execDeg.Probes[1].State != "pass" ||
		execDeg.Probes[2].State != "degraded" || execDeg.Probes[2].Reason != ReasonPacketLoss {
		t.Fatalf("unexpected degraded probe classifications: %+v", execDeg.Probes)
	}

	// 5. Transport error via RunMonitorRound -> router_unreachable
	resErr := RunMonitorRound(context.Background(), mockBatchRunner{
		fn: func(context.Context, string, time.Duration, int) (router.ProbeBatchResult, error) {
			return router.ProbeBatchResult{}, router.ErrProbeTransport
		},
	}, Monitor{Config: cfg})
	if resErr.PausedReason != PausedRouterUnreachable {
		t.Fatalf("expected router_unreachable on ErrProbeTransport, got %+v", resErr)
	}

	if exec.Command("curl", "--version").Run() == nil {
		ln6, err := net.Listen("tcp", "[::1]:0")
		if err == nil {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			srv.Listener = ln6
			srv.Start()
			defer srv.Close()

			urlV6 := srv.URL + "/generate_204?src=mudi&k=1"
			cfgText := "globoff\nurl = \"" + curlConfigEscape(urlV6) + "\"\nhead\n"
			cmd := exec.Command("curl", "-q", "--noproxy", "*", "-sS", "-o", "/dev/null", "--connect-timeout", "2", "--max-time", "2", "-w", "%{http_code}", "-K", "-")
			cmd.Stdin = strings.NewReader(cfgText)
			out, cErr := cmd.CombinedOutput()
			if cErr != nil || strings.TrimSpace(string(out)) != "204" {
				t.Fatalf("expected curl -K - on IPv6 literal URL without resolve to return 204, err=%v out=%q", cErr, string(out))
			}
		}
	}
}
