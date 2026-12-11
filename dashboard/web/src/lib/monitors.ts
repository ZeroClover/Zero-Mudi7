import { apiFetch } from "./api";

export type MonitorExecutor = "router_cellular" | "router_default";
export type MonitorPolicy = "any_pass" | "all_pass";
export type ProbeType = "http" | "dns" | "icmp" | "tcp";

export interface ProbeConfig {
  type: ProbeType;
  name?: string;
  max_latency_ms: number;
  timeout_sec: number;
  url?: string;
  method?: "GET" | "HEAD";
  expected_statuses?: number[];
  query_name?: string;
  record_type?: "A" | "AAAA";
  server?: string;
  transport?: "udp" | "tcp";
  target?: string;
  count?: number;
  max_loss_pct?: number;
  host?: string;
  port?: number;
}

export type ProbeInput = Omit<ProbeConfig, "max_latency_ms" | "timeout_sec"> & {
  max_latency_ms?: number;
  timeout_sec?: number;
};

export interface MonitorConfig {
  executor: MonitorExecutor;
  policy: MonitorPolicy;
  interval_sec: number;
  fail_threshold: number;
  recover_threshold: number;
  post_switch_grace_sec: number;
  repeat_interval_sec: number;
  probes: ProbeConfig[];
}

export interface ProbeDiagnostic {
  index: number;
  type: ProbeType;
  name?: string;
  target: string;
  state: "pass" | "degraded" | "fail";
  reason: string;
  latency_ms: number;
  http_status?: number;
  loss_pct?: number;
  resolved_ip?: string;
}

export interface MonitorRuntimeStatus {
  status: "unknown" | "online" | "degraded" | "offline";
  paused_reason: "" | "router_unreachable" | "telemetry_unavailable" | "switching" | "post_switch_grace" | "cellular_recovery";
  reason: string;
  slot: number;
  interface: string;
  consecutive_failures: number;
  failed_count: number;
  passed_count: number;
  latency_ms: number;
  packet_loss_pct: number;
  last_checked_at?: string;
  last_transition_at?: string;
  probes: ProbeDiagnostic[];
}

export interface MonitorReference {
  kind: string;
  usage: string;
  id: string;
  name: string;
}

export interface NetworkMonitorView {
  id: string;
  name: string;
  rule_id: string;
  enabled: boolean;
  config: MonitorConfig;
  created_at: string;
  updated_at: string;
  runtime: MonitorRuntimeStatus;
  used_by: MonitorReference[];
}

export interface MonitorSavePayload {
  name: string;
  rule_id: string;
  enabled?: boolean;
  executor: MonitorExecutor;
  policy: MonitorPolicy;
  interval_sec: number;
  fail_threshold: number;
  recover_threshold: number;
  post_switch_grace_sec: number;
  repeat_interval_sec: number;
  probes: ProbeInput[];
}

export interface MonitorTestResult {
  outcome: "healthy" | "degraded" | "failed" | "interface_down" | "router_unreachable" | "telemetry_unavailable";
  reason: string;
  slot: number;
  interface: string;
  passed_count: number;
  failed_count: number;
  latency_ms: number;
  packet_loss_pct: number;
  duration_ms: number;
  probes: ProbeDiagnostic[];
  message?: string;
}

export interface MonitorOverviewCounts {
  total: number;
  enabled: number;
  online: number;
  degraded: number;
  offline: number;
  unknown: number;
  paused: number;
}

export const WAN_L7_PRESET: MonitorSavePayload = {
  name: "WAN Health",
  rule_id: "wan_health",
  enabled: true,
  executor: "router_cellular",
  policy: "any_pass",
  interval_sec: 10,
  fail_threshold: 3,
  recover_threshold: 2,
  post_switch_grace_sec: 15,
  repeat_interval_sec: 60,
  probes: [
    {
      type: "http",
      name: "Cloudflare 204",
      url: "https://cp.cloudflare.com/generate_204",
      method: "HEAD",
      expected_statuses: [204],
      timeout_sec: 5,
      max_latency_ms: 0,
    },
    {
      type: "http",
      name: "Google 204",
      url: "http://connectivitycheck.gstatic.com/generate_204",
      method: "HEAD",
      expected_statuses: [204],
      timeout_sec: 5,
      max_latency_ms: 0,
    },
  ],
};

export function createEmptyProbe(type: ProbeType, executor: MonitorExecutor): ProbeInput {
  switch (type) {
    case "http":
      return {
        type: "http",
        name: "",
        url: "",
        method: "HEAD",
        expected_statuses: [200, 204],
        timeout_sec: 5,
        max_latency_ms: 0,
      };
    case "dns":
      return {
        type: "dns",
        name: "",
        query_name: "",
        record_type: "A",
        server: executor === "router_cellular" ? "carrier" : "",
        transport: "udp",
        timeout_sec: 3,
        max_latency_ms: 0,
      };
    case "icmp":
      return {
        type: "icmp",
        name: "",
        target: "",
        count: 3,
        max_loss_pct: 99,
        timeout_sec: 2,
        max_latency_ms: 0,
      };
    case "tcp":
      return {
        type: "tcp",
        name: "",
        host: "",
        port: 443,
        timeout_sec: 3,
        max_latency_ms: 0,
      };
  }
}

export function describeConfiguredProbe(probe: ProbeConfig): { target: string; meta: string } {
  const latSuffix = probe.max_latency_ms > 0 ? ` · ≤${probe.max_latency_ms} ms` : "";
  switch (probe.type) {
    case "http": {
      const method = probe.method || "HEAD";
      const codes = probe.expected_statuses && probe.expected_statuses.length > 0 ? probe.expected_statuses : [200, 204];
      return {
        target: `${method} ${probe.url || ""}`.trim(),
        meta: `Expect ${codes.join(", ")} · ${probe.timeout_sec}s timeout${latSuffix}`,
      };
    }
    case "dns": {
      const recordType = probe.record_type || "A";
      const resolver = !probe.server || probe.server === "carrier" ? "Carrier DNS" : probe.server;
      const transport = (probe.transport || "udp").toUpperCase();
      return {
        target: `${recordType} ${probe.query_name || ""}`.trim(),
        meta: `${resolver} (${transport}) · ${probe.timeout_sec}s timeout${latSuffix}`,
      };
    }
    case "icmp": {
      const count = probe.count ?? 3;
      const lossPart =
        probe.max_loss_pct !== undefined && probe.max_loss_pct < 99 ? ` · ≤${probe.max_loss_pct}% loss` : "";
      return {
        target: probe.target || "",
        meta: `${count} ${count === 1 ? "ping" : "pings"}${lossPart} · ${probe.timeout_sec}s timeout${latSuffix}`,
      };
    }
    case "tcp":
      return {
        target: probe.host ? `${probe.host}:${probe.port ?? 443}` : "",
        meta: `TCP handshake · ${probe.timeout_sec}s timeout${latSuffix}`,
      };
  }
}

export async function listMonitors(): Promise<NetworkMonitorView[]> {
  const res = await apiFetch<{ monitors: NetworkMonitorView[] }>("/api/automation/monitors");
  return res.monitors || [];
}

export async function createMonitor(payload: MonitorSavePayload): Promise<NetworkMonitorView> {
  return apiFetch<NetworkMonitorView>("/api/automation/monitors", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateMonitor(id: string, payload: MonitorSavePayload): Promise<NetworkMonitorView> {
  return apiFetch<NetworkMonitorView>(`/api/automation/monitors/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function duplicateMonitor(id: string, name: string, ruleID: string): Promise<NetworkMonitorView> {
  return apiFetch<NetworkMonitorView>(`/api/automation/monitors/${encodeURIComponent(id)}/duplicate`, {
    method: "POST",
    body: JSON.stringify({ name, rule_id: ruleID }),
  });
}

export async function deleteMonitor(id: string): Promise<void> {
  await apiFetch(`/api/automation/monitors/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function testSavedMonitor(id: string): Promise<MonitorTestResult> {
  return apiFetch<MonitorTestResult>(`/api/automation/monitors/${encodeURIComponent(id)}/test`, {
    method: "POST",
  });
}

export async function testDraftMonitor(payload: MonitorSavePayload): Promise<MonitorTestResult> {
  return apiFetch<MonitorTestResult>("/api/automation/monitors/test", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
