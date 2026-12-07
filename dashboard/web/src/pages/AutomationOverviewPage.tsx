import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, ArrowRight, Clock, HeartPulse, RefreshCw, ShieldAlert, Webhook, Workflow } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  formatActionType,
  formatAuditRuleName,
  formatAuditStatus,
  formatErrorCode,
  formatTriggerType,
} from "@/lib/format";
import type { MonitorOverviewCounts } from "@/lib/monitors";
import type { AuditEntry } from "@/lib/rules";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

interface AutomationOverviewResponse {
  rules: {
    total: number;
    enabled: number;
    triggered: number;
    scheduled: number;
  };
  monitors?: MonitorOverviewCounts;
  webhooks: {
    outbound: number;
    inbound: number;
    inbound_enabled: number;
  };
  executions_24h: {
    total: number;
    success: number;
    failed: number;
    rate_limited: number;
    skipped: number;
  };
  recent_audit: AuditEntry[];
}

export function AutomationOverviewPage({ refreshNonce }: { refreshNonce: number }) {
  const [data, setData] = useState<AutomationOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<AutomationOverviewResponse>("/api/automation/overview");
      setData(res);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load automation overview");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshNonce]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Overview</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Live summary of active rules, webhook endpoints, and grouped 24-hour automation executions.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={load}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading automation overview...</p>
      ) : (
        <>
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            {/* Rules Card */}
            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardDescription>Automation Rules</CardDescription>
                  <Workflow className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                </div>
                <CardTitle className="text-2xl font-bold">{data?.rules.total ?? 0}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  <Badge variant="success">{data?.rules.enabled ?? 0} Enabled</Badge>
                  <Badge variant="outline">
                    {Math.max(0, (data?.rules.total ?? 0) - (data?.rules.enabled ?? 0))} Disabled
                  </Badge>
                  <Badge variant="default">{data?.rules.triggered ?? 0} Triggered</Badge>
                  <Badge variant="secondary">
                    <Clock className="mr-1 h-3 w-3" />
                    {data?.rules.scheduled ?? 0} Scheduled
                  </Badge>
                </div>
                <Link
                  to="/automation/rules"
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                >
                  Manage Rules
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </CardContent>
            </Card>

            {/* Network Monitors Card */}
            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardDescription>Network Monitors</CardDescription>
                  <HeartPulse className="h-4 w-4 text-rose-600 dark:text-rose-400" />
                </div>
                <CardTitle className="text-2xl font-bold">{data?.monitors?.total ?? 0}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  <Badge variant="outline">{data?.monitors?.enabled ?? 0} Enabled</Badge>
                  <Badge variant="success">{data?.monitors?.online ?? 0} Online</Badge>
                  <Badge variant="warning">{data?.monitors?.degraded ?? 0} Degraded</Badge>
                  <Badge variant="destructive">{data?.monitors?.offline ?? 0} Offline</Badge>
                  <Badge variant="secondary">{data?.monitors?.paused ?? 0} Paused</Badge>
                  <Badge variant="outline">{data?.monitors?.unknown ?? 0} Unknown</Badge>
                </div>
                <Link
                  to="/automation/monitors"
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                >
                  Manage Monitors
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </CardContent>
            </Card>

            {/* Webhooks Card */}
            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardDescription>Automation Webhooks</CardDescription>
                  <Webhook className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                </div>
                <CardTitle className="text-2xl font-bold">
                  {(data?.webhooks.outbound ?? 0) + (data?.webhooks.inbound ?? 0)}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  <Badge variant="outline">{data?.webhooks.outbound ?? 0} Outbound</Badge>
                  <Badge variant="outline">
                    {data?.webhooks.inbound ?? 0} Inbound ({data?.webhooks.inbound_enabled ?? 0} Active)
                  </Badge>
                </div>
                <Link
                  to="/automation/webhooks"
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                >
                  Manage Webhooks
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </CardContent>
            </Card>

            {/* 24h Executions Card */}
            <Card className="flex flex-col justify-between">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardDescription>Executions (Last 24h)</CardDescription>
                  <Activity className="h-4 w-4 text-violet-600 dark:text-violet-400" />
                </div>
                <CardTitle className="text-2xl font-bold">{data?.executions_24h.total ?? 0}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  <Badge variant="success">{data?.executions_24h.success ?? 0} Success</Badge>
                  <Badge variant="destructive">{data?.executions_24h.failed ?? 0} Failed</Badge>
                  <Badge variant="warning">{data?.executions_24h.rate_limited ?? 0} Rate Limited</Badge>
                  <Badge
                    variant="secondary"
                    title="Includes skipped (overlap/unregistered) and stale-skipped executions"
                  >
                    {data?.executions_24h.skipped ?? 0} Skipped
                  </Badge>
                </div>
                <Link
                  to="/automation/audit"
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                >
                  View Audit Log
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle>Recent Execution Activity</CardTitle>
                  <CardDescription>
                    Latest 10 metadata-only audit rows across SMS triggers, inbound webhooks, network monitors,
                    schedules, and manual controls.
                  </CardDescription>
                </div>
                <Link
                  to="/automation/audit"
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300"
                >
                  Full Audit Log
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Time</TableHead>
                    <TableHead>Trigger</TableHead>
                    <TableHead>Rule</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Duration</TableHead>
                    <TableHead>Code / Bytes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {!data || data.recent_audit.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} className="text-slate-500">
                        No execution audit records yet.
                      </TableCell>
                    </TableRow>
                  ) : (
                    data.recent_audit.map((l) => {
                      const metricParts: string[] = [];
                      if (l.exit_code !== undefined) metricParts.push(`Exit ${l.exit_code}`);
                      if (l.http_status !== undefined) metricParts.push(`HTTP ${l.http_status}`);
                      if (l.stdout_bytes > 0 || l.stderr_bytes > 0) {
                        metricParts.push(`Out ${l.stdout_bytes} B / Err ${l.stderr_bytes} B`);
                      }
                      const errLabel =
                        l.error_code && l.error_code !== l.status ? formatErrorCode(l.error_code) : "";
                      return (
                        <TableRow key={l.id}>
                          <TableCell className="font-mono text-xs text-slate-500 dark:text-slate-400">
                            {new Date(l.created_at).toLocaleString()}
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline">{formatTriggerType(l.trigger_type)}</Badge>
                          </TableCell>
                          <TableCell className="text-xs font-medium">{formatAuditRuleName(l.rule_name)}</TableCell>
                          <TableCell className="text-xs">{formatActionType(l.action_type)}</TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                l.status === "success"
                                  ? "success"
                                  : l.status === "failed" || l.status === "blocked"
                                    ? "destructive"
                                    : "warning"
                              }
                            >
                              {formatAuditStatus(l.status)}
                              {errLabel ? ` (${errLabel})` : ""}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{l.duration_ms} ms</TableCell>
                          <TableCell className="font-mono text-xs">
                            {metricParts.length > 0 ? metricParts.join(" • ") : "—"}
                          </TableCell>
                        </TableRow>
                      );
                    })
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
