import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, X } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  formatActionType,
  formatAuditRuleName,
  formatAuditStatus,
  formatErrorCode,
  formatTriggerType,
} from "@/lib/format";
import type { AuditEntry, AutomationRule } from "@/lib/rules";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export function AutomationAuditPage({ refreshNonce }: { refreshNonce: number }) {
  const [logs, setLogs] = useState<AuditEntry[]>([]);
  const [rules, setRules] = useState<AutomationRule[]>([]);
  const [triggerType, setTriggerType] = useState("");
  const [status, setStatus] = useState("");
  const [ruleId, setRuleId] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadRules = useCallback(async () => {
    try {
      const res = await apiFetch<{ rules: AutomationRule[] }>("/api/rules");
      setRules(res.rules || []);
    } catch {
      // Non-fatal: filter dropdown can stay empty if rules transiently fail
    }
  }, []);

  const loadLogs = useCallback(async () => {
    try {
      const qs = new URLSearchParams({ limit: "150" });
      if (triggerType) qs.set("trigger_type", triggerType);
      if (status) qs.set("status", status);
      if (ruleId) qs.set("rule_id", ruleId);
      const res = await apiFetch<{ logs: AuditEntry[] }>(`/api/rules/audit?${qs.toString()}`);
      setLogs(res.logs || []);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load execution audit log");
    } finally {
      setLoading(false);
    }
  }, [triggerType, status, ruleId]);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs, refreshNonce]);

  const hasFilters = Boolean(triggerType || status || ruleId);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Execution Audit Log</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Metadata-only history of automation triggers, scheduled ticks, actions, rate limits, and manual SIM controls.
            Never stores raw stdout, SMS contents, phone numbers, or webhook secrets.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={loadLogs}>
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

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm">Filters</CardTitle>
          <CardDescription>Filter executions by trigger source, outcome status, or automation rule.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[180px] flex-1">
              <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Trigger Type
              </label>
              <Select
                aria-label="Filter by trigger type"
                value={triggerType}
                onChange={(e) => setTriggerType(e.target.value)}
              >
                <option value="">All Triggers</option>
                <option value="inbound_sms">Inbound SMS</option>
                <option value="inbound_webhook">Inbound Webhook</option>
                <option value="network_monitor">Network Monitor</option>
                <option value="schedule">Scheduled</option>
                <option value="manual_control">Manual Control</option>
              </Select>
            </div>

            <div className="min-w-[180px] flex-1">
              <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Outcome Status
              </label>
              <Select
                aria-label="Filter by status"
                value={status}
                onChange={(e) => setStatus(e.target.value)}
              >
                <option value="">All Statuses</option>
                <option value="success">Success</option>
                <option value="failed">Failed</option>
                <option value="blocked">Blocked</option>
                <option value="rate_limited">Rate Limited</option>
                <option value="skipped">Skipped</option>
                <option value="skipped_stale">Skipped (Stale)</option>
              </Select>
            </div>

            <div className="min-w-[220px] flex-1">
              <label className="mb-1 block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Rule
              </label>
              <Select
                aria-label="Filter by rule"
                value={ruleId}
                onChange={(e) => setRuleId(e.target.value)}
              >
                <option value="">All Rules</option>
                {rules.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name}
                  </option>
                ))}
              </Select>
            </div>

            {hasFilters && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setTriggerType("");
                  setStatus("");
                  setRuleId("");
                }}
              >
                <X className="h-3.5 w-3.5" />
                Clear
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="pt-6">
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
              {loading && logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-slate-500">
                    Loading audit log...
                  </TableCell>
                </TableRow>
              ) : logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-slate-500">
                    No matching execution audit records found.
                  </TableCell>
                </TableRow>
              ) : (
                logs.map((l) => {
                  const metricParts: string[] = [];
                  if (l.exit_code !== undefined) metricParts.push(`Exit ${l.exit_code}`);
                  if (l.http_status !== undefined) metricParts.push(`HTTP ${l.http_status}`);
                  if (l.stdout_bytes > 0 || l.stderr_bytes > 0) {
                    metricParts.push(`Out ${l.stdout_bytes} B / Err ${l.stderr_bytes} B`);
                  }
                  const showErrBadge = Boolean(l.error_code && l.error_code !== l.status);
                  return (
                    <TableRow key={l.id}>
                      <TableCell className="whitespace-nowrap font-mono text-xs text-slate-500 dark:text-slate-400">
                        {new Date(l.created_at).toLocaleString()}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <Badge variant="outline" className="w-fit">
                            {formatTriggerType(l.trigger_type)}
                          </Badge>
                          {l.trigger_ref && (
                            <span className="max-w-[140px] truncate font-mono text-[10px] text-slate-400 dark:text-slate-500">
                              {l.trigger_ref}
                            </span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs font-medium">{formatAuditRuleName(l.rule_name)}</TableCell>
                      <TableCell className="text-xs">
                        {formatActionType(l.action_type)}
                        {l.action_index >= 0 && (
                          <span className="ml-1 font-mono text-[10px] text-slate-400">#{l.action_index + 1}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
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
                          </Badge>
                          {showErrBadge && (
                            <Badge variant="secondary" className="font-mono text-[10px]">
                              {formatErrorCode(l.error_code)}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">{l.duration_ms} ms</TableCell>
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
    </div>
  );
}
