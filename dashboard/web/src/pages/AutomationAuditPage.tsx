import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, X } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useLiveSelector } from "@/lib/liveStore";
import type { AuditEntry, AutomationRule } from "@/lib/rules";
import { AutomationAuditTable } from "@/components/AutomationAuditTable";
import { AlertBanner } from "@/components/ui/alert-banner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/input";

export function AutomationAuditPage() {
  const refreshNonce = useLiveSelector((s) => s.rulesNonce);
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
        <AlertBanner icon={<ShieldAlert className="h-4 w-4 shrink-0" />}>{error}</AlertBanner>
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
          <AutomationAuditTable
            logs={logs}
            loading={loading}
            detailed
            emptyText="No matching execution audit records found."
          />
        </CardContent>
      </Card>
    </div>
  );
}
