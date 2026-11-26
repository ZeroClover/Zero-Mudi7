import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, ArrowDown, ArrowUp, FlaskConical, Plus, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  capitalizeSentence,
  formatActionType,
  formatAuditRuleName,
  formatAuditStatus,
  formatDryRunStatus,
  formatErrorCode,
} from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";
import { Switch, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { CellularSnapshot } from "./CellularPage";
import type { CredentialView } from "./CredentialsPage";
import type { SMSMessage } from "./SmsPage";

interface DNFLeaf {
  negated: boolean;
  field: string;
  transform?: string;
  operator: string;
  value?: unknown;
}

interface DNFGroup {
  leaves: DNFLeaf[];
}

interface DNFModel {
  groups: DNFGroup[];
}

interface ActionConfig {
  type: "exec_shell" | "send_sms" | "switch_sim" | "webhook";
  recipient?: string;
  slot_mode?: string;
  template?: string;
  switch_target?: string;
  pin_priority?: boolean;
  target?: string;
  container_shell?: string;
  credential_id?: string;
  script?: string;
  timeout_seconds?: number;
  webhook_ids?: string[];
}

interface AutomationRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  expression: string;
  stop_on_match: boolean;
  rate_limit_count: number;
  rate_limit_window_seconds: number;
  actions: ActionConfig[];
  is_dnf: boolean;
}

interface AuditEntry {
  id: string;
  sms_id: string;
  rule_name: string;
  action_index: number;
  action_type: string;
  status: string;
  duration_ms: number;
  exit_code?: number;
  http_status?: number;
  stdout_bytes: number;
  stderr_bytes: number;
  error_code?: string;
  created_at: string;
}

interface DryRunResult {
  valid: boolean;
  diagnostic?: { start: number; end: number; message: string };
  matched: boolean;
  captures: string[];
  trace: { expression: string; result: boolean; captures?: string[] }[];
  action_previews: {
    action_index: number;
    action_type: string;
    status: string;
    detail?: string;
    recipient?: string;
    slot?: number;
    body_preview?: string;
    shell_target?: string;
    shell_interp?: string;
    webhooks?: {
      credential_name: string;
      method: string;
      url_preview: string;
      header_names?: string[];
      body_preview: string;
    }[];
  }[];
}

const FIELDS = [
  { name: "sms.body", type: "String" },
  { name: "sms.sender", type: "String" },
  { name: "sms.sender.toa", type: "String" },
  { name: "sms.slot", type: "Int" },
  { name: "sms.sim_name", type: "String" },
  { name: "sms.length", type: "Int" },
  { name: "cellular.active_slot", type: "Int" },
  { name: "cellular.failover_enabled", type: "Bool" },
  { name: "cellular.rat", type: "String" },
];

const DEFAULT_DNF: DNFModel = {
  groups: [{ leaves: [{ negated: false, field: "sms.slot", operator: "eq", value: 1 }] }],
};

export function RulesPage({
  cellularSnapshot,
  refreshNonce,
}: {
  cellularSnapshot: CellularSnapshot | null;
  refreshNonce: number;
}) {
  const [rules, setRules] = useState<AutomationRule[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [creds, setCreds] = useState<CredentialView[]>([]);
  const [recentSMS, setRecentSMS] = useState<SMSMessage[]>([]);
  const [error, setError] = useState("");

  // Rule Editor Modal
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState("");
  const [editingPriority, setEditingPriority] = useState<number>(0);
  const [ruleName, setRuleName] = useState("");
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [stopOnMatch, setStopOnMatch] = useState(false);
  const [rateLimitCount, setRateLimitCount] = useState("5");
  const [rateLimitWindow, setRateLimitWindow] = useState("300");

  // Expression Editor (Visual DNF <-> Raw)
  const [editorMode, setEditorMode] = useState<"visual" | "raw">("visual");
  const [expression, setExpression] = useState(`sms.slot eq 1`);
  const [dnf, setDnf] = useState<DNFModel>(DEFAULT_DNF);
  const [isDNF, setIsDNF] = useState(true);
  const [diagError, setDiagError] = useState<{ start: number; end: number; message: string } | null>(null);
  const [actions, setActions] = useState<ActionConfig[]>([
    { type: "exec_shell", target: "router", script: 'logger -t mudi-auto "sms_rule_matched slot=$SMS_SLOT id=$SMS_ID"', timeout_seconds: 15 },
  ]);
  const [saving, setSaving] = useState(false);

  // Dry-Run Drawer/Dialog
  const [dryRunOpen, setDryRunOpen] = useState(false);
  const [drySmsSearch, setDrySmsSearch] = useState("");
  const [drySmsId, setDrySmsId] = useState("");
  const [drySmsHasMore, setDrySmsHasMore] = useState(false);
  const [drySmsOffset, setDrySmsOffset] = useState(0);
  const [drySmsLoadingMore, setDrySmsLoadingMore] = useState(false);
  const [drySender, setDrySender] = useState("Carrier Alert");
  const [drySlot, setDrySlot] = useState("1");
  const [dryBody, setDryBody] = useState("Your monthly data allowance is 90% used.");
  const [dryResult, setDryResult] = useState<DryRunResult | null>(null);

  const loadDryRunMessages = useCallback(async (q: string, offset = 0, append = false) => {
    if (append) {
      setDrySmsLoadingMore(true);
    }
    try {
      const qs = new URLSearchParams({ direction: "inbound", limit: "200", offset: String(offset) });
      if (q.trim()) {
        qs.set("q", q.trim());
      }
      const sRes = await apiFetch<{ messages: SMSMessage[]; has_more?: boolean }>(`/api/sms?${qs.toString()}`);
      const page = sRes.messages || [];
      setRecentSMS((prev) => (append ? [...prev, ...page] : page));
      setDrySmsHasMore(Boolean(sRes.has_more));
      setDrySmsOffset(offset);
    } catch {
      // Leave current list intact if background search transiently fails
    } finally {
      if (append) {
        setDrySmsLoadingMore(false);
      }
    }
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const [rRes, aRes, cRes, sRes] = await Promise.all([
        apiFetch<{ rules: AutomationRule[] }>("/api/rules"),
        apiFetch<{ logs: AuditEntry[] }>("/api/rules/audit?limit=50"),
        apiFetch<{ credentials: CredentialView[] }>("/api/credentials"),
        apiFetch<{ messages: SMSMessage[]; has_more?: boolean }>("/api/sms?direction=inbound&limit=200&offset=0"),
      ]);
      setRules(rRes.rules || []);
      setAuditLogs(aRes.logs || []);
      setCreds(cRes.credentials || []);
      setRecentSMS(sRes.messages || []);
      setDrySmsHasMore(Boolean(sRes.has_more));
      setDrySmsOffset(0);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load automation data");
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll, refreshNonce]);

  const syncFromDNF = async (nextDNF: DNFModel): Promise<{ ok: boolean; expr?: string }> => {
    setDnf(nextDNF);
    const res = await apiFetch<{ valid: boolean; normalized_expression?: string; diagnostic?: { start: number; end: number; message: string } }>(
      "/api/rules/parse",
      { method: "POST", body: JSON.stringify({ dnf: nextDNF }) },
    );
    if (res.valid && res.normalized_expression) {
      setExpression(res.normalized_expression);
      setDiagError(null);
      setIsDNF(true);
      return { ok: true, expr: res.normalized_expression };
    }
    if (res.diagnostic) {
      setDiagError(res.diagnostic);
    } else {
      setDiagError({ start: 0, end: 0, message: "Invalid visual condition" });
    }
    return { ok: false };
  };

  const switchToVisual = async () => {
    const res = await apiFetch<{
      valid: boolean;
      is_dnf: boolean;
      normalized_expression?: string;
      dnf?: DNFModel;
      diagnostic?: { start: number; end: number; message: string };
    }>("/api/rules/parse", { method: "POST", body: JSON.stringify({ expression }) });

    if (!res.valid) {
      setDiagError(res.diagnostic || { start: 0, end: 0, message: "Invalid expression" });
      return;
    }
    setDiagError(null);
    setIsDNF(res.is_dnf);
    if (res.is_dnf && res.dnf) {
      setDnf(res.dnf);
      if (res.normalized_expression) setExpression(res.normalized_expression);
      setEditorMode("visual");
    }
  };

  const switchToRaw = async () => {
    if (editorMode === "visual") {
      const synced = await syncFromDNF(dnf);
      if (!synced.ok) {
        return;
      }
    }
    setEditorMode("raw");
  };

  const openNewRule = () => {
    setEditingId("");
    setEditingPriority(0);
    setRuleName("");
    setRuleEnabled(true);
    setStopOnMatch(false);
    setRateLimitCount("5");
    setRateLimitWindow("300");
    setDnf(DEFAULT_DNF);
    setExpression("sms.slot eq 1");
    setIsDNF(true);
    setEditorMode("visual");
    setDiagError(null);
    setActions([{ type: "exec_shell", target: "router", script: 'logger -t mudi-auto "sms_rule_matched slot=$SMS_SLOT id=$SMS_ID"', timeout_seconds: 15 }]);
    setEditorOpen(true);
  };

  const openEditRule = async (r: AutomationRule) => {
    setEditingId(r.id);
    setEditingPriority(r.priority || 0);
    setRuleName(r.name);
    setRuleEnabled(r.enabled);
    setStopOnMatch(r.stop_on_match);
    setRateLimitCount(String(r.rate_limit_count));
    setRateLimitWindow(String(r.rate_limit_window_seconds));
    setExpression(r.expression);
    setActions(r.actions.length > 0 ? r.actions : [{ type: "exec_shell", target: "router", script: "" }]);
    setDiagError(null);

    const res = await apiFetch<{ valid: boolean; is_dnf: boolean; dnf?: DNFModel }>("/api/rules/parse", {
      method: "POST",
      body: JSON.stringify({ expression: r.expression }),
    });
    setIsDNF(res.is_dnf);
    if (res.is_dnf && res.dnf) {
      setDnf(res.dnf);
      setEditorMode("visual");
    } else {
      setEditorMode("raw");
    }
    setEditorOpen(true);
  };

  const saveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setDiagError(null);
    try {
      let exprToSave = expression;
      if (editorMode === "visual") {
        const synced = await syncFromDNF(dnf);
        if (!synced.ok || !synced.expr) {
          setSaving(false);
          return;
        }
        exprToSave = synced.expr;
      }
      const cleanedActions = actions.map((a) =>
        a.type === "exec_shell" && (a.target || "router") !== "external_ssh"
          ? { ...a, credential_id: undefined }
          : a,
      );
      const payload: Record<string, unknown> = {
        name: ruleName,
        enabled: ruleEnabled,
        stop_on_match: stopOnMatch,
        rate_limit_count: Number(rateLimitCount) || 5,
        rate_limit_window_seconds: Number(rateLimitWindow) || 300,
        expression: exprToSave,
        actions: cleanedActions,
      };
      if (editingId && editingPriority > 0) {
        payload.priority = editingPriority;
      }
      if (editingId) {
        await apiFetch(`/api/rules/${editingId}`, { method: "PUT", body: JSON.stringify(payload) });
      } else {
        await apiFetch("/api/rules", { method: "POST", body: JSON.stringify(payload) });
      }
      setEditorOpen(false);
      await loadAll();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Save failed";
      setDiagError({ start: 0, end: 0, message: msg });
    } finally {
      setSaving(false);
    }
  };

  const moveRule = async (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= rules.length) return;
    const next = [...rules];
    [next[idx], next[target]] = [next[target], next[idx]];
    await apiFetch("/api/rules/reorder", {
      method: "PUT",
      body: JSON.stringify({ rule_ids: next.map((r) => r.id) }),
    });
    await loadAll();
  };

  const toggleRuleEnabled = async (r: AutomationRule, enabled: boolean) => {
    await apiFetch(`/api/rules/${r.id}`, {
      method: "PUT",
      body: JSON.stringify({ ...r, enabled }),
    });
    await loadAll();
  };

  const deleteRule = async (id: string) => {
    if (!window.confirm("Delete automation rule?")) return;
    await apiFetch(`/api/rules/${id}`, { method: "DELETE" });
    await loadAll();
  };

  const runDryRun = async () => {
    const payload = drySmsId
      ? { expression, actions, sms_id: drySmsId }
      : {
          expression,
          actions,
          sample: {
            sender: drySender,
            slot: Number(drySlot) || 1,
            body: dryBody,
          },
        };
    const res = await apiFetch<DryRunResult>("/api/rules/dry-run", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setDryResult(res);
  };

  const emptyMSISDN = (cellularSnapshot?.slots || []).some((sl) => sl.iccid && !sl.msisdn);
  const sshCreds = creds.filter((c) => c.type === "ssh");
  const webhookCreds = creds.filter((c) => c.type === "webhook");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">SMS Automation Rules</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Authoritative Go RE2 wirefilter expression engine with bidirectional Cloudflare-style DNF builder.
          </p>
        </div>
        <Button size="sm" onClick={openNewRule}>
          <Plus className="h-3.5 w-3.5" />
          New Rule
        </Button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Priority-ordered Rules List */}
      <Card>
        <CardHeader>
          <CardTitle>Ordered Rules</CardTitle>
          <CardDescription>Evaluated once per newly arrived non-stale SMS in priority order.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {rules.length === 0 ? (
            <p className="text-sm text-slate-500">No automation rules configured yet.</p>
          ) : (
            rules.map((r, idx) => (
              <div
                key={r.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="outline">#{idx + 1}</Badge>
                    <span className="text-sm font-medium">{r.name}</span>
                    <Badge variant={r.stop_on_match ? "warning" : "secondary"}>
                      {r.stop_on_match ? "Stop on Match" : "Continue"}
                    </Badge>
                    <Badge variant="outline">
                      {r.actions.length} Action{r.actions.length === 1 ? "" : "s"}
                    </Badge>
                    {!r.is_dnf && <Badge variant="secondary">Raw AST</Badge>}
                  </div>
                  <div className="font-mono text-xs text-slate-500 dark:text-slate-400">{r.expression}</div>
                </div>
                <div className="flex items-center gap-2">
                  <Switch checked={r.enabled} onCheckedChange={(v) => toggleRuleEnabled(r, v)} />
                  <Button variant="ghost" size="icon" onClick={() => moveRule(idx, -1)} disabled={idx === 0}>
                    <ArrowUp className="h-4 w-4" />
                  </Button>
                  <Button variant="ghost" size="icon" onClick={() => moveRule(idx, 1)} disabled={idx === rules.length - 1}>
                    <ArrowDown className="h-4 w-4" />
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => openEditRule(r)}>
                    Edit
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                    onClick={() => deleteRule(r.id)}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {/* Non-content Execution Audit Log */}
      <Card>
        <CardHeader>
          <CardTitle>Execution Audit Log (Metadata Only)</CardTitle>
          <CardDescription>
            Records status, duration, codes, and byte counts — never raw stdout, SMS content, phone numbers, or secrets.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>Rule</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Code / Bytes</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {auditLogs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-slate-500">
                    No execution audit records yet.
                  </TableCell>
                </TableRow>
              ) : (
                auditLogs.map((l) => {
                  const metricParts: string[] = [];
                  if (l.exit_code !== undefined) metricParts.push(`Exit ${l.exit_code}`);
                  if (l.http_status !== undefined) metricParts.push(`HTTP ${l.http_status}`);
                  if (l.stdout_bytes > 0 || l.stderr_bytes > 0) {
                    metricParts.push(`Out ${l.stdout_bytes} B / Err ${l.stderr_bytes} B`);
                  }
                  const errLabel = l.error_code && l.error_code !== l.status ? formatErrorCode(l.error_code) : "";
                  return (
                    <TableRow key={l.id}>
                      <TableCell className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {new Date(l.created_at).toLocaleString()}
                      </TableCell>
                      <TableCell className="text-xs">{formatAuditRuleName(l.rule_name)}</TableCell>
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

      {/* Rule Editor Modal */}
      <Dialog
        open={editorOpen}
        onOpenChange={setEditorOpen}
        title={editingId ? "Edit Automation Rule" : "Create Automation Rule"}
        maxWidthClass="max-w-4xl"
      >
        <form onSubmit={saveRule} className="space-y-5">
          <div className="grid gap-3 sm:grid-cols-4">
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Rule Name</label>
              <Input value={ruleName} onChange={(e) => setRuleName(e.target.value)} required placeholder="e.g. Low Data SIM Failover" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Max Triggers / Window</label>
              <div className="flex gap-1.5">
                <Input type="number" value={rateLimitCount} onChange={(e) => setRateLimitCount(e.target.value)} />
                <Input type="number" value={rateLimitWindow} onChange={(e) => setRateLimitWindow(e.target.value)} title="Window seconds" />
              </div>
            </div>
            <div className="flex flex-col justify-end gap-2 text-xs">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={ruleEnabled} onChange={(e) => setRuleEnabled(e.target.checked)} />
                Enabled
              </label>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={stopOnMatch} onChange={(e) => setStopOnMatch(e.target.checked)} />
                Stop matching further rules
              </label>
            </div>
          </div>

          {/* Cloudflare-style Bidirectional Visual Builder / Raw Expression Editor */}
          <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">Condition Expression</div>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={editorMode === "visual" ? "default" : "outline"}
                  onClick={switchToVisual}
                >
                  Use Expression Builder
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={editorMode === "raw" ? "default" : "outline"}
                  onClick={switchToRaw}
                >
                  Edit Expression
                </Button>
              </div>
            </div>

            {!isDNF && editorMode === "raw" && (
              <div className="rounded border border-amber-200 bg-amber-50 px-3 py-1.5 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200">
                Expression uses nested non-DNF logic; it remains editable in Raw Expression Editor without data loss.
              </div>
            )}

            {editorMode === "visual" ? (
              <div className="space-y-3">
                {dnf.groups.map((grp, gIdx) => (
                  <div key={gIdx} className="space-y-2 rounded-md border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900/70">
                    {gIdx > 0 && <div className="text-[11px] font-bold text-blue-600 dark:text-blue-400">OR</div>}
                    {grp.leaves.map((lf, lIdx) => {
                      const fMeta = FIELDS.find((f) => f.name === lf.field) || FIELDS[0];
                      const isBool = fMeta.type === "Bool";
                      const isIn = lf.operator === "in";
                      return (
                        <div key={lIdx} className="flex flex-wrap items-center gap-2">
                          <span className="w-8 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                            {lIdx === 0 ? "If" : "And"}
                          </span>
                          {!isBool && (
                            <label className="flex items-center gap-1 text-xs text-slate-700 dark:text-slate-300">
                              <input
                                type="checkbox"
                                checked={lf.negated}
                                onChange={(e) => {
                                  const next = structuredClone(dnf);
                                  next.groups[gIdx].leaves[lIdx].negated = e.target.checked;
                                  syncFromDNF(next);
                                }}
                              />
                              Not
                            </label>
                          )}
                          <Select
                            value={lf.field}
                            onChange={(e) => {
                              const next = structuredClone(dnf);
                              const nf = e.target.value;
                              const nft = FIELDS.find((f) => f.name === nf)?.type;
                              next.groups[gIdx].leaves[lIdx] = {
                                negated: false,
                                field: nf,
                                operator: nft === "Bool" ? "bool" : "eq",
                                value: nft === "Int" ? 1 : "",
                              };
                              syncFromDNF(next);
                            }}
                            className="w-44 text-xs"
                          >
                            {FIELDS.map((f) => (
                              <option key={f.name} value={f.name}>
                                {f.name}
                              </option>
                            ))}
                          </Select>

                          {!isBool && fMeta.type === "String" && (
                            <Select
                              value={lf.transform || ""}
                              onChange={(e) => {
                                const next = structuredClone(dnf);
                                next.groups[gIdx].leaves[lIdx].transform = e.target.value || undefined;
                                syncFromDNF(next);
                              }}
                              className="w-24 text-xs"
                            >
                              <option value="">Raw</option>
                              <option value="lower">lower()</option>
                              <option value="upper">upper()</option>
                              <option value="len">len()</option>
                            </Select>
                          )}

                          {isBool && (
                            <Select
                              value={
                                lf.operator === "eq"
                                  ? String(Boolean(lf.value) !== lf.negated)
                                  : lf.operator === "ne"
                                    ? String(Boolean(lf.value) === lf.negated)
                                    : String(!lf.negated)
                              }
                              onChange={(e) => {
                                const next = structuredClone(dnf);
                                next.groups[gIdx].leaves[lIdx] = {
                                  negated: e.target.value === "false",
                                  field: lf.field,
                                  operator: "bool",
                                };
                                syncFromDNF(next);
                              }}
                              className="w-28 text-xs"
                            >
                              <option value="true">Is True</option>
                              <option value="false">Is False</option>
                            </Select>
                          )}

                          {!isBool && (
                            <Select
                              value={lf.operator}
                              onChange={(e) => {
                                const next = structuredClone(dnf);
                                const op = e.target.value;
                                next.groups[gIdx].leaves[lIdx].operator = op;
                                if (op === "in" && !Array.isArray(next.groups[gIdx].leaves[lIdx].value)) {
                                  next.groups[gIdx].leaves[lIdx].value =
                                    fMeta.type === "Int" || lf.transform === "len" ? [1] : ["example"];
                                }
                                syncFromDNF(next);
                              }}
                              className="w-40 text-xs"
                            >
                              <option value="eq">Equals (eq)</option>
                              <option value="ne">Not Equals (ne)</option>
                              <option value="contains">Contains</option>
                              <option value="starts_with">Starts With</option>
                              <option value="ends_with">Ends With</option>
                              <option value="matches">Matches Regex</option>
                              <option value="in">In Set {"{...}"}</option>
                              <option value="gt">&gt; (gt)</option>
                              <option value="ge">&gt;= (ge)</option>
                              <option value="lt">&lt; (lt)</option>
                              <option value="le">&lt;= (le)</option>
                            </Select>
                          )}

                          {!isBool && (
                            <Input
                              value={
                                isIn && Array.isArray(lf.value)
                                  ? lf.value.join(", ")
                                  : String(lf.value ?? "")
                              }
                              onChange={(e) => {
                                const next = structuredClone(dnf);
                                const rawVal = e.target.value;
                                const isNumeric = fMeta.type === "Int" || lf.transform === "len";
                                if (isIn) {
                                  const parts = rawVal
                                    .split(",")
                                    .map((s) => s.trim())
                                    .filter(Boolean);
                                  next.groups[gIdx].leaves[lIdx].value = isNumeric
                                    ? parts.map((p) => Number(p) || 0)
                                    : parts;
                                } else if (isNumeric) {
                                  next.groups[gIdx].leaves[lIdx].value = Number(rawVal) || 0;
                                } else {
                                  next.groups[gIdx].leaves[lIdx].value = rawVal;
                                }
                                syncFromDNF(next);
                              }}
                              placeholder={isIn ? "value1, value2" : "Value"}
                              className="min-w-[140px] flex-1 text-xs"
                            />
                          )}

                          <Button
                            type="button"
                            size="icon"
                            variant="ghost"
                            onClick={() => {
                              const next = structuredClone(dnf);
                              if (next.groups[gIdx].leaves.length > 1) {
                                next.groups[gIdx].leaves.splice(lIdx, 1);
                              } else if (next.groups.length > 1) {
                                next.groups.splice(gIdx, 1);
                              }
                              syncFromDNF(next);
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                          </Button>
                        </div>
                      );
                    })}
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        const next = structuredClone(dnf);
                        next.groups[gIdx].leaves.push({ negated: false, field: "sms.body", operator: "contains", value: "" });
                        syncFromDNF(next);
                      }}
                    >
                      + And
                    </Button>
                  </div>
                ))}
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    const next = structuredClone(dnf);
                    next.groups.push({ leaves: [{ negated: false, field: "sms.slot", operator: "eq", value: 2 }] });
                    syncFromDNF(next);
                  }}
                >
                  + Or
                </Button>
                <div className="rounded border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-700 dark:border-transparent dark:bg-slate-900 dark:text-slate-300">
                  Preview: {expression}
                </div>
              </div>
            ) : (
              <Textarea
                value={expression}
                onChange={(e) => setExpression(e.target.value)}
                rows={3}
                className="font-mono text-xs"
                placeholder='(sms.slot eq 1 and sms.body matches r#"data.*?(limit|exhausted)"#)'
              />
            )}

            {diagError && (
              <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300">
                Syntax/Type Error [{diagError.start}:{diagError.end}]: {diagError.message}
              </div>
            )}
          </div>

          {/* Multi-Action Configurator */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">Ordered Actions</div>
              <div className="flex flex-wrap gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    setActions([...actions, { type: "exec_shell", target: "router", script: "", timeout_seconds: 15 }])
                  }
                >
                  + Shell
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    setActions([...actions, { type: "send_sms", recipient: "{{sms.sender}}", slot_mode: "same_as_incoming", template: "" }])
                  }
                >
                  + Send SMS
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setActions([...actions, { type: "switch_sim", switch_target: "other_slot" }])}
                >
                  + Switch SIM
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setActions([...actions, { type: "webhook", webhook_ids: [] }])}
                >
                  + Webhook
                </Button>
              </div>
            </div>

            {actions.map((act, idx) => (
              <div key={idx} className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Badge variant="outline">Action #{idx + 1}: {formatActionType(act.type)}</Badge>
                    {act.type === "send_sms" && emptyMSISDN && (
                      <Badge variant="warning" className="gap-1">
                        <AlertTriangle className="h-3 w-3" />
                        Router SIM MSISDN empty — self-loop guard cannot verify empty numbers
                      </Badge>
                    )}
                  </div>
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    onClick={() => setActions(actions.filter((_, i) => i !== idx))}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                  </Button>
                </div>

                {act.type === "exec_shell" && (
                  <div className="space-y-2">
                    <div className="grid gap-2 sm:grid-cols-3">
                      <Select
                        value={act.target || "router"}
                        onChange={(e) => {
                          const next = [...actions];
                          const nextTarget = e.target.value;
                          next[idx] = {
                            ...act,
                            target: nextTarget,
                            credential_id: nextTarget === "external_ssh" ? act.credential_id : undefined,
                          };
                          setActions(next);
                        }}
                      >
                        <option value="router">Mudi 7 Router (Default)</option>
                        <option value="container">Local Container</option>
                        <option value="external_ssh">External SSH Host</option>
                      </Select>
                      {(act.target || "router") === "container" && (
                        <Select
                          value={act.container_shell || "sh"}
                          onChange={(e) => {
                            const next = [...actions];
                            next[idx] = { ...act, container_shell: e.target.value };
                            setActions(next);
                          }}
                        >
                          <option value="sh">sh</option>
                          <option value="bash">bash</option>
                        </Select>
                      )}
                      {act.target === "external_ssh" && (
                        <Select
                          value={act.credential_id || ""}
                          onChange={(e) => {
                            const next = [...actions];
                            next[idx] = { ...act, credential_id: e.target.value };
                            setActions(next);
                          }}
                        >
                          <option value="">Select SSH credential...</option>
                          {sshCreds.map((c) => (
                            <option key={c.id} value={c.id}>
                              {c.name} ({c.config.shell})
                            </option>
                          ))}
                        </Select>
                      )}
                    </div>
                    <Textarea
                      rows={3}
                      value={act.script || ""}
                      onChange={(e) => {
                        const next = [...actions];
                        next[idx] = { ...act, script: e.target.value };
                        setActions(next);
                      }}
                      placeholder={'logger -t mudi-auto "sms_rule_matched slot=$SMS_SLOT id=$SMS_ID"'}
                      className="font-mono text-xs"
                    />
                  </div>
                )}

                {act.type === "send_sms" && (
                  <div className="space-y-2">
                    <div className="grid gap-2 sm:grid-cols-2">
                      <Input
                        value={act.recipient || ""}
                        onChange={(e) => {
                          const next = [...actions];
                          next[idx] = { ...act, recipient: e.target.value };
                          setActions(next);
                        }}
                        placeholder="+15550123456 or {{sms.sender}}"
                      />
                      <Select
                        value={act.slot_mode || "same_as_incoming"}
                        onChange={(e) => {
                          const next = [...actions];
                          next[idx] = { ...act, slot_mode: e.target.value };
                          setActions(next);
                        }}
                      >
                        <option value="same_as_incoming">Same as incoming slot</option>
                        <option value="active_data_slot">Active data slot</option>
                        <option value="slot_1">SIM Slot 1</option>
                        <option value="slot_2">SIM Slot 2</option>
                      </Select>
                    </div>
                    <Textarea
                      rows={2}
                      value={act.template || ""}
                      onChange={(e) => {
                        const next = [...actions];
                        next[idx] = { ...act, template: e.target.value };
                        setActions(next);
                      }}
                      placeholder="Reply template using {{sms.body}} or {{regex.1}}"
                    />
                  </div>
                )}

                {act.type === "switch_sim" && (
                  <div className="flex flex-wrap items-center gap-4">
                    <Select
                      value={act.switch_target || "other_slot"}
                      onChange={(e) => {
                        const next = [...actions];
                        next[idx] = { ...act, switch_target: e.target.value };
                        setActions(next);
                      }}
                      className="w-44"
                    >
                      <option value="other_slot">Switch to Other Slot</option>
                      <option value="slot_1">Slot 1</option>
                      <option value="slot_2">Slot 2</option>
                    </Select>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={!!act.pin_priority}
                        onChange={(e) => {
                          const next = [...actions];
                          next[idx] = { ...act, pin_priority: e.target.checked };
                          setActions(next);
                        }}
                      />
                      Pin slot priority
                    </label>
                  </div>
                )}

                {act.type === "webhook" && (
                  <div className="flex flex-wrap gap-2">
                    {webhookCreds.map((w) => {
                      const selected = (act.webhook_ids || []).includes(w.id);
                      return (
                        <label
                          key={w.id}
                          className={`flex cursor-pointer items-center gap-1.5 rounded border px-2.5 py-1 transition-colors ${
                            selected
                              ? "border-blue-500 bg-blue-50 text-blue-900 dark:bg-blue-950/40 dark:text-slate-100"
                              : "border-slate-300 bg-white dark:border-slate-700 dark:bg-transparent"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={selected}
                            onChange={(e) => {
                              const cur = new Set(act.webhook_ids || []);
                              if (e.target.checked) cur.add(w.id);
                              else cur.delete(w.id);
                              const next = [...actions];
                              next[idx] = { ...act, webhook_ids: Array.from(cur) };
                              setActions(next);
                            }}
                          />
                          <span>
                            {w.name} ({w.secret_meta.url_preview})
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}
          </div>

          <div className="flex flex-wrap justify-between gap-2 pt-2">
            <Button
              type="button"
              variant="secondary"
              onClick={() => {
                setDryResult(null);
                setDryRunOpen(true);
              }}
            >
              <FlaskConical className="h-3.5 w-3.5" />
              Dry-Run Simulator
            </Button>
            <div className="flex gap-2">
              <Button type="button" variant="ghost" onClick={() => setEditorOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={saving || (editorMode === "visual" && diagError !== null)}>
                {saving ? "Saving..." : "Save Rule"}
              </Button>
            </div>
          </div>
        </form>
      </Dialog>

      {/* Interactive Dry-Run Simulator Modal */}
      <Dialog
        open={dryRunOpen}
        onOpenChange={setDryRunOpen}
        title="Dry-Run Rule Simulator"
        description="Simulates expression matching and renders secret-safe action previews without executing external actions."
        maxWidthClass="max-w-2xl"
      >
        <div className="space-y-4 text-xs">
          <div className="space-y-2">
            <label className="block text-slate-700 dark:text-slate-300">Historical Inbound SMS (Optional — search, page older rows, or enter direct SMS ID)</label>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Input
                value={drySmsSearch}
                onChange={(e) => {
                  const q = e.target.value;
                  setDrySmsSearch(q);
                  loadDryRunMessages(q, 0, false);
                }}
                placeholder="Filter inbox SMS by sender, SIM, or keyword..."
              />
              <Input
                value={drySmsId}
                onChange={(e) => setDrySmsId(e.target.value)}
                placeholder="Direct SMS ID (optional override)"
                className="font-mono text-xs"
              />
            </div>
            <Select value={drySmsId} onChange={(e) => setDrySmsId(e.target.value)}>
              <option value="">Use custom sample input below</option>
              {recentSMS.map((m) => (
                <option key={m.id} value={m.id}>
                  [SIM {m.slot}] {m.sender || m.recipient}: {m.body.slice(0, 40)} ({m.router_timestamp || m.received_at})
                </option>
              ))}
            </Select>
            {drySmsHasMore && (
              <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Loaded {recentSMS.length} matching messages</span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={drySmsLoadingMore}
                  onClick={() => loadDryRunMessages(drySmsSearch, drySmsOffset + 200, true)}
                >
                  {drySmsLoadingMore ? "Loading..." : "Load Older SMS"}
                </Button>
              </div>
            )}
          </div>

          {!drySmsId && (
            <div className="space-y-2">
              <div className="grid grid-cols-3 gap-2">
                <Input value={drySender} onChange={(e) => setDrySender(e.target.value)} placeholder="Sender" />
                <Select value={drySlot} onChange={(e) => setDrySlot(e.target.value)}>
                  <option value="1">Slot 1</option>
                  <option value="2">Slot 2</option>
                </Select>
              </div>
              <Textarea
                rows={3}
                value={dryBody}
                onChange={(e) => setDryBody(e.target.value)}
                placeholder="Sample SMS message body..."
              />
            </div>
          )}

          <Button type="button" size="sm" onClick={runDryRun}>
            Run Simulation
          </Button>

          {dryResult && (
            <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              {!dryResult.valid ? (
                <div className="text-red-700 dark:text-red-300">
                  Invalid expression [{dryResult.diagnostic?.start}:{dryResult.diagnostic?.end}]: {dryResult.diagnostic?.message}
                </div>
              ) : (
                <>
                  <div className="flex items-center gap-2">
                    <Badge variant={dryResult.matched ? "success" : "secondary"}>
                      {dryResult.matched ? "Matched" : "Not Matched"}
                    </Badge>
                    {dryResult.captures.length > 0 && (
                      <span className="font-mono text-slate-700 dark:text-slate-300">Captures: {JSON.stringify(dryResult.captures)}</span>
                    )}
                  </div>
                  <div className="space-y-1">
                    {dryResult.trace.map((tr, i) => (
                      <div key={i} className="flex items-center justify-between font-mono text-[11px]">
                        <span>{tr.expression}</span>
                        <span className={tr.result ? "text-emerald-600 dark:text-emerald-400" : "text-slate-500"}>
                          {tr.result ? "True" : "False"}
                        </span>
                      </div>
                    ))}
                  </div>
                  <div className="space-y-2 border-t border-slate-200 pt-2 dark:border-slate-800">
                    {dryResult.action_previews.map((ap, i) => (
                      <div key={i} className="rounded border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-transparent">
                        <div className="font-semibold">
                          #{ap.action_index + 1} {formatActionType(ap.action_type)} —{" "}
                          <span className="text-blue-700 dark:text-blue-300">{formatDryRunStatus(ap.status)}</span>
                        </div>
                        {ap.detail && <div className="text-slate-500 dark:text-slate-400">{capitalizeSentence(ap.detail)}</div>}
                        {ap.body_preview && <div className="mt-1 font-mono text-slate-700 dark:text-slate-300">{ap.body_preview}</div>}
                        {ap.webhooks?.map((w, wi) => (
                          <div key={wi} className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                            <div>
                              {w.method} {w.url_preview === "unavailable" ? "Unavailable" : w.url_preview} • Payload: {w.body_preview}
                            </div>
                            {w.header_names && w.header_names.length > 0 && (
                              <div className="text-slate-500 dark:text-slate-400">
                                Non-Secret Headers: {w.header_names.join(", ")}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      </Dialog>
    </div>
  );
}
