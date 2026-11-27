import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Plus,
  RefreshCw,
  RotateCcw,
  RotateCw,
  Trash2,
  Upload,
  Webhook,
} from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import {
  formatEndpointHealth,
  formatHookBaseline,
  formatHookState,
  formatRouterHashValue,
  formatSwitchState,
} from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import type { CredentialView } from "./CredentialsPage";

type WebhookHookState = "stock" | "modified" | "ineligible";

interface WebhookReachabilityResult {
  callback_url: string;
  healthz_url: string;
  reachable: boolean;
  status_code?: number;
  latency_ms: number;
  error?: string;
}

interface WebhookReachabilityReport {
  reachable: boolean;
  reachable_count: number;
  total_count: number;
  results: WebhookReachabilityResult[];
}

interface WebhookHookStatus {
  state: WebhookHookState;
  reason?: string;
  baseline?: string;
  firmware_version?: string;
  rom_forward_sha256?: string;
  forward_sha256?: string;
  expected_stock_sha256: string;
  expected_patched_sha256: string;
  hook_script_present: boolean;
  backup_present: boolean;
  deployed_urls?: string[];
  token_in_sync?: boolean;
  reachability?: WebhookReachabilityReport;
}

export interface EndpointStatus {
  id: string;
  credential_id: string;
  credential_name: string;
  host: string;
  port: number;
  username: string;
  shell: string;
  priority: number;
  enabled: boolean;
  active: boolean;
  health_status: "healthy" | "unhealthy" | "unprobed";
  rtt_ms: number | null;
  last_probed_at?: string;
  last_error?: string;
}

export interface RouterPoolStatus {
  connected: boolean;
  active_endpoint_id?: string;
  active_credential_id?: string;
  active_credential_name?: string;
  active_shell?: string;
  is_fallback_path: boolean;
  shell_mismatch_warning: boolean;
  switch_status: {
    state: string;
    kind?: string;
    target_slot?: number;
    last_error?: string;
  };
  endpoints: EndpointStatus[];
}

export function RouterSettingsPage({
  poolStatus,
  onRefreshStatus,
  embedded = false,
}: {
  poolStatus: RouterPoolStatus | null;
  onRefreshStatus: () => void;
  embedded?: boolean;
}) {
  const [sshCreds, setSshCreds] = useState<CredentialView[]>([]);
  const [selectedCredId, setSelectedCredId] = useState("");
  const [endpoints, setEndpoints] = useState<{ credential_id: string; enabled: boolean }[]>([]);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [probing, setProbing] = useState(false);

  // Webhook modal
  const [whOpen, setWhOpen] = useState(false);
  const [whSecret, setWhSecret] = useState("");
  const [whURLsText, setWhURLsText] = useState("");
  const [whLoading, setWhLoading] = useState(false);
  const [whWorking, setWhWorking] = useState<"check" | "deploy" | "restore" | "rotate" | null>(null);
  const [whError, setWhError] = useState("");
  const [whNotice, setWhNotice] = useState("");
  const [whReachability, setWhReachability] = useState<WebhookReachabilityReport | null>(null);
  const [whDeployBlocked, setWhDeployBlocked] = useState(false);
  const [hookStatus, setHookStatus] = useState<WebhookHookStatus | null>(null);

  const loadCreds = useCallback(async () => {
    try {
      const res = await apiFetch<{ credentials: CredentialView[] }>("/api/credentials");
      const sshOnly = (res.credentials || []).filter((c) => c.type === "ssh");
      setSshCreds(sshOnly);
      if (!selectedCredId) {
        const firstValid = sshOnly.find((c) => c.config.shell === "sh" || c.config.shell === "bash");
        if (firstValid) setSelectedCredId(firstValid.id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SSH credentials");
    }
  }, [selectedCredId]);

  useEffect(() => {
    loadCreds();
  }, [loadCreds]);

  useEffect(() => {
    if (!dirty && poolStatus) {
      setEndpoints(poolStatus.endpoints.map((ep) => ({ credential_id: ep.credential_id, enabled: ep.enabled })));
    }
  }, [poolStatus, dirty]);

  const savePool = async (nextList: { credential_id: string; enabled: boolean }[]) => {
    setSaving(true);
    setError("");
    try {
      await apiFetch("/api/router/endpoints", {
        method: "PUT",
        body: JSON.stringify({ endpoints: nextList }),
      });
      setDirty(false);
      onRefreshStatus();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save router endpoints");
    } finally {
      setSaving(false);
    }
  };

  const addPath = async () => {
    if (!selectedCredId) return;
    if (endpoints.some((e) => e.credential_id === selectedCredId)) return;
    const next = [...endpoints, { credential_id: selectedCredId, enabled: true }];
    setEndpoints(next);
    await savePool(next);
  };

  const movePath = async (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= endpoints.length) return;
    const next = [...endpoints];
    [next[idx], next[target]] = [next[target], next[idx]];
    setEndpoints(next);
    await savePool(next);
  };

  const toggleEnabled = async (idx: number, enabled: boolean) => {
    const next = endpoints.map((e, i) => (i === idx ? { ...e, enabled } : e));
    setEndpoints(next);
    await savePool(next);
  };

  const removePath = async (idx: number) => {
    const next = endpoints.filter((_, i) => i !== idx);
    setEndpoints(next);
    await savePool(next);
  };

  const probeNow = async () => {
    setProbing(true);
    setError("");
    try {
      await apiFetch("/api/router/probe", { method: "POST" });
      onRefreshStatus();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Probe failed");
    } finally {
      setProbing(false);
    }
  };

  const defaultWebhookURL = () => `${window.location.origin}/api/webhooks/router/sms`;

  const extractStatusFromApiError = (err: unknown): WebhookHookStatus | null => {
    if (err instanceof ApiError && err.data && typeof err.data === "object" && "status" in err.data) {
      const candidate = (err.data as { status?: WebhookHookStatus }).status;
      if (candidate && typeof candidate.state === "string") {
        return candidate;
      }
    }
    return null;
  };

  const extractReachabilityFromApiError = (err: unknown): WebhookReachabilityReport | null => {
    if (err instanceof ApiError && err.data && typeof err.data === "object" && "reachability" in err.data) {
      const candidate = (err.data as { reachability?: WebhookReachabilityReport }).reachability;
      if (candidate && typeof candidate.reachable === "boolean" && Array.isArray(candidate.results)) {
        return candidate;
      }
    }
    return null;
  };

  const parseCallbackURLs = () =>
    whURLsText
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);

  const loadWebhookState = async () => {
    setWhLoading(true);
    setWhError("");
    setWhNotice("");
    setWhReachability(null);
    setWhDeployBlocked(false);
    setHookStatus(null);
    let savedURLs: string[] = [];
    try {
      const whRes = await apiFetch<{ secret: string; urls?: string[] }>("/api/router/webhook");
      setWhSecret(whRes.secret);
      savedURLs = whRes.urls || [];
    } catch (e) {
      setWhError(e instanceof Error ? e.message : "Failed to load inbound webhook configuration");
      setWhLoading(false);
      return;
    }

    try {
      const st = await apiFetch<WebhookHookStatus>("/api/router/webhook/status");
      setHookStatus(st);
      if (st.state === "modified" && st.deployed_urls && st.deployed_urls.length > 0) {
        setWhURLsText(st.deployed_urls.join("\n"));
      } else if (savedURLs.length > 0) {
        setWhURLsText(savedURLs.join("\n"));
      } else {
        setWhURLsText(defaultWebhookURL());
      }
    } catch (e) {
      setWhError(e instanceof Error ? e.message : "Failed to inspect target router file state");
    } finally {
      setWhLoading(false);
    }
  };

  const openWebhookDialog = () => {
    setWhOpen(true);
    void loadWebhookState();
  };

  const checkHookReachability = async () => {
    const urls = parseCallbackURLs();
    if (urls.length === 0) {
      setWhError("Enter at least one callback URL before checking reachability.");
      return;
    }
    setWhWorking("check");
    setWhError("");
    setWhNotice("");
    setWhDeployBlocked(false);
    try {
      const report = await apiFetch<WebhookReachabilityReport>("/api/router/webhook/check", {
        method: "POST",
        body: JSON.stringify({ urls }),
      });
      setWhReachability(report);
    } catch (e) {
      setWhReachability(null);
      setWhError(e instanceof Error ? e.message : "Failed to check callback URL reachability from router");
    } finally {
      setWhWorking(null);
    }
  };

  const rotateSecret = async () => {
    setWhWorking("rotate");
    setWhError("");
    setWhNotice("");
    try {
      const res = await apiFetch<{ secret: string }>("/api/router/webhook/rotate", { method: "POST" });
      setWhSecret(res.secret);
      const wasModified = hookStatus?.state === "modified";
      if (wasModified) {
        try {
          const refreshed = await apiFetch<WebhookHookStatus>("/api/router/webhook/status");
          setHookStatus(refreshed);
        } catch {
          setHookStatus((prev) => (prev ? { ...prev, token_in_sync: false } : prev));
        }
        setWhNotice("Webhook secret rotated. Click Update Hook to sync the new token to the router.");
      } else {
        setWhNotice("Webhook secret rotated.");
      }
    } catch (e) {
      setWhError(e instanceof Error ? e.message : "Failed to rotate webhook secret");
    } finally {
      setWhWorking(null);
    }
  };

  const deployHook = async () => {
    const urls = parseCallbackURLs();
    if (urls.length === 0) {
      setWhError("Enter at least one callback URL before deploying.");
      return;
    }
    const wasModified = hookStatus?.state === "modified";
    setWhWorking("deploy");
    setWhError("");
    setWhNotice("");
    setWhDeployBlocked(false);
    try {
      const st = await apiFetch<WebhookHookStatus>("/api/router/webhook/deploy", {
        method: "POST",
        body: JSON.stringify({ urls }),
      });
      setHookStatus(st);
      setWhReachability(st.reachability ?? null);
      if (st.deployed_urls && st.deployed_urls.length > 0) {
        setWhURLsText(st.deployed_urls.join("\n"));
      }
      setWhNotice(
        wasModified
          ? "Updated inbound SMS webhook hook on the router."
          : "Deployed inbound SMS webhook hook to the router.",
      );
    } catch (e) {
      const fresh = extractStatusFromApiError(e);
      if (fresh) setHookStatus(fresh);
      const reach = extractReachabilityFromApiError(e);
      if (reach) {
        setWhReachability(reach);
        setWhDeployBlocked(true);
      } else {
        setWhError(e instanceof Error ? e.message : "Failed to deploy webhook hook");
      }
    } finally {
      setWhWorking(null);
    }
  };

  const restoreHook = async () => {
    setWhWorking("restore");
    setWhError("");
    setWhNotice("");
    setWhReachability(null);
    setWhDeployBlocked(false);
    try {
      const st = await apiFetch<WebhookHookStatus>("/api/router/webhook/restore", {
        method: "POST",
      });
      setHookStatus(st);
      setWhNotice("Restored /etc/forward and removed the inbound SMS webhook hook from the router.");
    } catch (e) {
      const fresh = extractStatusFromApiError(e);
      if (fresh) setHookStatus(fresh);
      setWhError(e instanceof Error ? e.message : "Failed to restore router /etc/forward");
    } finally {
      setWhWorking(null);
    }
  };

  const credMap = new Map(sshCreds.map((c) => [c.id, c]));
  const statusMap = new Map((poolStatus?.endpoints || []).map((ep) => [ep.credential_id, ep]));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          {embedded ? (
            <h2 className="text-base font-semibold">Router Multi-Path Pool &amp; SMS Wakeup Hook</h2>
          ) : (
            <h1 className="text-xl font-semibold">Router Multi-Path Pool &amp; Inbound Webhook</h1>
          )}
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Priority-ordered SSH endpoints (LAN → Tailscale → WAN) with Dropbear-safe keepalive and automatic failback.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={probeNow} disabled={probing}>
            <RefreshCw className={`h-3.5 w-3.5 ${probing ? "animate-spin" : ""}`} />
            Probe All
          </Button>
          <Button variant="outline" size="sm" onClick={openWebhookDialog}>
            <Webhook className="h-3.5 w-3.5" />
            Inbound SMS Webhook
          </Button>
        </div>
      </div>

      {poolStatus?.shell_mismatch_warning && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-800 dark:border-amber-500/40 dark:bg-amber-950/30 dark:text-amber-200">
          Shell consistency warning: enabled router paths mix <code>sh</code> and <code>bash</code> credentials.
        </div>
      )}

      {poolStatus?.switch_status?.state && poolStatus.switch_status.state !== "idle" && (
        <div className="rounded-lg border border-blue-200 bg-blue-50 px-4 py-2.5 text-xs text-blue-800 dark:border-blue-500/40 dark:bg-blue-950/30 dark:text-blue-200">
          Switch Status: <strong>{formatSwitchState(poolStatus.switch_status.state)}</strong>
          {poolStatus.switch_status.last_error ? ` — ${poolStatus.switch_status.last_error}` : ""}
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
          {error}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Add SSH Credential to Multi-Path Pool</CardTitle>
          <CardDescription>Only router-compatible shells (sh, bash) can be added to the Mudi 7 pool.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-3">
          <div className="min-w-[260px] flex-1">
            <Select value={selectedCredId} onChange={(e) => setSelectedCredId(e.target.value)}>
              <option value="">Select an SSH credential...</option>
              {sshCreds.map((c) => {
                const supported = c.config.shell === "sh" || c.config.shell === "bash";
                return (
                  <option key={c.id} value={c.id} disabled={!supported}>
                    {c.name} ({c.config.host}:{c.config.port}, {c.config.shell}){supported ? "" : " — Unsupported shell"}
                  </option>
                );
              })}
            </Select>
          </div>
          <Button size="sm" onClick={addPath} disabled={!selectedCredId || saving}>
            <Plus className="h-3.5 w-3.5" />
            Add Path
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Ordered Connection Paths</CardTitle>
          <CardDescription>Top enabled healthy path carries live traffic; standby paths are probed every 60s.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {endpoints.length === 0 ? (
            <p className="text-sm text-slate-500">No router paths configured yet.</p>
          ) : (
            endpoints.map((ep, idx) => {
              const cred = credMap.get(ep.credential_id);
              const rt = statusMap.get(ep.credential_id);
              const health = rt?.health_status || "unprobed";
              return (
                <div
                  key={ep.credential_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">#{idx + 1}</Badge>
                      <span className="font-medium text-sm">{cred?.name || rt?.credential_name || ep.credential_id}</span>
                      {rt?.active && <Badge variant="default">Active</Badge>}
                      <Badge
                        variant={
                          health === "healthy" ? "success" : health === "unhealthy" ? "destructive" : "secondary"
                        }
                      >
                        {formatEndpointHealth(health)}
                      </Badge>
                      <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {rt?.rtt_ms !== null && rt?.rtt_ms !== undefined ? `${rt.rtt_ms} ms` : "—"}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                      {cred ? `${cred.config.username}@${cred.config.host}:${cred.config.port} (${cred.config.shell})` : ""}
                      {rt?.last_error ? ` • ${rt.last_error}` : ""}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <Switch
                      checked={ep.enabled}
                      onCheckedChange={(v) => toggleEnabled(idx, v)}
                      aria-label={`Toggle path ${idx + 1}`}
                    />
                    <Button variant="ghost" size="icon" onClick={() => movePath(idx, -1)} disabled={idx === 0 || saving} title="Move up">
                      <ArrowUp className="h-4 w-4" />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={() => movePath(idx, 1)}
                      disabled={idx === endpoints.length - 1 || saving}
                      title="Move down"
                    >
                      <ArrowDown className="h-4 w-4" />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                      onClick={() => removePath(idx)}
                      disabled={saving}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>

      <Dialog
        open={whOpen}
        onOpenChange={setWhOpen}
        title="Inbound SMS Wakeup Webhook"
        description="Checks target router files over SSH and manages the detached SMS wakeup hook for <1s spool sync. SSH polling works without it."
        maxWidthClass="max-w-2xl"
      >
        <div className="space-y-4">
          {whError && (
            <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
              {whError}
            </div>
          )}

          {whNotice && (
            <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-300">
              {whNotice}
            </div>
          )}

          {whLoading ? (
            <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
              <RefreshCw className="h-4 w-4 animate-spin text-blue-500 dark:text-blue-400" />
              Checking target router file state over SSH...
            </div>
          ) : !hookStatus ? (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              <span>Unable to inspect router file state.</span>
              <Button size="sm" variant="secondary" onClick={loadWebhookState}>
                <RefreshCw className="h-3.5 w-3.5" />
                Retry Check
              </Button>
            </div>
          ) : (
            <>
              <div className="space-y-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Router File Status</span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge
                      variant={
                        hookStatus.state === "modified"
                          ? "success"
                          : hookStatus.state === "ineligible"
                            ? "destructive"
                            : "secondary"
                      }
                    >
                      {formatHookState(hookStatus.state)}
                    </Badge>
                    {hookStatus.firmware_version && (
                      <Badge variant="outline">GL.iNet {hookStatus.firmware_version}</Badge>
                    )}
                    {hookStatus.baseline && (
                      <Badge variant="outline">Baseline: {formatHookBaseline(hookStatus.baseline)}</Badge>
                    )}
                  </div>
                </div>

                {hookStatus.reason && (
                  <p className="text-xs text-slate-600 dark:text-slate-300">{hookStatus.reason}</p>
                )}

                {hookStatus.state === "modified" && hookStatus.token_in_sync === false && (
                  <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-500/40 dark:bg-amber-950/30 dark:text-amber-200">
                    {!hookStatus.hook_script_present
                      ? "/etc/mudi7-dashboard-hook.sh is missing on the router. Click Update Hook to recreate it, or Restore to revert /etc/forward."
                      : "The router hook token does not match the current dashboard secret. Click Update Hook to sync it."}
                  </div>
                )}

                <div className="space-y-1 border-t border-slate-200 pt-2 font-mono text-[11px] text-slate-600 dark:border-slate-800/80 dark:text-slate-400">
                  <div className="break-all">
                    <span className="text-slate-500">/rom/etc/forward:</span>{" "}
                    {formatRouterHashValue(hookStatus.rom_forward_sha256)}
                  </div>
                  <div className="break-all">
                    <span className="text-slate-500">/etc/forward:</span>{" "}
                    {formatRouterHashValue(hookStatus.forward_sha256)}
                  </div>
                  {hookStatus.state === "ineligible" && (
                    <>
                      <div className="break-all">
                        <span className="text-slate-500">Expected Stock:</span>{" "}
                        {hookStatus.expected_stock_sha256}
                      </div>
                      <div className="break-all">
                        <span className="text-slate-500">Expected Patched:</span>{" "}
                        {hookStatus.expected_patched_sha256}
                      </div>
                    </>
                  )}
                </div>
              </div>

              {hookStatus.state !== "ineligible" && (
                <>
                  <div>
                    <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Webhook Bearer Secret</label>
                    <div className="flex items-center gap-2">
                      <Input readOnly value={whSecret} className="font-mono text-xs" />
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={rotateSecret}
                        disabled={whWorking !== null}
                      >
                        <RotateCw className={`h-3.5 w-3.5 ${whWorking === "rotate" ? "animate-spin" : ""}`} />
                        Rotate
                      </Button>
                    </div>
                  </div>

                  <div>
                    <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">
                      Ordered Container Callback URLs (one per line)
                    </label>
                    <Textarea
                      rows={3}
                      value={whURLsText}
                      onChange={(e) => {
                        setWhURLsText(e.target.value);
                        setWhReachability(null);
                        setWhDeployBlocked(false);
                      }}
                      className="font-mono text-xs"
                      disabled={whWorking !== null}
                    />
                    <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Before deploying, Mudi 7 tests each URL&apos;s <code className="font-mono">/healthz</code>{" "}
                      endpoint over SSH. Use an address directly reachable from Mudi 7 (for example a Tailscale IP if
                      Dashboard sits behind a 3rd-party router).
                    </p>
                  </div>

                  {whReachability && (
                    <div
                      className={
                        !whReachability.reachable
                          ? "space-y-2.5 rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-950/30 dark:text-amber-200"
                          : whReachability.reachable_count < whReachability.total_count
                            ? "space-y-2.5 rounded-lg border border-amber-200 bg-amber-50/80 p-3.5 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-950/25 dark:text-amber-200"
                            : "space-y-2.5 rounded-lg border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-200"
                      }
                    >
                      <div className="flex items-start gap-2">
                        {!whReachability.reachable || whReachability.reachable_count < whReachability.total_count ? (
                          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                        ) : (
                          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                        )}
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="font-medium">
                            {!whReachability.reachable
                              ? whDeployBlocked
                                ? "Deployment aborted: Mudi 7 cannot reach Dashboard /healthz"
                                : "Warning: Mudi 7 cannot reach Dashboard /healthz"
                              : whReachability.reachable_count < whReachability.total_count
                                ? `Partial reachability (${whReachability.reachable_count}/${whReachability.total_count} callback URLs reachable from Mudi 7)`
                                : `Router reachability verified (${whReachability.reachable_count}/${whReachability.total_count})`}
                          </div>
                          {!whReachability.reachable && (
                            <p className="text-[11px] leading-relaxed opacity-90">
                              {whDeployBlocked
                                ? "No configured callback URL was reachable from Mudi 7 over SSH, so router files were not modified. "
                                : "No configured callback URL was reachable from Mudi 7 over SSH; deployment will be blocked until at least one URL succeeds. "}
                              When Dashboard runs behind a 3rd-party router downstream of Mudi 7, Mudi 7 cannot connect
                              back to its local LAN IP—enter a Tailscale IP or another router-reachable address and
                              retry.
                            </p>
                          )}
                          {whReachability.reachable &&
                            whReachability.reachable_count < whReachability.total_count && (
                              <p className="text-[11px] leading-relaxed opacity-90">
                                At least one callback URL succeeded from Mudi 7, so the hook can wake Dashboard via the
                                reachable path(s) while skipping unreachable entries.
                              </p>
                            )}
                        </div>
                      </div>

                      <div className="space-y-1.5 border-t border-current/15 pt-2">
                        {whReachability.results.map((item, idx) => (
                          <div
                            key={`${item.callback_url}-${idx}`}
                            className="space-y-0.5 rounded-md bg-white/60 px-2.5 py-1.5 dark:bg-slate-950/40"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="break-all font-mono text-[11px] text-slate-800 dark:text-slate-200">
                                {item.healthz_url}
                              </span>
                              <div className="flex shrink-0 items-center gap-1.5">
                                <Badge variant={item.reachable ? "success" : "warning"}>
                                  {item.reachable
                                    ? `Reachable${item.status_code ? ` (${item.status_code})` : ""}`
                                    : item.status_code
                                      ? `HTTP ${item.status_code}`
                                      : "Unreachable"}
                                </Badge>
                                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                  {item.latency_ms} ms
                                </span>
                              </div>
                            </div>
                            {item.error && (
                              <div className="break-all font-mono text-[11px] text-amber-800 dark:text-amber-300">
                                {item.error}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={checkHookReachability}
                      disabled={whWorking !== null}
                    >
                      <Activity className={`h-3.5 w-3.5 ${whWorking === "check" ? "animate-pulse" : ""}`} />
                      {whWorking === "check" ? "Checking..." : "Check Reachability"}
                    </Button>

                    <div className="flex flex-wrap items-center gap-2">
                      {hookStatus.state === "stock" && (
                        <Button size="sm" onClick={deployHook} disabled={whWorking !== null}>
                          <Upload className="h-3.5 w-3.5" />
                          {whWorking === "deploy" ? "Checking & Deploying..." : "Deploy Hook"}
                        </Button>
                      )}

                      {hookStatus.state === "modified" && (
                        <>
                          <Button
                            size="sm"
                            variant="destructive"
                            onClick={restoreHook}
                            disabled={whWorking !== null}
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            {whWorking === "restore" ? "Restoring..." : "Restore"}
                          </Button>
                          <Button size="sm" onClick={deployHook} disabled={whWorking !== null}>
                            <Upload className="h-3.5 w-3.5" />
                            {whWorking === "deploy" ? "Checking & Updating..." : "Update Hook"}
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                </>
              )}
            </>
          )}
        </div>
      </Dialog>
    </div>
  );
}
