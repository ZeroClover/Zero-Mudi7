import { useCallback, useEffect, useState } from "react";
import { ArrowDown, ArrowUp, Plus, RefreshCw, RotateCw, Trash2, Webhook } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import type { CredentialView } from "./CredentialsPage";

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
}: {
  poolStatus: RouterPoolStatus | null;
  onRefreshStatus: () => void;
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
  const [whURLsText, setWhURLsText] = useState("http://192.168.42.10:8080/api/webhooks/router/sms");
  const [whError, setWhError] = useState("");
  const [artifacts, setArtifacts] = useState<{ hook_script: string; install_command: string; rollback_command: string } | null>(null);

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

  const generateHook = async (urlsText: string) => {
    try {
      const urls = urlsText
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiFetch<{ hook_script: string; install_command: string; rollback_command: string }>(
        "/api/router/webhook/hook-script",
        { method: "POST", body: JSON.stringify({ urls }) },
      );
      setArtifacts(res);
      setWhError("");
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to generate router hook script";
      setWhError(msg);
      setError(msg);
    }
  };

  const openWebhookDialog = async () => {
    setWhOpen(true);
    setWhError("");
    try {
      const res = await apiFetch<{ secret: string }>("/api/router/webhook");
      setWhSecret(res.secret);
      await generateHook(whURLsText);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to load inbound webhook secret";
      setWhError(msg);
      setError(msg);
    }
  };

  const rotateSecret = async () => {
    setWhError("");
    try {
      const res = await apiFetch<{ secret: string }>("/api/router/webhook/rotate", { method: "POST" });
      setWhSecret(res.secret);
      await generateHook(whURLsText);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to rotate webhook secret";
      setWhError(msg);
      setError(msg);
    }
  };

  const credMap = new Map(sshCreds.map((c) => [c.id, c]));
  const statusMap = new Map((poolStatus?.endpoints || []).map((ep) => [ep.credential_id, ep]));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Router Multi-Path Pool & Inbound Webhook</h1>
          <p className="text-xs text-slate-400">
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
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-2.5 text-xs text-amber-200">
          Shell consistency warning: enabled router paths mix <code>sh</code> and <code>bash</code> credentials.
        </div>
      )}

      {poolStatus?.switch_status?.state && poolStatus.switch_status.state !== "idle" && (
        <div className="rounded-lg border border-blue-500/40 bg-blue-950/30 px-4 py-2.5 text-xs text-blue-200">
          Switch Status: <strong>{poolStatus.switch_status.state}</strong>
          {poolStatus.switch_status.last_error ? ` — ${poolStatus.switch_status.last_error}` : ""}
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-2.5 text-xs text-red-300">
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
                    {c.name} ({c.config.host}:{c.config.port}, {c.config.shell}){supported ? "" : " — unsupported shell"}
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
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline">#{idx + 1}</Badge>
                      <span className="font-medium text-sm">{cred?.name || rt?.credential_name || ep.credential_id}</span>
                      {rt?.active && <Badge variant="default">ACTIVE</Badge>}
                      <Badge
                        variant={
                          health === "healthy" ? "success" : health === "unhealthy" ? "destructive" : "secondary"
                        }
                      >
                        {health}
                      </Badge>
                      <span className="font-mono text-xs text-slate-400">
                        {rt?.rtt_ms !== null && rt?.rtt_ms !== undefined ? `${rt.rtt_ms} ms` : "unprobed"}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-slate-400">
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
                    <Button variant="ghost" size="icon" className="text-red-400" onClick={() => removePath(idx)} disabled={saving}>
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
        title="Optional Inbound SMS Wakeup Webhook"
        description="Triggers immediate <1s spool sync on SMS arrival. Requires manual operator execution on the router; SSH polling works without it."
        maxWidthClass="max-w-2xl"
      >
        <div className="space-y-4">
          {whError && (
            <div className="rounded-md border border-red-500/40 bg-red-950/30 px-3 py-2 text-xs text-red-300">
              {whError}
            </div>
          )}
          <div className="flex items-center gap-2">
            <Input readOnly value={whSecret} className="font-mono text-xs" />
            <Button variant="secondary" size="sm" onClick={rotateSecret}>
              <RotateCw className="h-3.5 w-3.5" />
              Rotate
            </Button>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-300">Ordered Container Callback URLs (one per line)</label>
            <Textarea
              rows={3}
              value={whURLsText}
              onChange={(e) => setWhURLsText(e.target.value)}
              className="font-mono text-xs"
            />
            <Button size="sm" variant="outline" className="mt-2" onClick={() => generateHook(whURLsText)}>
              Regenerate Scripts
            </Button>
          </div>

          {artifacts && (
            <div className="space-y-3 text-xs">
              <div>
                <div className="mb-1 font-medium text-slate-300">1. Install Command (SHA256 Pre-flight + Backup)</div>
                <pre className="max-h-40 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200">
                  {artifacts.install_command}
                </pre>
              </div>
              <div>
                <div className="mb-1 font-medium text-slate-300">2. Surgical Rollback Command</div>
                <pre className="max-h-40 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200">
                  {artifacts.rollback_command}
                </pre>
              </div>
            </div>
          )}
        </div>
      </Dialog>
    </div>
  );
}
