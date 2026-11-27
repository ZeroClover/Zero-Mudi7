import { useCallback, useEffect, useState } from "react";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  Eye,
  EyeOff,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { formatAuthType } from "@/lib/format";
import {
  isValidRuleID,
  makeCopyRuleID,
  slugifyRuleID,
  type InboundCreateResponse,
  type InboundWebhookView,
  type OutboundWebhookView,
  type WebhookReference,
} from "@/lib/webhooks";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/table";
import {
  SecretFieldEditor,
  toSecretPayload,
  type SecretFieldState,
  type SecretMode,
} from "@/components/SecretFieldEditor";

interface SecretHeaderDraft {
  key: string;
  mode: SecretMode;
  value: string;
  present: boolean;
}

export function AutomationWebhooksPage() {
  const [outbound, setOutbound] = useState<OutboundWebhookView[]>([]);
  const [inbound, setInbound] = useState<InboundWebhookView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [copiedKey, setCopiedKey] = useState("");

  // Outbound test state
  const [testResults, setTestResults] = useState<
    Record<string, { ok: boolean; rtt_ms: number; status_code?: number; message?: string; testing?: boolean }>
  >({});

  // Outbound modal state
  const [outModalOpen, setOutModalOpen] = useState(false);
  const [outModalMode, setOutModalMode] = useState<"create" | "edit" | "duplicate">("create");
  const [outTargetId, setOutTargetId] = useState("");
  const [outTargetRefs, setOutTargetRefs] = useState<WebhookReference[]>([]);
  const [outName, setOutName] = useState("");
  const [outRuleId, setOutRuleId] = useState("");
  const [outRuleIdTouched, setOutRuleIdTouched] = useState(false);
  const [outMethod, setOutMethod] = useState("POST");
  const [outBodyTemplate, setOutBodyTemplate] = useState("");
  const [outHeadersText, setOutHeadersText] = useState("");
  const [outURL, setOutURL] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [outURLPreview, setOutURLPreview] = useState("");
  const [outAuthType, setOutAuthType] = useState("none");
  const [outToken, setOutToken] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [outBasicUser, setOutBasicUser] = useState("");
  const [outBasicPass, setOutBasicPass] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [outSecretHeaders, setOutSecretHeaders] = useState<SecretHeaderDraft[]>([]);
  const [outFormError, setOutFormError] = useState("");
  const [outSaving, setOutSaving] = useState(false);

  // Inbound modal & token reveal state
  const [inModalOpen, setInModalOpen] = useState(false);
  const [inModalMode, setInModalMode] = useState<"create" | "edit">("create");
  const [inTargetId, setInTargetId] = useState("");
  const [inName, setInName] = useState("");
  const [inRuleId, setInRuleId] = useState("");
  const [inRuleIdTouched, setInRuleIdTouched] = useState(false);
  const [inEnabled, setInEnabled] = useState(true);
  const [inFormError, setInFormError] = useState("");
  const [inSaving, setInSaving] = useState(false);
  const [revealedTokens, setRevealedTokens] = useState<Record<string, string>>({});
  const [tokenBusyId, setTokenBusyId] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [outRes, inRes] = await Promise.all([
        apiFetch<{ webhooks: OutboundWebhookView[] }>("/api/automation/webhooks/outbound"),
        apiFetch<{ webhooks: InboundWebhookView[] }>("/api/automation/webhooks/inbound"),
      ]);
      setOutbound(outRes.webhooks || []);
      setInbound(inRes.webhooks || []);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load webhooks");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? "" : prev)), 1800);
    } catch {
      // Clipboard unavailable in insecure context
    }
  };

  // --- Outbound Webhook Handlers ---

  const openCreateOutbound = () => {
    setOutModalMode("create");
    setOutTargetId("");
    setOutTargetRefs([]);
    setOutName("");
    setOutRuleId("");
    setOutRuleIdTouched(false);
    setOutMethod("POST");
    setOutBodyTemplate("");
    setOutHeadersText("");
    setOutURL({ mode: "replace", value: "", present: false });
    setOutURLPreview("");
    setOutAuthType("none");
    setOutToken({ mode: "replace", value: "", present: false });
    setOutBasicUser("");
    setOutBasicPass({ mode: "replace", value: "", present: false });
    setOutSecretHeaders([]);
    setOutFormError("");
    setOutModalOpen(true);
  };

  const openOutboundFromExisting = (w: OutboundWebhookView, mode: "edit" | "duplicate") => {
    setOutModalMode(mode);
    setOutTargetId(w.id);
    setOutTargetRefs(mode === "edit" ? w.used_by || [] : []);
    setOutName(mode === "duplicate" ? `${w.name} (Copy)` : w.name);
    setOutRuleId(mode === "duplicate" ? makeCopyRuleID(w.rule_id) : w.rule_id);
    setOutRuleIdTouched(true);
    setOutMethod(w.config.method || "POST");
    setOutBodyTemplate(w.config.body_template || "");
    setOutHeadersText(
      Object.entries(w.config.headers || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n"),
    );
    setOutURL({ mode: "inherit", value: "", present: !!w.secret_meta.has_url });
    setOutURLPreview(w.secret_meta.url_preview || "");
    setOutAuthType(w.secret_meta.auth_type || "none");
    setOutToken({
      mode: w.secret_meta.has_token ? "inherit" : "replace",
      value: "",
      present: !!w.secret_meta.has_token,
    });
    setOutBasicUser(w.secret_meta.basic_user || "");
    setOutBasicPass({
      mode: w.secret_meta.has_basic_pass ? "inherit" : "replace",
      value: "",
      present: !!w.secret_meta.has_basic_pass,
    });
    setOutSecretHeaders(
      (w.secret_meta.secret_header_keys || []).map((k) => ({
        key: k,
        mode: "inherit",
        value: "",
        present: true,
      })),
    );
    setOutFormError("");
    setOutModalOpen(true);
  };

  const submitOutbound = async (e: React.FormEvent) => {
    e.preventDefault();
    setOutFormError("");
    const trimmedRuleID = outRuleId.trim();
    if (!isValidRuleID(trimmedRuleID)) {
      setOutFormError(
        "rule_id must be 1–64 characters containing only lowercase letters, digits, and underscores without leading or trailing underscores.",
      );
      return;
    }

    setOutSaving(true);
    try {
      const headers: Record<string, string> = {};
      for (const line of outHeadersText.split("\n")) {
        const idx = line.indexOf(":");
        if (idx > 0) {
          headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        }
      }
      const secretHeaders: Record<string, { mode: SecretMode; value: string }> = {};
      for (const sh of outSecretHeaders) {
        const k = sh.key.trim();
        if (!k) continue;
        if (!sh.present && sh.mode === "replace" && sh.value === "") continue;
        secretHeaders[k] = { mode: sh.mode, value: sh.value };
      }

      const payload: Record<string, unknown> = {
        name: outName.trim(),
        rule_id: trimmedRuleID,
        config: {
          method: outMethod,
          headers,
          body_template: outBodyTemplate,
        },
        secrets: {
          url: toSecretPayload(outURL),
          auth_type: outAuthType,
          token: toSecretPayload(outToken),
          basic_user: outBasicUser,
          basic_pass: toSecretPayload(outBasicPass),
          secret_headers: secretHeaders,
        },
      };
      if (outModalMode === "duplicate") {
        payload.source_webhook_id = outTargetId;
      }

      if (outModalMode === "edit") {
        await apiFetch(`/api/automation/webhooks/outbound/${outTargetId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
      } else {
        await apiFetch("/api/automation/webhooks/outbound", {
          method: "POST",
          body: JSON.stringify(payload),
        });
      }
      setOutModalOpen(false);
      setNotice("");
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { error?: string; used_by?: WebhookReference[] };
        const refs = (data.used_by || []).map((r) => r.name).join(", ");
        setOutFormError(
          `${data.error || err.message}${refs ? ` (Referenced by: ${refs})` : ""}`,
        );
      } else {
        setOutFormError(err instanceof Error ? err.message : "Failed to save outbound webhook");
      }
    } finally {
      setOutSaving(false);
    }
  };

  const testOutbound = async (id: string) => {
    setTestResults((prev) => ({ ...prev, [id]: { ok: false, rtt_ms: 0, testing: true } }));
    try {
      const res = await apiFetch<{ ok: boolean; rtt_ms: number; status_code?: number; message?: string }>(
        `/api/automation/webhooks/outbound/${id}/test`,
        { method: "POST" },
      );
      setTestResults((prev) => ({ ...prev, [id]: res }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [id]: { ok: false, rtt_ms: 0, message: err instanceof Error ? err.message : "Test failed" },
      }));
    }
  };

  const deleteOutbound = async (w: OutboundWebhookView) => {
    if (!window.confirm(`Delete outbound webhook "${w.name}" (${w.rule_id})?`)) return;
    setError("");
    try {
      await apiFetch(`/api/automation/webhooks/outbound/${w.id}`, { method: "DELETE" });
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { error?: string; used_by?: WebhookReference[] };
        const refs = (data.used_by || [])
          .map((r) => `${r.name} (${r.usage === "expression" ? "Expression" : "Action"})`)
          .join(", ");
        setError(`Cannot delete "${w.name}": referenced by ${refs || "active automation rules"}.`);
      } else {
        setError(err instanceof Error ? err.message : "Failed to delete outbound webhook");
      }
    }
  };

  // --- Inbound Webhook Handlers ---

  const openCreateInbound = () => {
    setInModalMode("create");
    setInTargetId("");
    setInName("");
    setInRuleId("");
    setInRuleIdTouched(false);
    setInEnabled(true);
    setInFormError("");
    setInModalOpen(true);
  };

  const openEditInbound = (w: InboundWebhookView) => {
    setInModalMode("edit");
    setInTargetId(w.id);
    setInName(w.name);
    setInRuleId(w.rule_id);
    setInRuleIdTouched(true);
    setInEnabled(w.enabled);
    setInFormError("");
    setInModalOpen(true);
  };

  const submitInbound = async (e: React.FormEvent) => {
    e.preventDefault();
    setInFormError("");
    const trimmedRuleID = inRuleId.trim();
    if (!isValidRuleID(trimmedRuleID)) {
      setInFormError(
        "rule_id must be 1–64 characters containing only lowercase letters, digits, and underscores without leading or trailing underscores.",
      );
      return;
    }
    setInSaving(true);
    try {
      const payload = {
        name: inName.trim(),
        rule_id: trimmedRuleID,
        enabled: inEnabled,
      };
      if (inModalMode === "edit") {
        await apiFetch(`/api/automation/webhooks/inbound/${inTargetId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
      } else {
        const created = await apiFetch<InboundCreateResponse>("/api/automation/webhooks/inbound", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        if (created.token) {
          setNotice(
            `Created inbound webhook "${created.name}". Its Bearer token stays masked by default — click Reveal to inspect or copy it.`,
          );
        }
      }
      setInModalOpen(false);
      await loadAll();
    } catch (err) {
      setInFormError(err instanceof Error ? err.message : "Failed to save inbound webhook");
    } finally {
      setInSaving(false);
    }
  };

  const toggleInboundEnabled = async (w: InboundWebhookView, enabled: boolean) => {
    setError("");
    try {
      await apiFetch(`/api/automation/webhooks/inbound/${w.id}`, {
        method: "PUT",
        body: JSON.stringify({ name: w.name, rule_id: w.rule_id, enabled }),
      });
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update inbound webhook");
    }
  };

  const toggleRevealToken = async (w: InboundWebhookView) => {
    if (revealedTokens[w.id]) {
      setRevealedTokens((prev) => {
        const next = { ...prev };
        delete next[w.id];
        return next;
      });
      return;
    }
    setTokenBusyId(w.id);
    setError("");
    try {
      const res = await apiFetch<{ token: string }>(`/api/automation/webhooks/inbound/${w.id}/token`);
      setRevealedTokens((prev) => ({ ...prev, [w.id]: res.token }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reveal Bearer token");
    } finally {
      setTokenBusyId("");
    }
  };

  const rotateInboundToken = async (w: InboundWebhookView) => {
    if (!window.confirm(`Rotate Bearer token for "${w.name}"? Existing callers using the old token will receive 401.`)) {
      return;
    }
    setTokenBusyId(w.id);
    setError("");
    try {
      await apiFetch<{ token: string }>(`/api/automation/webhooks/inbound/${w.id}/rotate`, {
        method: "POST",
      });
      setRevealedTokens((prev) => {
        const next = { ...prev };
        delete next[w.id];
        return next;
      });
      setNotice(
        `Rotated Bearer token for "${w.name}". Click Reveal to inspect or copy the new token and update external callers.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to rotate Bearer token");
    } finally {
      setTokenBusyId("");
    }
  };

  const deleteInbound = async (w: InboundWebhookView) => {
    if (!window.confirm(`Delete inbound webhook "${w.name}" (${w.rule_id})?`)) return;
    setError("");
    try {
      await apiFetch(`/api/automation/webhooks/inbound/${w.id}`, { method: "DELETE" });
      setRevealedTokens((prev) => {
        const next = { ...prev };
        delete next[w.id];
        return next;
      });
      await loadAll();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { used_by?: WebhookReference[] };
        const refs = (data.used_by || []).map((r) => r.name).join(", ");
        setError(`Cannot delete "${w.name}": bound as trigger by ${refs || "active automation rules"}.`);
      } else {
        setError(err instanceof Error ? err.message : "Failed to delete inbound webhook");
      }
    }
  };

  const hasExprRefs = outTargetRefs.some((r) => r.usage === "expression");

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Automation Webhooks</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Dedicated encrypted Outbound Webhooks (actions &amp; active HTTP probes) and Bearer-authenticated Inbound
            Webhook triggers.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={loadAll}>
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

      {notice && (
        <div className="flex items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-950/35 dark:text-emerald-200">
          <span>{notice}</span>
          <button
            type="button"
            className="cursor-pointer text-[11px] font-medium underline"
            onClick={() => setNotice("")}
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Outbound Webhooks Section */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <ArrowUpRight className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              Outbound Webhooks ({outbound.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Used both for Webhook actions and active HTTP probe conditions (
              <code className="font-mono">on_router_request_*</code> /{" "}
              <code className="font-mono">on_device_request_*</code>).
            </p>
          </div>
          <Button size="sm" onClick={openCreateOutbound}>
            <Plus className="h-3.5 w-3.5" />
            New Outbound Webhook
          </Button>
        </div>

        {loading && outbound.length === 0 ? (
          <p className="text-xs text-slate-500">Loading outbound webhooks...</p>
        ) : outbound.length === 0 ? (
          <Card>
            <CardContent className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No outbound webhooks configured yet. Create one to dispatch alerts or run active HTTP probes.
            </CardContent>
          </Card>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {outbound.map((w) => {
              const tr = testResults[w.id];
              return (
                <Card key={w.id} className="flex flex-col justify-between">
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <CardTitle className="truncate text-base">{w.name}</CardTitle>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono text-[11px]">
                            rule_id: {w.rule_id}
                          </Badge>
                          <Badge variant="secondary">{w.config.method || "POST"}</Badge>
                        </div>
                      </div>
                    </div>
                    <CardDescription className="pt-1 font-mono text-xs">
                      {w.secret_meta.url_preview || "—"}
                    </CardDescription>
                  </CardHeader>

                  <CardContent className="space-y-3">
                    <div className="flex flex-wrap gap-1.5">
                      {w.secret_meta.has_url && <Badge variant="success">Encrypted URL</Badge>}
                      {w.secret_meta.auth_type && w.secret_meta.auth_type !== "none" && (
                        <Badge variant="default">Auth: {formatAuthType(w.secret_meta.auth_type)}</Badge>
                      )}
                      {w.secret_meta.has_token && <Badge variant="secondary">Token</Badge>}
                      {(w.secret_meta.secret_header_keys || []).length > 0 && (
                        <Badge variant="secondary">
                          Secret Headers ({w.secret_meta.secret_header_keys?.length})
                        </Badge>
                      )}
                    </div>

                    {w.used_by && w.used_by.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="text-slate-500 dark:text-slate-400">Used by:</span>
                        {w.used_by.map((ref, idx) => (
                          <Badge
                            key={`${ref.id}-${ref.usage}-${idx}`}
                            variant={ref.usage === "expression" ? "warning" : "secondary"}
                          >
                            {ref.name} ({ref.usage === "expression" ? "Probe" : "Action"})
                          </Badge>
                        ))}
                      </div>
                    )}

                    {tr && (
                      <div
                        className={`rounded-md border px-3 py-1.5 text-xs ${
                          tr.testing
                            ? "border-slate-200 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800/50 dark:text-slate-300"
                            : tr.ok
                              ? "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-950/30 dark:text-emerald-300"
                              : "border-red-200 bg-red-50 text-red-700 dark:border-red-500/30 dark:bg-red-950/30 dark:text-red-300"
                        }`}
                      >
                        {tr.testing
                          ? "Testing webhook..."
                          : `${tr.ok ? "Success" : "Failed"} (${tr.rtt_ms} ms)${tr.status_code ? ` • HTTP ${tr.status_code}` : ""}${tr.message ? `: ${tr.message}` : ""}`}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <Button variant="secondary" size="sm" onClick={() => testOutbound(w.id)}>
                        <Play className="h-3 w-3" />
                        Test
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => openOutboundFromExisting(w, "duplicate")}>
                        <Copy className="h-3 w-3" />
                        Duplicate
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => openOutboundFromExisting(w, "edit")}>
                        Edit
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                        onClick={() => deleteOutbound(w)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )}
      </section>

      {/* Inbound Webhooks Section */}
      <section className="space-y-4 border-t border-slate-200/80 pt-6 dark:border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <ArrowDownLeft className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              Inbound Webhooks ({inbound.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              External Bearer-authenticated HTTP endpoints that trigger <code className="font-mono">Inbound Webhook</code>{" "}
              automation rules asynchronously (HTTP 202).
            </p>
          </div>
          <Button size="sm" variant="outline" onClick={openCreateInbound}>
            <Plus className="h-3.5 w-3.5" />
            New Inbound Webhook
          </Button>
        </div>

        {loading && inbound.length === 0 ? (
          <p className="text-xs text-slate-500">Loading inbound webhooks...</p>
        ) : inbound.length === 0 ? (
          <Card>
            <CardContent className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No inbound webhooks configured yet. Create one to trigger rules from Home Assistant, Uptime Kuma, or custom
              scripts.
            </CardContent>
          </Card>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {inbound.map((w) => {
              const fullURL = `${window.location.origin}${w.endpoint_path}`;
              const revealed = revealedTokens[w.id];
              const busy = tokenBusyId === w.id;
              return (
                <Card key={w.id} className="flex flex-col justify-between">
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <CardTitle className="truncate text-base">{w.name}</CardTitle>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono text-[11px]">
                            rule_id: {w.rule_id}
                          </Badge>
                          <Badge variant={w.enabled ? "success" : "secondary"}>
                            {w.enabled ? "Enabled" : "Disabled"}
                          </Badge>
                        </div>
                      </div>
                      <Switch
                        checked={w.enabled}
                        onCheckedChange={(v) => toggleInboundEnabled(w, v)}
                        aria-label={`Toggle inbound webhook ${w.name}`}
                      />
                    </div>
                  </CardHeader>

                  <CardContent className="space-y-3 text-xs">
                    {/* Endpoint URL */}
                    <div className="space-y-1">
                      <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Endpoint URL</div>
                      <div className="flex items-center gap-1.5">
                        <Input readOnly value={fullURL} className="h-8 font-mono text-[11px]" />
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => copyText(`url-${w.id}`, fullURL)}
                        >
                          {copiedKey === `url-${w.id}` ? (
                            <Check className="h-3.5 w-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedKey === `url-${w.id}` ? "Copied" : "Copy"}
                        </Button>
                      </div>
                    </div>

                    {/* Bearer Token */}
                    <div className="space-y-1">
                      <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        Authorization Bearer Token
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Input
                          readOnly
                          value={revealed || "••••••••••••••••••••••••••••••••"}
                          className="h-8 min-w-[160px] flex-1 font-mono text-[11px]"
                          aria-label={`Bearer token for ${w.name}`}
                        />
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          disabled={busy}
                          onClick={() => toggleRevealToken(w)}
                        >
                          {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                          {revealed ? "Hide" : "Reveal"}
                        </Button>
                        {revealed && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => copyText(`tok-${w.id}`, revealed)}
                          >
                            {copiedKey === `tok-${w.id}` ? (
                              <Check className="h-3.5 w-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                            {copiedKey === `tok-${w.id}` ? "Copied" : "Copy"}
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={busy}
                          onClick={() => rotateInboundToken(w)}
                        >
                          <RotateCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                          Rotate
                        </Button>
                      </div>
                    </div>

                    {w.last_triggered_at && (
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        Last triggered: <span className="font-mono">{new Date(w.last_triggered_at).toLocaleString()}</span>
                      </div>
                    )}

                    {w.used_by && w.used_by.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-slate-500 dark:text-slate-400">Bound rules:</span>
                        {w.used_by.map((ref) => (
                          <Badge key={ref.id} variant="warning">
                            {ref.name}
                          </Badge>
                        ))}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <Button variant="outline" size="sm" onClick={() => openEditInbound(w)}>
                        Edit
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                        onClick={() => deleteInbound(w)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        )}
      </section>

      {/* Outbound Webhook Create/Edit/Duplicate Dialog */}
      <Dialog
        open={outModalOpen}
        onOpenChange={setOutModalOpen}
        title={
          outModalMode === "duplicate"
            ? "Duplicate Outbound Webhook"
            : outModalMode === "edit"
              ? "Edit Outbound Webhook"
              : "New Outbound Webhook"
        }
        description={
          outModalMode === "duplicate"
            ? "Unmodified secrets stay encrypted and are copied server-side. Choose a unique rule_id for the duplicate."
            : "Webhook URLs, auth tokens, and secret headers are write-only and encrypted at rest with AES-256-GCM."
        }
        maxWidthClass="max-w-2xl"
      >
        <form onSubmit={submitOutbound} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Name</label>
              <Input
                value={outName}
                onChange={(e) => {
                  const val = e.target.value;
                  setOutName(val);
                  if (outModalMode === "create" && !outRuleIdTouched) {
                    setOutRuleId(slugifyRuleID(val));
                  }
                }}
                required
                placeholder="e.g. WAN Health Check"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Rule ID</label>
              <Input
                value={outRuleId}
                onChange={(e) => {
                  setOutRuleIdTouched(true);
                  setOutRuleId(e.target.value.toLowerCase());
                }}
                required
                placeholder="e.g. wan_check"
                className="font-mono text-xs"
              />
              <p
                className={`mt-1 text-[11px] ${
                  outRuleId.length === 0
                    ? "text-slate-500 dark:text-slate-400"
                    : isValidRuleID(outRuleId)
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-red-600 dark:text-red-400"
                }`}
              >
                {outRuleId.length === 0
                  ? "1–64 chars: a-z, 0-9, _ (no leading/trailing _)"
                  : isValidRuleID(outRuleId)
                    ? `Valid identifier · probe as on_router_request_status.${outRuleId}`
                    : "Must be 1–64 chars matching ^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$"}
              </p>
              {outModalMode === "edit" && hasExprRefs && (
                <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-300">
                  Referenced in rule probe expressions — renaming rule_id will be rejected (409 Conflict) until updated.
                </p>
              )}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Method</label>
              <Select value={outMethod} onChange={(e) => setOutMethod(e.target.value)}>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="GET">GET</option>
              </Select>
            </div>
            <div className="col-span-2">
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Auth Type</label>
              <Select value={outAuthType} onChange={(e) => setOutAuthType(e.target.value)}>
                <option value="none">None (URL-embedded or open)</option>
                <option value="bearer">Bearer Token</option>
                <option value="basic">Basic Auth</option>
                <option value="header">Raw Authorization Header</option>
              </Select>
            </div>
          </div>

          <SecretFieldEditor
            label={`Webhook URL (Encrypted)${outURLPreview ? ` — Current: ${outURLPreview}` : ""}`}
            state={outURL}
            onChange={setOutURL}
            allowClear={false}
            placeholder="https://hooks.example.com/notify"
          />

          {outAuthType !== "basic" && (
            <SecretFieldEditor
              label={
                outAuthType === "none"
                  ? "URL Secret Token (Optional, for {{secret.token}})"
                  : "Auth Token / Secret"
              }
              state={outToken}
              onChange={setOutToken}
              isPassword
            />
          )}

          {outAuthType === "basic" && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Basic User</label>
                <Input value={outBasicUser} onChange={(e) => setOutBasicUser(e.target.value)} />
              </div>
              <SecretFieldEditor
                label="Basic Password"
                state={outBasicPass}
                onChange={setOutBasicPass}
                isPassword
              />
            </div>
          )}

          <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Encrypted Secret Headers (Write-Only)
              </label>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  setOutSecretHeaders([...outSecretHeaders, { key: "", mode: "replace", value: "", present: false }])
                }
              >
                <Plus className="h-3 w-3" />
                Add Secret Header
              </Button>
            </div>
            {outSecretHeaders.length === 0 ? (
              <p className="text-xs text-slate-500">No encrypted headers configured (e.g. X-API-Key).</p>
            ) : (
              <div className="space-y-2">
                {outSecretHeaders.map((sh, idx) => (
                  <div
                    key={idx}
                    className="space-y-1.5 rounded border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-slate-900/60"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <Input
                        value={sh.key}
                        readOnly={sh.present}
                        onChange={(e) => {
                          const next = [...outSecretHeaders];
                          next[idx] = { ...sh, key: e.target.value };
                          setOutSecretHeaders(next);
                        }}
                        placeholder="Header Name (e.g. X-API-Key)"
                        className="h-8 flex-1 font-mono text-xs"
                      />
                      {sh.present ? (
                        <div className="flex items-center gap-1 text-[11px]">
                          {(["inherit", "replace", "clear"] as SecretMode[]).map((m) => (
                            <button
                              key={m}
                              type="button"
                              onClick={() => {
                                const next = [...outSecretHeaders];
                                next[idx] = { ...sh, mode: m };
                                setOutSecretHeaders(next);
                              }}
                              className={`cursor-pointer rounded px-2 py-0.5 transition-colors ${
                                sh.mode === m
                                  ? "bg-blue-600 text-white"
                                  : "bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                              }`}
                            >
                              {m === "inherit" ? "Keep" : m === "replace" ? "Replace" : "Clear"}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <Button
                          type="button"
                          size="icon"
                          variant="ghost"
                          onClick={() => setOutSecretHeaders(outSecretHeaders.filter((_, i) => i !== idx))}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                        </Button>
                      )}
                    </div>
                    {sh.mode === "replace" ? (
                      <Input
                        type="password"
                        value={sh.value}
                        onChange={(e) => {
                          const next = [...outSecretHeaders];
                          next[idx] = { ...sh, value: e.target.value };
                          setOutSecretHeaders(next);
                        }}
                        placeholder={sh.present ? "Enter replacement header value..." : "Enter secret header value..."}
                        className="h-8 text-xs"
                      />
                    ) : (
                      <p className="text-[11px] text-slate-500">
                        {sh.mode === "inherit"
                          ? "Existing encrypted header value preserved server-side."
                          : "Secret header will be removed on save."}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">
              Non-Secret Headers (Key: Value per line)
            </label>
            <Textarea
              value={outHeadersText}
              onChange={(e) => setOutHeadersText(e.target.value)}
              rows={2}
              placeholder="X-Source: mudi7"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">
              Body Template (Optional JSON — empty sends context JSON for actions or empty body for probes)
            </label>
            <Textarea
              value={outBodyTemplate}
              onChange={(e) => setOutBodyTemplate(e.target.value)}
              rows={3}
              placeholder={'{"text":"[SIM {{cellular.active_slot}}] {{sms.body}}"}'}
            />
          </div>

          {outFormError && <p className="text-xs text-red-600 dark:text-red-400">{outFormError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setOutModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={outSaving}>
              {outSaving
                ? "Saving..."
                : outModalMode === "duplicate"
                  ? "Create Duplicate"
                  : "Save Outbound Webhook"}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Inbound Webhook Create/Edit Dialog */}
      <Dialog
        open={inModalOpen}
        onOpenChange={setInModalOpen}
        title={inModalMode === "edit" ? "Edit Inbound Webhook" : "New Inbound Webhook"}
        description="Generates an encrypted 32-byte Bearer token authenticated independently of dashboard UI sessions."
      >
        <form onSubmit={submitInbound} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Name</label>
            <Input
              value={inName}
              onChange={(e) => {
                const val = e.target.value;
                setInName(val);
                if (inModalMode === "create" && !inRuleIdTouched) {
                  setInRuleId(slugifyRuleID(val));
                }
              }}
              required
              placeholder="e.g. Home Assistant Trigger"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Rule ID (Endpoint Path)</label>
            <Input
              value={inRuleId}
              onChange={(e) => {
                setInRuleIdTouched(true);
                setInRuleId(e.target.value.toLowerCase());
              }}
              required
              placeholder="e.g. home_assistant"
              className="font-mono text-xs"
            />
            <p
              className={`mt-1 text-[11px] ${
                inRuleId.length === 0
                  ? "text-slate-500 dark:text-slate-400"
                  : isValidRuleID(inRuleId)
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-red-600 dark:text-red-400"
              }`}
            >
              {inRuleId.length === 0
                ? "1–64 chars: a-z, 0-9, _ (no leading/trailing _)"
                : isValidRuleID(inRuleId)
                  ? `Endpoint: /api/webhooks/inbound/${inRuleId}`
                  : "Must be 1–64 chars matching ^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$"}
            </p>
            {inModalMode === "edit" && (
              <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-300">
                Renaming rule_id changes the external HTTP endpoint path. Bound automation rules stay linked, but
                external callers must be updated to call the new URL.
              </p>
            )}
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5 dark:border-slate-800 dark:bg-slate-950/60">
            <div>
              <div className="text-xs font-medium text-slate-800 dark:text-slate-200">Enabled</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                Disabled inbound webhooks reject authenticated calls with HTTP 403.
              </div>
            </div>
            <Switch checked={inEnabled} onCheckedChange={setInEnabled} aria-label="Enable inbound webhook" />
          </div>

          {inFormError && <p className="text-xs text-red-600 dark:text-red-400">{inFormError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setInModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={inSaving}>
              {inSaving ? "Saving..." : inModalMode === "edit" ? "Save Changes" : "Create Inbound Webhook"}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
