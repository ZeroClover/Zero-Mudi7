import { useCallback, useEffect, useState } from "react";
import { Copy, KeyRound, Play, Plus, RefreshCw, ShieldAlert, Trash2, Webhook } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { formatAuthType, formatCredentialType } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";

export interface CredentialView {
  id: string;
  name: string;
  type: "ssh" | "webhook";
  config: {
    host?: string;
    port?: number;
    username?: string;
    shell?: string;
    known_host_key?: string;
    method?: string;
    headers?: Record<string, string>;
    body_template?: string;
  };
  secret_meta: {
    has_password?: boolean;
    has_private_key?: boolean;
    has_passphrase?: boolean;
    public_key_fingerprint?: string;
    known_host_key_fingerprint?: string;
    has_url?: boolean;
    url_preview?: string;
    auth_type?: string;
    has_token?: boolean;
    basic_user?: string;
    has_basic_pass?: boolean;
    secret_header_keys?: string[];
  };
  used_by: { kind: string; id: string; name: string }[];
  created_at: string;
  updated_at: string;
}

type SecretMode = "inherit" | "replace" | "clear";

interface SecretFieldState {
  mode: SecretMode;
  value: string;
  present: boolean;
}

export function CredentialsPage() {
  const [items, setItems] = useState<CredentialView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; rtt_ms: number; status_code?: number; message?: string; testing?: boolean }>>({});

  interface SecretHeaderDraft {
  key: string;
  mode: SecretMode;
  value: string;
  present: boolean;
}
  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState<"create" | "edit" | "duplicate">("create");
  const [targetId, setTargetId] = useState<string>("");
  const [credType, setCredType] = useState<"ssh" | "webhook">("ssh");
  const [name, setName] = useState("");

  // SSH fields
  const [host, setHost] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [shell, setShell] = useState("sh");
  const [knownHostKey, setKnownHostKey] = useState("");
  const [knownHostFP, setKnownHostFP] = useState("");
  const [resetHostKey, setResetHostKey] = useState(false);
  const [sshPass, setSshPass] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [sshKey, setSshKey] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [sshPassphrase, setSshPassphrase] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });

  // Webhook fields
  const [whMethod, setWhMethod] = useState("POST");
  const [whBodyTemplate, setWhBodyTemplate] = useState("");
  const [whHeadersText, setWhHeadersText] = useState("");
  const [whURL, setWhURL] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [whURLPreview, setWhURLPreview] = useState("");
  const [whAuthType, setWhAuthType] = useState("none");
  const [whToken, setWhToken] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [whBasicUser, setWhBasicUser] = useState("");
  const [whBasicPass, setWhBasicPass] = useState<SecretFieldState>({ mode: "replace", value: "", present: false });
  const [whSecretHeaders, setWhSecretHeaders] = useState<SecretHeaderDraft[]>([]);

  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ credentials: CredentialView[] }>("/api/credentials");
      setItems(res.credentials || []);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load credentials");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const openCreate = (type: "ssh" | "webhook") => {
    setModalMode("create");
    setTargetId("");
    setCredType(type);
    setName("");
    setHost("");
    setPort("22");
    setUsername("root");
    setShell("sh");
    setKnownHostKey("");
    setKnownHostFP("");
    setResetHostKey(false);
    setSshPass({ mode: "replace", value: "", present: false });
    setSshKey({ mode: "replace", value: "", present: false });
    setSshPassphrase({ mode: "replace", value: "", present: false });
    setWhMethod("POST");
    setWhBodyTemplate("");
    setWhHeadersText("");
    setWhURL({ mode: "replace", value: "", present: false });
    setWhURLPreview("");
    setWhAuthType("none");
    setWhToken({ mode: "replace", value: "", present: false });
    setWhBasicUser("");
    setWhBasicPass({ mode: "replace", value: "", present: false });
    setWhSecretHeaders([]);
    setFormError("");
    setModalOpen(true);
  };

  const openFromExisting = (c: CredentialView, mode: "edit" | "duplicate") => {
    setModalMode(mode);
    setTargetId(c.id);
    setCredType(c.type);
    setName(mode === "duplicate" ? `${c.name} (Copy)` : c.name);
    setHost(c.config.host || "");
    setPort(String(c.config.port || 22));
    setUsername(c.config.username || "root");
    setShell(c.config.shell || "sh");
    // Leave knownHostKey empty in Edit so changing host/port automatically clears the backend pin unless overridden.
    setKnownHostKey("");
    setKnownHostFP(mode === "edit" ? c.secret_meta.known_host_key_fingerprint || "" : "");
    setResetHostKey(false);
    setSshPass({ mode: c.secret_meta.has_password ? "inherit" : "replace", value: "", present: !!c.secret_meta.has_password });
    setSshKey({ mode: c.secret_meta.has_private_key ? "inherit" : "replace", value: "", present: !!c.secret_meta.has_private_key });
    setSshPassphrase({ mode: c.secret_meta.has_passphrase ? "inherit" : "replace", value: "", present: !!c.secret_meta.has_passphrase });

    setWhMethod(c.config.method || "POST");
    setWhBodyTemplate(c.config.body_template || "");
    setWhHeadersText(
      Object.entries(c.config.headers || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join("\n"),
    );
    setWhURL({ mode: "inherit", value: "", present: !!c.secret_meta.has_url });
    setWhURLPreview(c.secret_meta.url_preview || "");
    setWhAuthType(c.secret_meta.auth_type || "none");
    setWhToken({ mode: c.secret_meta.has_token ? "inherit" : "replace", value: "", present: !!c.secret_meta.has_token });
    setWhBasicUser(c.secret_meta.basic_user || "");
    setWhBasicPass({ mode: c.secret_meta.has_basic_pass ? "inherit" : "replace", value: "", present: !!c.secret_meta.has_basic_pass });
    setWhSecretHeaders(
      (c.secret_meta.secret_header_keys || []).map((k) => ({
        key: k,
        mode: "inherit",
        value: "",
        present: true,
      })),
    );
    setFormError("");
    setModalOpen(true);
  };

  const toSecretPayload = (f: SecretFieldState) => {
    if (!f.present && f.mode === "replace" && f.value.trim() === "") {
      return { mode: "clear", value: "" };
    }
    return { mode: f.mode, value: f.value };
  };

  const submitForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        name,
        type: credType,
      };
      if (modalMode === "duplicate") {
        payload.source_credential_id = targetId;
      }

      if (credType === "ssh") {
        payload.ssh_config = {
          host,
          port: Number(port) || 22,
          username: username || "root",
          shell: shell || "sh",
          known_host_key: knownHostKey.trim() || undefined,
        };
        payload.reset_host_key = resetHostKey;
        payload.ssh_secrets = {
          password: toSecretPayload(sshPass),
          private_key: toSecretPayload(sshKey),
          passphrase: toSecretPayload(sshPassphrase),
        };
      } else {
        const headers: Record<string, string> = {};
        for (const line of whHeadersText.split("\n")) {
          const idx = line.indexOf(":");
          if (idx > 0) {
            headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
          }
        }
        const secretHeaders: Record<string, { mode: SecretMode; value: string }> = {};
        for (const sh of whSecretHeaders) {
          const k = sh.key.trim();
          if (!k) continue;
          if (!sh.present && sh.mode === "replace" && sh.value === "") continue;
          secretHeaders[k] = { mode: sh.mode, value: sh.value };
        }
        payload.webhook_config = {
          method: whMethod,
          headers,
          body_template: whBodyTemplate,
        };
        payload.webhook_secrets = {
          url: toSecretPayload(whURL),
          auth_type: whAuthType,
          token: toSecretPayload(whToken),
          basic_user: whBasicUser,
          basic_pass: toSecretPayload(whBasicPass),
          secret_headers: secretHeaders,
        };
      }

      if (modalMode === "edit") {
        await apiFetch(`/api/credentials/${targetId}`, { method: "PUT", body: JSON.stringify(payload) });
      } else {
        await apiFetch("/api/credentials", { method: "POST", body: JSON.stringify(payload) });
      }
      setModalOpen(false);
      await load();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to save credential");
    } finally {
      setSaving(false);
    }
  };

  const runTest = async (id: string) => {
    setTestResults((prev) => ({ ...prev, [id]: { ok: false, rtt_ms: 0, testing: true } }));
    try {
      const res = await apiFetch<{ ok: boolean; rtt_ms: number; status_code?: number; message?: string }>(`/api/credentials/${id}/test`, {
        method: "POST",
      });
      setTestResults((prev) => ({ ...prev, [id]: res }));
      await load();
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [id]: { ok: false, rtt_ms: 0, message: err instanceof Error ? err.message : "Test failed" },
      }));
    }
  };

  const handleResetHostKey = async (id: string) => {
    try {
      await apiFetch(`/api/credentials/${id}/reset-host-key`, { method: "POST" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reset failed");
    }
  };

  const handleDelete = async (c: CredentialView) => {
    if (!window.confirm(`Delete credential "${c.name}"?`)) return;
    try {
      await apiFetch(`/api/credentials/${c.id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { used_by?: { name: string }[] };
        const refs = (data.used_by || []).map((r) => r.name).join(", ");
        setError(`Cannot delete "${c.name}": currently referenced by ${refs || "active consumers"}.`);
      } else {
        setError(err instanceof Error ? err.message : "Delete failed");
      }
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Credential Vault</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            AES-256-GCM encrypted write-only SSH and Webhook credentials with server-side duplication.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={load}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button size="sm" onClick={() => openCreate("ssh")}>
            <Plus className="h-3.5 w-3.5" />
            New SSH
          </Button>
          <Button size="sm" variant="outline" onClick={() => openCreate("webhook")}>
            <Plus className="h-3.5 w-3.5" />
            New Webhook
          </Button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/40 dark:text-red-300">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading credentials...</p>
      ) : items.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No credentials yet. Create an SSH credential for your Mudi 7 router or a Webhook channel.
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {items.map((c) => {
            const tr = testResults[c.id];
            return (
              <Card key={c.id} className="flex flex-col justify-between">
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {c.type === "ssh" ? (
                        <KeyRound className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                      ) : (
                        <Webhook className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                      )}
                      <CardTitle className="text-base">{c.name}</CardTitle>
                    </div>
                    <Badge variant="outline">
                      {formatCredentialType(c.type)}
                    </Badge>
                  </div>
                  <CardDescription className="font-mono text-xs">
                    {c.type === "ssh"
                      ? `${c.config.username}@${c.config.host}:${c.config.port} (${c.config.shell})`
                      : `${c.config.method || "POST"} ${c.secret_meta.url_preview || "—"}`}
                  </CardDescription>
                </CardHeader>

                <CardContent className="space-y-3">
                  <div className="flex flex-wrap gap-1.5">
                    {c.type === "ssh" ? (
                      <>
                        {c.secret_meta.has_private_key && <Badge variant="success">Private Key</Badge>}
                        {c.secret_meta.has_password && <Badge variant="default">Password</Badge>}
                        {c.secret_meta.has_passphrase && <Badge variant="secondary">Passphrase</Badge>}
                        {c.secret_meta.known_host_key_fingerprint ? (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            Host: {c.secret_meta.known_host_key_fingerprint.slice(0, 18)}…
                          </Badge>
                        ) : (
                          <Badge variant="secondary">TOFU Unpinned</Badge>
                        )}
                      </>
                    ) : (
                      <>
                        {c.secret_meta.has_url && <Badge variant="success">Encrypted URL</Badge>}
                        {c.secret_meta.auth_type && c.secret_meta.auth_type !== "none" && (
                          <Badge variant="default">Auth: {formatAuthType(c.secret_meta.auth_type)}</Badge>
                        )}
                        {c.secret_meta.has_token && <Badge variant="secondary">Token</Badge>}
                        {(c.secret_meta.secret_header_keys || []).length > 0 && (
                          <Badge variant="secondary">
                            Secret Headers ({c.secret_meta.secret_header_keys?.length})
                          </Badge>
                        )}
                      </>
                    )}
                  </div>

                  {c.type === "ssh" && c.secret_meta.public_key_fingerprint && (
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      Key FP: {c.secret_meta.public_key_fingerprint}
                    </div>
                  )}

                  {c.used_by.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <span className="text-slate-500 dark:text-slate-400">Used by:</span>
                      {c.used_by.map((ref) => (
                        <Badge key={`${ref.kind}-${ref.id}`} variant="warning">
                          {ref.name}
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
                        ? "Testing connectivity..."
                        : `${tr.ok ? "Success" : "Failed"} (${tr.rtt_ms} ms)${tr.message ? `: ${tr.message}` : ""}`}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button variant="secondary" size="sm" onClick={() => runTest(c.id)}>
                      <Play className="h-3 w-3" />
                      Test
                    </Button>
                    <Button variant="outline" size="sm" onClick={() => openFromExisting(c, "duplicate")}>
                      <Copy className="h-3 w-3" />
                      Duplicate
                    </Button>
                    <Button variant="outline" size="sm" onClick={() => openFromExisting(c, "edit")}>
                      Edit
                    </Button>
                    {c.type === "ssh" && c.secret_meta.known_host_key_fingerprint && (
                      <Button variant="ghost" size="sm" onClick={() => handleResetHostKey(c.id)}>
                        Reset Host Key
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                      onClick={() => handleDelete(c)}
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

      <Dialog
        open={modalOpen}
        onOpenChange={setModalOpen}
        title={
          modalMode === "duplicate"
            ? `Duplicate ${formatCredentialType(credType)} Credential`
            : modalMode === "edit"
              ? `Edit ${formatCredentialType(credType)} Credential`
              : `New ${formatCredentialType(credType)} Credential`
        }
        description={
          modalMode === "duplicate"
            ? "Unmodified secrets stay encrypted and are copied server-side. Host/port changes clear inherited SSH host keys."
            : "Secrets are write-only and encrypted at rest with AES-256-GCM."
        }
      >
        <form onSubmit={submitForm} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Name</label>
            <Input value={name} onChange={(e) => setName(e.target.value)} required placeholder="e.g. Mudi 7 - LAN" />
          </div>

          {credType === "ssh" ? (
            <>
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Host</label>
                  <Input value={host} onChange={(e) => setHost(e.target.value)} required placeholder="192.168.8.1" />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Port</label>
                  <Input type="number" value={port} onChange={(e) => setPort(e.target.value)} />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Username</label>
                  <Input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="root" />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Shell</label>
                  <Select value={shell} onChange={(e) => setShell(e.target.value)}>
                    <option value="sh">sh (Router Default)</option>
                    <option value="bash">bash</option>
                    <option value="zsh">zsh (External SSH)</option>
                    <option value="fish">fish (External SSH)</option>
                  </Select>
                </div>
              </div>

              <SecretFieldEditor label="SSH Password" state={sshPass} onChange={setSshPass} multiline={false} isPassword />
              <SecretFieldEditor label="Private Key (PEM/OpenSSH)" state={sshKey} onChange={setSshKey} multiline />
              <SecretFieldEditor label="Key Passphrase (Optional)" state={sshPassphrase} onChange={setSshPassphrase} multiline={false} isPassword />

              <div>
                <div className="mb-1 flex items-center justify-between text-xs text-slate-700 dark:text-slate-300">
                  <span>Pinned Host Public Key (Optional TOFU override)</span>
                  {knownHostFP && <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">{knownHostFP}</span>}
                </div>
                <Input
                  value={knownHostKey}
                  onChange={(e) => setKnownHostKey(e.target.value)}
                  placeholder="ssh-ed25519 AAAA... (leave empty for TOFU)"
                />
                {modalMode === "edit" && knownHostFP && (
                  <label className="mt-1.5 flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                    <input type="checkbox" checked={resetHostKey} onChange={(e) => setResetHostKey(e.target.checked)} />
                    Reset pinned host key on save
                  </label>
                )}
              </div>
            </>
          ) : (
            <>
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Method</label>
                  <Select value={whMethod} onChange={(e) => setWhMethod(e.target.value)}>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="GET">GET</option>
                  </Select>
                </div>
                <div className="col-span-2">
                  <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Auth Type</label>
                  <Select value={whAuthType} onChange={(e) => setWhAuthType(e.target.value)}>
                    <option value="none">None (URL-embedded or open)</option>
                    <option value="bearer">Bearer Token</option>
                    <option value="basic">Basic Auth</option>
                    <option value="header">Raw Authorization Header</option>
                  </Select>
                </div>
              </div>

              <SecretFieldEditor
                label={`Webhook URL (Encrypted)${whURLPreview ? ` — Current: ${whURLPreview}` : ""}`}
                state={whURL}
                onChange={setWhURL}
                multiline={false}
                placeholder="https://hooks.example.com/notify"
              />

              {whAuthType !== "basic" && (
                <SecretFieldEditor
                  label={whAuthType === "none" ? "URL Secret Token (Optional, for {{secret.token}})" : "Auth Token / Secret"}
                  state={whToken}
                  onChange={setWhToken}
                  multiline={false}
                  isPassword
                />
              )}

              {whAuthType === "basic" && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Basic User</label>
                    <Input value={whBasicUser} onChange={(e) => setWhBasicUser(e.target.value)} />
                  </div>
                  <SecretFieldEditor label="Basic Password" state={whBasicPass} onChange={setWhBasicPass} multiline={false} isPassword />
                </div>
              )}

              <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <div className="flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-700 dark:text-slate-300">Encrypted Secret Headers (Write-Only)</label>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      setWhSecretHeaders([...whSecretHeaders, { key: "", mode: "replace", value: "", present: false }])
                    }
                  >
                    <Plus className="h-3 w-3" />
                    Add Secret Header
                  </Button>
                </div>
                {whSecretHeaders.length === 0 ? (
                  <p className="text-xs text-slate-500">No encrypted headers configured (e.g. X-API-Key, Authorization).</p>
                ) : (
                  <div className="space-y-2">
                    {whSecretHeaders.map((sh, idx) => (
                      <div key={idx} className="space-y-1.5 rounded border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-slate-900/60">
                        <div className="flex flex-wrap items-center gap-2">
                          <Input
                            value={sh.key}
                            readOnly={sh.present}
                            onChange={(e) => {
                              const next = [...whSecretHeaders];
                              next[idx] = { ...sh, key: e.target.value };
                              setWhSecretHeaders(next);
                            }}
                            placeholder="Header Name (e.g. X-API-Key)"
                            className="h-8 flex-1 text-xs font-mono"
                          />
                          {sh.present && (
                            <div className="flex items-center gap-1 text-[11px]">
                              {(["inherit", "replace", "clear"] as SecretMode[]).map((m) => (
                                <button
                                  key={m}
                                  type="button"
                                  onClick={() => {
                                    const next = [...whSecretHeaders];
                                    next[idx] = { ...sh, mode: m };
                                    setWhSecretHeaders(next);
                                  }}
                                  className={`rounded px-2 py-0.5 transition-colors ${
                                    sh.mode === m
                                      ? "bg-blue-600 text-white"
                                      : "bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                                  }`}
                                >
                                  {m === "inherit" ? "Keep" : m === "replace" ? "Replace" : "Clear"}
                                </button>
                              ))}
                            </div>
                          )}
                          {!sh.present && (
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              onClick={() => setWhSecretHeaders(whSecretHeaders.filter((_, i) => i !== idx))}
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
                              const next = [...whSecretHeaders];
                              next[idx] = { ...sh, value: e.target.value };
                              setWhSecretHeaders(next);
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
                <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Non-Secret Headers (Key: Value per line)</label>
                <Textarea value={whHeadersText} onChange={(e) => setWhHeadersText(e.target.value)} rows={2} placeholder="X-Source: mudi7" />
              </div>

              <div>
                <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Body Template (Optional JSON)</label>
                <Textarea
                  value={whBodyTemplate}
                  onChange={(e) => setWhBodyTemplate(e.target.value)}
                  rows={3}
                  placeholder={'{"text":"[SIM {{sms.slot}}] {{sms.sender}}: {{sms.body}}"}'}
                />
              </div>
            </>
          )}

          {formError && <p className="text-xs text-red-600 dark:text-red-400">{formError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "Saving..." : modalMode === "duplicate" ? "Create Duplicate" : "Save Credential"}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}

function SecretFieldEditor({
  label,
  state,
  onChange,
  multiline,
  isPassword,
  placeholder,
}: {
  label: string;
  state: SecretFieldState;
  onChange: (next: SecretFieldState) => void;
  multiline?: boolean;
  isPassword?: boolean;
  placeholder?: string;
}) {
  return (
    <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="text-xs font-medium text-slate-700 dark:text-slate-300">{label}</label>
        {!state.present ? (
          <span className="text-[11px] text-slate-500">Not Set</span>
        ) : (
          <div className="flex items-center gap-1 text-[11px]">
            {(["inherit", "replace", "clear"] as SecretMode[]).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => onChange({ ...state, mode: m })}
                className={`rounded px-2 py-0.5 transition-colors ${
                  state.mode === m
                    ? "bg-blue-600 text-white"
                    : "bg-slate-200/80 text-slate-600 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                }`}
              >
                {m === "inherit" ? "Keep Existing" : m === "replace" ? "Replace" : "Clear"}
              </button>
            ))}
          </div>
        )}
      </div>
      {state.mode === "replace" ? (
        multiline ? (
          <Textarea
            value={state.value}
            onChange={(e) => onChange({ ...state, value: e.target.value })}
            rows={3}
            placeholder={placeholder || "Paste private key..."}
            className="font-mono text-xs"
          />
        ) : (
          <Input
            type={isPassword ? "password" : "text"}
            value={state.value}
            onChange={(e) => onChange({ ...state, value: e.target.value })}
            placeholder={placeholder || "Enter secret value..."}
          />
        )
      ) : (
        <p className="text-xs text-slate-500">
          {state.mode === "inherit"
            ? "Existing encrypted value will be preserved server-side."
            : "Field will be cleared on save."}
        </p>
      )}
    </div>
  );
}
