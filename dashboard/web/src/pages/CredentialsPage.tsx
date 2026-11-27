import { useCallback, useEffect, useState } from "react";
import { Copy, KeyRound, Play, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { formatCredentialType } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select } from "@/components/ui/input";
import {
  SecretFieldEditor,
  toSecretPayload,
  type SecretFieldState,
} from "@/components/SecretFieldEditor";

export interface CredentialView {
  id: string;
  name: string;
  type: "ssh";
  config: {
    host?: string;
    port?: number;
    username?: string;
    shell?: string;
    known_host_key?: string;
  };
  secret_meta: {
    has_password?: boolean;
    has_private_key?: boolean;
    has_passphrase?: boolean;
    public_key_fingerprint?: string;
    known_host_key_fingerprint?: string;
  };
  used_by: { kind: string; id: string; name: string }[];
  created_at: string;
  updated_at: string;
}

export function CredentialsPage() {
  const [items, setItems] = useState<CredentialView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [testResults, setTestResults] = useState<
    Record<string, { ok: boolean; rtt_ms: number; message?: string; testing?: boolean }>
  >({});

  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState<"create" | "edit" | "duplicate">("create");
  const [targetId, setTargetId] = useState<string>("");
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

  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ credentials: CredentialView[] }>("/api/credentials");
      setItems((res.credentials || []).filter((c) => c.type === "ssh"));
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SSH credentials");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const openCreate = () => {
    setModalMode("create");
    setTargetId("");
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
    setFormError("");
    setModalOpen(true);
  };

  const openFromExisting = (c: CredentialView, mode: "edit" | "duplicate") => {
    setModalMode(mode);
    setTargetId(c.id);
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
    setFormError("");
    setModalOpen(true);
  };

  const submitForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        name,
        type: "ssh",
        ssh_config: {
          host,
          port: Number(port) || 22,
          username: username || "root",
          shell: shell || "sh",
          known_host_key: knownHostKey.trim() || undefined,
        },
        reset_host_key: resetHostKey,
        ssh_secrets: {
          password: toSecretPayload(sshPass),
          private_key: toSecretPayload(sshKey),
          passphrase: toSecretPayload(sshPassphrase),
        },
      };
      if (modalMode === "duplicate") {
        payload.source_credential_id = targetId;
      }

      if (modalMode === "edit") {
        await apiFetch(`/api/credentials/${targetId}`, { method: "PUT", body: JSON.stringify(payload) });
      } else {
        await apiFetch("/api/credentials", { method: "POST", body: JSON.stringify(payload) });
      }
      setModalOpen(false);
      await load();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to save SSH credential");
    } finally {
      setSaving(false);
    }
  };

  const runTest = async (id: string) => {
    setTestResults((prev) => ({ ...prev, [id]: { ok: false, rtt_ms: 0, testing: true } }));
    try {
      const res = await apiFetch<{ ok: boolean; rtt_ms: number; message?: string }>(`/api/credentials/${id}/test`, {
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
    if (!window.confirm(`Delete SSH credential "${c.name}"?`)) return;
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
          <h1 className="text-xl font-semibold">SSH Credential Vault</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            AES-256-GCM encrypted write-only SSH credentials for router multi-path connections and external shell actions.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={load}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button size="sm" onClick={openCreate}>
            <Plus className="h-3.5 w-3.5" />
            New SSH Credential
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
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading SSH credentials...</p>
      ) : items.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
            No SSH credentials yet. Create an SSH credential for your Mudi 7 router or an external SSH host.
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
                      <KeyRound className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                      <CardTitle className="text-base">{c.name}</CardTitle>
                    </div>
                    <Badge variant="outline">{formatCredentialType(c.type)}</Badge>
                  </div>
                  <CardDescription className="font-mono text-xs">
                    {`${c.config.username}@${c.config.host}:${c.config.port} (${c.config.shell})`}
                  </CardDescription>
                </CardHeader>

                <CardContent className="space-y-3">
                  <div className="flex flex-wrap gap-1.5">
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
                  </div>

                  {c.secret_meta.public_key_fingerprint && (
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
                    {c.secret_meta.known_host_key_fingerprint && (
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
            ? "Duplicate SSH Credential"
            : modalMode === "edit"
              ? "Edit SSH Credential"
              : "New SSH Credential"
        }
        description={
          modalMode === "duplicate"
            ? "Unmodified secrets stay encrypted and are copied server-side. Host/port changes clear inherited SSH host keys."
            : "SSH secrets are write-only and encrypted at rest with AES-256-GCM."
        }
      >
        <form onSubmit={submitForm} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Name</label>
            <Input value={name} onChange={(e) => setName(e.target.value)} required placeholder="e.g. Mudi 7 - LAN" />
          </div>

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

          {formError && <p className="text-xs text-red-600 dark:text-red-400">{formError}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="ghost" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "Saving..." : modalMode === "duplicate" ? "Create Duplicate" : "Save SSH Credential"}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
