import { useCallback, useEffect, useMemo, useState } from "react";
import { Check, RefreshCw, Search, Send, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { formatSmsStatus } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Select, Textarea } from "@/components/ui/input";

export interface SMSMessage {
  id: string;
  direction: "inbound" | "outbound";
  slot: number;
  sim_name: string;
  sender: string;
  sender_toa: string;
  recipient: string;
  recipient_toa: string;
  body: string;
  spool_dir: string;
  spool_basename: string;
  status: string;
  is_read: boolean;
  router_timestamp: string;
  received_at: string;
}

export function SmsPage({ refreshNonce }: { refreshNonce: number }) {
  const [messages, setMessages] = useState<SMSMessage[]>([]);
  const [slotFilter, setSlotFilter] = useState("all");
  const [dirFilter, setDirFilter] = useState("all");
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [viewMode, setViewMode] = useState<"list" | "conversation">("list");
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState("");

  // Compose modal
  const [composeOpen, setComposeOpen] = useState(false);
  const [sendSlot, setSendSlot] = useState("1");
  const [sendRecipient, setSendRecipient] = useState("");
  const [sendBody, setSendBody] = useState("");
  const [sendConfirmed, setSendConfirmed] = useState(false);
  const [sending, setSending] = useState(false);

  // Delete modal
  const [deleteTarget, setDeleteTarget] = useState<SMSMessage | null>(null);
  const [deleteSpool, setDeleteSpool] = useState(false);
  const [deleteError, setDeleteError] = useState("");

  const load = useCallback(async () => {
    const params = new URLSearchParams();
    if (slotFilter !== "all") params.set("slot", slotFilter);
    if (dirFilter !== "all") params.set("direction", dirFilter);
    if (unreadOnly) params.set("unread", "true");
    if (query.trim()) params.set("q", query.trim());

    try {
      const res = await apiFetch<{ messages: SMSMessage[] }>(`/api/sms?${params.toString()}`);
      setMessages(res.messages || []);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SMS");
    }
  }, [slotFilter, dirFilter, unreadOnly, query]);

  useEffect(() => {
    load();
  }, [load, refreshNonce]);

  const handleSync = async () => {
    setSyncing(true);
    try {
      await apiFetch("/api/sms/sync", { method: "POST" });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Sync failed");
    } finally {
      setSyncing(false);
    }
  };

  const toggleRead = async (m: SMSMessage) => {
    try {
      await apiFetch(`/api/sms/${m.id}/read`, {
        method: "PATCH",
        body: JSON.stringify({ is_read: !m.is_read }),
      });
      setError("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update read status");
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteError("");
    try {
      await apiFetch(`/api/sms/${deleteTarget.id}?delete_spool=${deleteSpool ? "true" : "false"}`, {
        method: "DELETE",
      });
      setDeleteTarget(null);
      setDeleteSpool(false);
      setError("");
      await load();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to delete SMS message";
      setDeleteError(msg);
      setError(msg);
    }
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sendConfirmed) return;
    setSending(true);
    setError("");
    try {
      await apiFetch("/api/sms/send", {
        method: "POST",
        body: JSON.stringify({
          slot: Number(sendSlot),
          recipient: sendRecipient,
          body: sendBody,
          confirmed: true,
        }),
      });
      setComposeOpen(false);
      setSendRecipient("");
      setSendBody("");
      setSendConfirmed(false);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Send failed");
    } finally {
      setSending(false);
    }
  };

  const grouped = useMemo(() => {
    const map = new Map<string, SMSMessage[]>();
    for (const m of messages) {
      const peer = m.direction === "inbound" ? m.sender : m.recipient;
      const key = `SIM ${m.slot} — ${peer || "Unknown"}`;
      const arr = map.get(key) || [];
      arr.push(m);
      map.set(key, arr);
    }
    return Array.from(map.entries());
  }, [messages]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Dual-Slot SMS Center</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Idempotent /etc/spool/sms sync with native UCS2/UTF-8 decoding and atomic outbound spooling.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={handleSync} disabled={syncing}>
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            Sync Spool
          </Button>
          <Button size="sm" onClick={() => setComposeOpen(true)}>
            <Send className="h-3.5 w-3.5" />
            Compose SMS
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Filter Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 pt-4">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-4 w-4 text-slate-400 dark:text-slate-500" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search sender, recipient, or message..."
              className="pl-8"
            />
          </div>
          <Select value={slotFilter} onChange={(e) => setSlotFilter(e.target.value)} className="w-32">
            <option value="all">All Slots</option>
            <option value="1">Slot 1</option>
            <option value="2">Slot 2</option>
          </Select>
          <Select value={dirFilter} onChange={(e) => setDirFilter(e.target.value)} className="w-36">
            <option value="all">All Directions</option>
            <option value="inbound">Inbound</option>
            <option value="outbound">Outbound</option>
          </Select>
          <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
            <input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} />
            Unread only
          </label>
          <div className="flex rounded-md border border-slate-200 bg-slate-100 p-0.5 text-xs dark:border-slate-700 dark:bg-transparent">
            <button
              type="button"
              onClick={() => setViewMode("list")}
              className={`rounded px-2.5 py-1 transition-colors ${viewMode === "list" ? "bg-blue-600 text-white" : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"}`}
            >
              List
            </button>
            <button
              type="button"
              onClick={() => setViewMode("conversation")}
              className={`rounded px-2.5 py-1 transition-colors ${viewMode === "conversation" ? "bg-blue-600 text-white" : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"}`}
            >
              Threads
            </button>
          </div>
        </CardContent>
      </Card>

      {messages.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">No SMS messages match your filters.</CardContent>
        </Card>
      ) : viewMode === "list" ? (
        <div className="space-y-3">
          {messages.map((m) => (
            <SMSCard
              key={m.id}
              m={m}
              onToggleRead={toggleRead}
              onDelete={(msg) => {
                setDeleteError("");
                setDeleteTarget(msg);
              }}
            />
          ))}
        </div>
      ) : (
        <div className="space-y-5">
          {grouped.map(([key, thread]) => (
            <div key={key} className="space-y-2">
              <div className="text-xs font-semibold text-slate-500 dark:text-slate-400">{key} ({thread.length})</div>
              <div className="space-y-2 border-l-2 border-slate-200 pl-4 dark:border-slate-800">
                {thread.map((m) => (
                  <SMSCard
                    key={m.id}
                    m={m}
                    onToggleRead={toggleRead}
                    onDelete={(msg) => {
                      setDeleteError("");
                      setDeleteTarget(msg);
                    }}
                  />
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Compose / Send Dialog */}
      <Dialog
        open={composeOpen}
        onOpenChange={setComposeOpen}
        title="Send SMS via Mudi 7"
        description="Outbound messages are staged atomically on /etc/spool/sms without touching active data sessions."
      >
        <form onSubmit={handleSend} className="space-y-4">
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">SIM Slot</label>
              <Select value={sendSlot} onChange={(e) => setSendSlot(e.target.value)}>
                <option value="1">Slot 1</option>
                <option value="2">Slot 2</option>
              </Select>
            </div>
            <div className="col-span-2">
              <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Recipient (Dialable Number)</label>
              <Input
                value={sendRecipient}
                onChange={(e) => setSendRecipient(e.target.value)}
                placeholder="+15550123456"
                pattern="^\+?[0-9]+$"
                required
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-700 dark:text-slate-300">Message Body (UTF-8 / CJK / Multi-line)</label>
            <Textarea value={sendBody} onChange={(e) => setSendBody(e.target.value)} rows={4} required />
          </div>

          <label className="flex items-center gap-2 text-xs text-amber-700 dark:text-amber-200">
            <input type="checkbox" checked={sendConfirmed} onChange={(e) => setSendConfirmed(e.target.checked)} />
            Confirm sending live SMS via SIM Slot {sendSlot}
          </label>

          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setComposeOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={!sendConfirmed || sending}>
              {sending ? "Queueing..." : "Send SMS"}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <Dialog
        open={!!deleteTarget}
        onOpenChange={(open) => {
          if (!open) {
            setDeleteTarget(null);
            setDeleteError("");
          }
        }}
        title="Delete SMS Message"
        description="Local soft-delete retains a tombstone so the message will not reappear or re-trigger rules."
      >
        <div className="space-y-4 text-xs">
          {deleteError && (
            <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
              {deleteError}
            </div>
          )}
          <label className="flex items-center gap-2 text-slate-700 dark:text-slate-200">
            <input type="checkbox" checked={deleteSpool} onChange={(e) => setDeleteSpool(e.target.checked)} />
            <span>Also remove underlying file from router <code>/etc/spool/sms/{deleteTarget?.spool_dir}/</code></span>
          </label>
          <div className="flex justify-end gap-2">
            <Button
              variant="ghost"
              onClick={() => {
                setDeleteTarget(null);
                setDeleteError("");
              }}
            >
              Cancel
            </Button>
            <Button variant="destructive" onClick={confirmDelete}>
              Confirm Delete
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}

function SMSCard({
  m,
  onToggleRead,
  onDelete,
}: {
  m: SMSMessage;
  onToggleRead: (m: SMSMessage) => void;
  onDelete: (m: SMSMessage) => void;
}) {
  const peer = m.direction === "inbound" ? m.sender : m.recipient;
  return (
    <Card className={!m.is_read ? "border-blue-400/80 ring-1 ring-blue-500/15 dark:border-blue-500/40 dark:ring-0" : ""}>
      <CardContent className="space-y-2 pt-4">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={m.direction === "inbound" ? "default" : "secondary"}>
              {m.direction === "inbound" ? "Inbound" : "Outbound"}
            </Badge>
            <Badge variant="outline">
              SIM {m.slot}{m.sim_name ? ` — ${m.sim_name}` : ""}
            </Badge>
            <span className="font-semibold text-slate-900 dark:text-slate-100">{peer || "Unknown"}</span>
            {!m.is_read && <Badge variant="warning">Unread</Badge>}
            {m.direction === "outbound" && (
              <Badge
                variant={
                  m.status === "sent"
                    ? "success"
                    : m.status === "failed"
                      ? "destructive"
                      : "secondary"
                }
              >
                {formatSmsStatus(m.status)}
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400">
            <span className="font-mono">{m.router_timestamp || m.received_at}</span>
            <Button variant="ghost" size="icon" onClick={() => onToggleRead(m)} title="Toggle read/unread">
              <Check className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
              onClick={() => onDelete(m)}
              title="Delete"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
        <div
          className="whitespace-pre-wrap rounded-md border border-slate-200/80 bg-slate-50 p-3 font-sans text-sm text-slate-800 dark:border-slate-800/80 dark:bg-slate-950/60 dark:text-slate-200"
          data-testid="sms-body"
        >{m.body}</div>
      </CardContent>
    </Card>
  );
}
