import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowLeft,
  Check,
  CheckCheck,
  Clock,
  Copy,
  Info,
  Mail,
  MailOpen,
  MessageSquare,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  SquarePen,
  Trash2,
  UserRound,
  X,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { formatSmsStatus } from "@/lib/format";
import {
  buildSimDisplayMap,
  findEarliestUnreadMessage,
  formatBubbleTime,
  formatConversationTime,
  formatDateDivider,
  formatFullTimestamp,
  formatPreviewText,
  getCalendarDayKey,
  getMessageDate,
  getPeerAvatarMeta,
  groupMessagesByPeer,
  isMacPlatform,
  isRectVisibleInContainer,
  isSendShortcut,
  normalizeSlot,
  resolveMessageSimName,
  type SMSConversation,
  type SMSMessage,
  type SimSlotDisplay,
} from "@/lib/sms";
import { cn } from "@/lib/utils";
import { SimBadge, SimChipIcon, SimSlotCards, SimSlotSwitcher } from "@/components/sms/SimBadge";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Input, Textarea } from "@/components/ui/input";
import type { CellularSnapshot } from "./CellularPage";

export type { SMSMessage };

const PAGE_SIZE = 500;

export function SmsPage({
  cellularSnapshot,
  refreshNonce,
}: {
  cellularSnapshot?: CellularSnapshot | null;
  refreshNonce: number;
}) {
  const [messages, setMessages] = useState<SMSMessage[]>([]);
  const [loading, setLoading] = useState(true);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

  // Filters
  const [slotFilter, setSlotFilter] = useState<"all" | "1" | "2">("all");
  const [dirFilter, setDirFilter] = useState<"all" | "inbound" | "outbound">("all");
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");

  // Selection & responsive pane state
  const [selectedPeer, setSelectedPeer] = useState<string | null>(null);
  const [mobileShowThread, setMobileShowThread] = useState(false);

  // Per-conversation draft & chosen SIM slot
  const [draftsByPeer, setDraftsByPeer] = useState<Record<string, string>>({});
  const [slotOverridesByPeer, setSlotOverridesByPeer] = useState<Record<string, 1 | 2>>({});
  const [sendingThread, setSendingThread] = useState(false);
  const [markingThreadRead, setMarkingThreadRead] = useState(false);
  const [hasOffscreenUnread, setHasOffscreenUnread] = useState(false);

  // Sync & errors
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState("");

  // Copy feedback
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // New Message compose dialog
  const [composeOpen, setComposeOpen] = useState(false);
  const [composeSlot, setComposeSlot] = useState<1 | 2>(1);
  const [composeRecipient, setComposeRecipient] = useState("");
  const [composeBody, setComposeBody] = useState("");
  const [composeError, setComposeError] = useState("");
  const [sendingCompose, setSendingCompose] = useState(false);

  // Delete confirmation dialog
  const [deleteTarget, setDeleteTarget] = useState<SMSMessage | null>(null);
  const [deleteSpool, setDeleteSpool] = useState(false);
  const [deleteError, setDeleteError] = useState("");
  const [deleting, setDeleting] = useState(false);

  const isMac = useMemo(() => isMacPlatform(), []);
  const timelineRef = useRef<HTMLDivElement | null>(null);
  const timelineContentRef = useRef<HTMLDivElement | null>(null);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const bubbleNodesRef = useRef<Map<string, HTMLDivElement>>(new Map());
  const activeConversationRef = useRef<SMSConversation | null>(null);
  const pinnedToBottomRef = useRef(true);
  const scrollReadyPeerRef = useRef<string | null>(null);
  const manuallyUnreadIdsRef = useRef<Set<string>>(new Set());
  const markingIdsRef = useRef<Set<string>>(new Set());
  const failedAutoMarkIdsRef = useRef<Set<string>>(new Set());
  const scrollRafRef = useRef<number | null>(null);
  const prevScrollKeyRef = useRef<{
    peer: string | null;
    lastId: string | null;
    mobileShown: boolean;
  }>({ peer: null, lastId: null, mobileShown: false });

  const setBubbleNode = useCallback((id: string, el: HTMLDivElement | null) => {
    if (el) {
      bubbleNodesRef.current.set(id, el);
    } else {
      bubbleNodesRef.current.delete(id);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQuery(query), 150);
    return () => window.clearTimeout(timer);
  }, [query]);

  const buildQueryParams = useCallback(
    (offset: number) => {
      const params = new URLSearchParams();
      params.set("limit", String(PAGE_SIZE));
      params.set("offset", String(offset));
      if (slotFilter !== "all") params.set("slot", slotFilter);
      if (dirFilter !== "all") params.set("direction", dirFilter);
      if (unreadOnly) params.set("unread", "true");
      if (debouncedQuery.trim()) params.set("q", debouncedQuery.trim());
      return params;
    },
    [slotFilter, dirFilter, unreadOnly, debouncedQuery],
  );

  const load = useCallback(async () => {
    try {
      const params = buildQueryParams(0);
      const res = await apiFetch<{ messages: SMSMessage[]; has_more?: boolean }>(
        `/api/sms?${params.toString()}`,
      );
      setMessages(res.messages || []);
      setHasMore(Boolean(res.has_more));
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load SMS");
    } finally {
      setLoading(false);
    }
  }, [buildQueryParams]);

  const loadMore = async () => {
    if (loadingMore || !hasMore) return;
    setLoadingMore(true);
    try {
      const params = buildQueryParams(messages.length);
      const res = await apiFetch<{ messages: SMSMessage[]; has_more?: boolean }>(
        `/api/sms?${params.toString()}`,
      );
      const incoming = res.messages || [];
      setMessages((prev) => {
        const seen = new Set(prev.map((m) => m.id));
        const merged = [...prev];
        for (const item of incoming) {
          if (!seen.has(item.id)) {
            merged.push(item);
          }
        }
        return merged;
      });
      setHasMore(Boolean(res.has_more));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load older SMS");
    } finally {
      setLoadingMore(false);
    }
  };

  useEffect(() => {
    load();
  }, [load, refreshNonce]);

  const simMap = useMemo(
    () => buildSimDisplayMap(cellularSnapshot, messages),
    [cellularSnapshot, messages],
  );

  const conversations = useMemo(() => groupMessagesByPeer(messages), [messages]);

  const totalUnread = useMemo(
    () => conversations.reduce((sum, c) => sum + c.unreadCount, 0),
    [conversations],
  );

  // Keep selectedPeer valid if the currently open peer disappears from loaded conversations
  // without auto-selecting another conversation (prevents unintentional auto-read).
  useEffect(() => {
    if (conversations.length === 0) {
      setSelectedPeer(null);
      setMobileShowThread(false);
      return;
    }
    if (selectedPeer && !conversations.some((c) => c.peer === selectedPeer)) {
      setSelectedPeer(null);
      setMobileShowThread(false);
    }
  }, [conversations, selectedPeer]);

  const activeConversation: SMSConversation | null = useMemo(() => {
    if (!selectedPeer) return null;
    return conversations.find((c) => c.peer === selectedPeer) || null;
  }, [conversations, selectedPeer]);
  activeConversationRef.current = activeConversation;

  const activeDraft = activeConversation ? draftsByPeer[activeConversation.peer] || "" : "";
  const activeSendSlot: 1 | 2 = activeConversation
    ? slotOverridesByPeer[activeConversation.peer] ?? activeConversation.latestSlot
    : 1;

  const markMessagesRead = useCallback(
    async (ids: string[], options?: { isManualAction?: boolean }) => {
      const uniqueIds = Array.from(new Set(ids)).filter(
        (id) => id && !markingIdsRef.current.has(id),
      );
      if (uniqueIds.length === 0) return;

      for (const id of uniqueIds) {
        markingIdsRef.current.add(id);
      }
      if (options?.isManualAction) {
        setMarkingThreadRead(true);
        setError("");
      }

      try {
        const updatedAll: SMSMessage[] = [];
        for (let i = 0; i < uniqueIds.length; i += PAGE_SIZE) {
          const chunk = uniqueIds.slice(i, i + PAGE_SIZE);
          const res = await apiFetch<{ messages: SMSMessage[] }>("/api/sms/read", {
            method: "PATCH",
            body: JSON.stringify({ ids: chunk, is_read: true }),
          });
          if (res.messages?.length) {
            updatedAll.push(...res.messages);
          }
        }
        const byId = new Map(updatedAll.map((u) => [u.id, u]));
        for (const id of uniqueIds) {
          manuallyUnreadIdsRef.current.delete(id);
          failedAutoMarkIdsRef.current.delete(id);
        }
        setMessages((prev) => prev.map((item) => byId.get(item.id) || item));
      } catch (e) {
        if (!options?.isManualAction) {
          for (const id of uniqueIds) {
            failedAutoMarkIdsRef.current.add(id);
          }
        }
        setError(e instanceof Error ? e.message : "Failed to mark messages as read");
      } finally {
        for (const id of uniqueIds) {
          markingIdsRef.current.delete(id);
        }
        if (options?.isManualAction) {
          setMarkingThreadRead(false);
        }
      }
    },
    [],
  );

  const scrollTimelineToEntryTarget = useCallback((el: HTMLDivElement, conv: SMSConversation) => {
    const earliestUnread = findEarliestUnreadMessage(conv.messages);
    const targetEl = earliestUnread ? bubbleNodesRef.current.get(earliestUnread.id) : null;
    if (targetEl) {
      const containerRect = el.getBoundingClientRect();
      const targetRect = targetEl.getBoundingClientRect();
      const desiredScrollTop = el.scrollTop + (targetRect.top - containerRect.top) - 16;
      const maxScrollTop = Math.max(0, el.scrollHeight - el.clientHeight);
      el.scrollTop = Math.max(0, Math.min(desiredScrollTop, maxScrollTop));
      pinnedToBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 24;
    } else {
      pinnedToBottomRef.current = true;
      el.scrollTop = el.scrollHeight;
    }
    scrollReadyPeerRef.current = conv.peer;
  }, []);

  const evaluateUnreadVisibility = useCallback(() => {
    const conv = activeConversationRef.current;
    const container = timelineRef.current;

    if (!conv || !container) {
      setHasOffscreenUnread(false);
      return;
    }

    const unreadMsgs = conv.messages.filter((m) => !m.is_read);
    if (unreadMsgs.length === 0) {
      setHasOffscreenUnread(false);
      return;
    }

    if (scrollReadyPeerRef.current !== conv.peer) {
      return;
    }

    const containerRect = container.getBoundingClientRect();
    if (containerRect.height <= 0 || containerRect.width <= 0) {
      setHasOffscreenUnread(false);
      return;
    }

    const pageVisible =
      typeof document === "undefined" || document.visibilityState === "visible";

    const visibleAutoMarkIds: string[] = [];
    let offscreenCount = 0;

    for (const m of unreadMsgs) {
      if (markingIdsRef.current.has(m.id)) {
        continue;
      }
      const node = bubbleNodesRef.current.get(m.id);
      if (!node) {
        offscreenCount++;
        continue;
      }
      const rect = node.getBoundingClientRect();
      if (isRectVisibleInContainer(rect, containerRect)) {
        if (
          pageVisible &&
          !manuallyUnreadIdsRef.current.has(m.id) &&
          !failedAutoMarkIdsRef.current.has(m.id)
        ) {
          visibleAutoMarkIds.push(m.id);
        }
      } else {
        offscreenCount++;
      }
    }

    setHasOffscreenUnread(offscreenCount > 0);

    if (visibleAutoMarkIds.length > 0) {
      void markMessagesRead(visibleAutoMarkIds);
    }
  }, [markMessagesRead]);

  // Auto-resize composer textarea before paint so timeline clientHeight settles first
  useLayoutEffect(() => {
    const el = composerRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [activeDraft, selectedPeer]);

  // On entering a conversation, jump to the earliest unread message (or full bottom if all read)
  // without scrolling outer ancestors; preserve reading position when scrolled up on new arrivals.
  useLayoutEffect(() => {
    const peer = activeConversation?.peer ?? null;
    const lastMsg = activeConversation?.latestMessage ?? null;
    const lastId = lastMsg?.id ?? null;
    const prev = prevScrollKeyRef.current;
    const el = timelineRef.current;

    if (!peer || !activeConversation) {
      scrollReadyPeerRef.current = null;
      manuallyUnreadIdsRef.current.clear();
      failedAutoMarkIdsRef.current.clear();
      setHasOffscreenUnread(false);
      prevScrollKeyRef.current = { peer: null, lastId: null, mobileShown: mobileShowThread };
      return;
    }

    const switchedThread = prev.peer !== peer;
    const enteredMobileThread = mobileShowThread && !prev.mobileShown;
    const newBottomMessage = prev.peer === peer && lastId !== null && lastId !== prev.lastId;

    if (switchedThread || enteredMobileThread) {
      manuallyUnreadIdsRef.current.clear();
      failedAutoMarkIdsRef.current.clear();
      setHasOffscreenUnread(false);
    }

    if (el && el.clientHeight > 0) {
      if (switchedThread || enteredMobileThread || scrollReadyPeerRef.current !== peer) {
        scrollTimelineToEntryTarget(el, activeConversation);
      } else if (newBottomMessage && lastMsg) {
        const pageVisible =
          typeof document === "undefined" || document.visibilityState === "visible";
        if (lastMsg.direction === "outbound") {
          pinnedToBottomRef.current = true;
          el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
        } else if (pinnedToBottomRef.current && pageVisible) {
          const targetEl = bubbleNodesRef.current.get(lastMsg.id);
          if (targetEl && targetEl.getBoundingClientRect().height > el.clientHeight) {
            const containerRect = el.getBoundingClientRect();
            const targetRect = targetEl.getBoundingClientRect();
            const desiredScrollTop = el.scrollTop + (targetRect.top - containerRect.top) - 16;
            const maxScrollTop = Math.max(0, el.scrollHeight - el.clientHeight);
            el.scrollTop = Math.max(0, Math.min(desiredScrollTop, maxScrollTop));
            pinnedToBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 24;
          } else {
            pinnedToBottomRef.current = true;
            el.scrollTop = el.scrollHeight;
          }
        }
      }
    } else {
      scrollReadyPeerRef.current = null;
    }

    prevScrollKeyRef.current = { peer, lastId, mobileShown: mobileShowThread };
  }, [activeConversation, mobileShowThread, scrollTimelineToEntryTarget]);

  // Evaluate visible unread messages after timeline layout settles or messages update.
  useEffect(() => {
    evaluateUnreadVisibility();
  }, [activeConversation, mobileShowThread, evaluateUnreadVisibility]);

  // Re-evaluate unread visibility when returning to a hidden browser tab.
  useEffect(() => {
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        evaluateUnreadVisibility();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  }, [evaluateUnreadVisibility]);

  // Cancel any queued scroll evaluation rAF on unmount.
  useEffect(() => {
    return () => {
      if (scrollRafRef.current !== null) {
        window.cancelAnimationFrame(scrollRafRef.current);
        scrollRafRef.current = null;
      }
    };
  }, []);

  // Keep bottom pinned when already at the bottom and re-check unread visibility on layout resize.
  useEffect(() => {
    const container = timelineRef.current;
    const content = timelineContentRef.current;
    if (!container || !content || typeof ResizeObserver === "undefined") return;

    const syncLayout = () => {
      const conv = activeConversationRef.current;
      if (conv && container.clientHeight > 0 && scrollReadyPeerRef.current !== conv.peer) {
        scrollTimelineToEntryTarget(container, conv);
      } else if (pinnedToBottomRef.current) {
        container.scrollTop = container.scrollHeight;
      }
      evaluateUnreadVisibility();
    };

    const observer = new ResizeObserver(syncLayout);
    observer.observe(container);
    observer.observe(content);
    return () => observer.disconnect();
  }, [activeConversation?.peer, evaluateUnreadVisibility, scrollTimelineToEntryTarget]);

  const hasActiveFilters =
    slotFilter !== "all" || dirFilter !== "all" || unreadOnly || query.trim() !== "";

  const clearFilters = () => {
    setSlotFilter("all");
    setDirFilter("all");
    setUnreadOnly(false);
    setQuery("");
    setDebouncedQuery("");
  };

  const handleSync = async () => {
    setSyncing(true);
    failedAutoMarkIdsRef.current.clear();
    try {
      await apiFetch("/api/sms/sync", { method: "POST" });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Sync failed");
    } finally {
      setSyncing(false);
    }
  };

  const openComposeDialog = () => {
    const defaultSlot: 1 | 2 =
      slotFilter === "1"
        ? 1
        : slotFilter === "2"
          ? 2
          : cellularSnapshot?.current_sim_slot === 2
            ? 2
            : 1;
    setComposeSlot(defaultSlot);
    setComposeError("");
    setComposeOpen(true);
  };

  const handleSelectConversation = (peer: string) => {
    setSelectedPeer(peer);
    setMobileShowThread(true);
  };

  const toggleRead = async (m: SMSMessage) => {
    const nextIsRead = !m.is_read;
    try {
      const updated = await apiFetch<SMSMessage>(`/api/sms/${m.id}/read`, {
        method: "PATCH",
        body: JSON.stringify({ is_read: nextIsRead }),
      });
      if (!nextIsRead) {
        manuallyUnreadIdsRef.current.add(updated.id);
      } else {
        manuallyUnreadIdsRef.current.delete(updated.id);
        failedAutoMarkIdsRef.current.delete(updated.id);
      }
      setMessages((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update read status");
    }
  };

  const markConversationRead = async (conv: SMSConversation) => {
    const unreadIds = conv.messages.filter((m) => !m.is_read).map((m) => m.id);
    if (unreadIds.length === 0 || markingThreadRead) return;
    await markMessagesRead(unreadIds, { isManualAction: true });
  };

  const handleSendInThread = async () => {
    if (!activeConversation || !activeConversation.isDialable) return;
    if (sendingThread || activeDraft.trim().length === 0) return;

    const peer = activeConversation.peer;
    const body = activeDraft;
    const slot = activeSendSlot;

    setSendingThread(true);
    setError("");
    try {
      const created = await apiFetch<SMSMessage>("/api/sms/send", {
        method: "POST",
        body: JSON.stringify({
          slot,
          recipient: peer,
          body,
        }),
      });
      setDraftsByPeer((prev) => ({ ...prev, [peer]: "" }));
      const needsFilterReset =
        dirFilter === "inbound" ||
        unreadOnly ||
        (slotFilter !== "all" && slotFilter !== String(slot));
      if (needsFilterReset) {
        if (dirFilter === "inbound") setDirFilter("all");
        if (unreadOnly) setUnreadOnly(false);
        if (slotFilter !== "all" && slotFilter !== String(slot)) setSlotFilter("all");
      }
      setMessages((prev) => {
        if (prev.some((m) => m.id === created.id)) return prev;
        return [created, ...prev];
      });
      if (!needsFilterReset) {
        await load();
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Send failed");
    } finally {
      setSendingThread(false);
    }
  };

  const handleSendCompose = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (sendingCompose) return;
    const recipient = composeRecipient.trim();
    if (!/^\+?[0-9]+$/.test(recipient)) {
      setComposeError("Recipient must be a dialable numeric phone number (e.g. +15550123456).");
      return;
    }
    if (composeBody.trim().length === 0) {
      setComposeError("Message body cannot be empty.");
      return;
    }

    setSendingCompose(true);
    setComposeError("");
    setError("");
    try {
      const created = await apiFetch<SMSMessage>("/api/sms/send", {
        method: "POST",
        body: JSON.stringify({
          slot: composeSlot,
          recipient,
          body: composeBody,
        }),
      });
      setComposeOpen(false);
      setComposeRecipient("");
      setComposeBody("");
      setComposeError("");
      setSelectedPeer(created.recipient || recipient);
      setMobileShowThread(true);
      const needsFilterReset =
        dirFilter === "inbound" ||
        unreadOnly ||
        query.trim() !== "" ||
        (slotFilter !== "all" && slotFilter !== String(composeSlot));
      if (needsFilterReset) {
        clearFilters();
      }
      setMessages((prev) => {
        if (prev.some((m) => m.id === created.id)) return prev;
        return [created, ...prev];
      });
      if (!needsFilterReset) {
        await load();
      }
    } catch (e) {
      setComposeError(e instanceof Error ? e.message : "Send failed");
    } finally {
      setSendingCompose(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError("");
    try {
      await apiFetch(
        `/api/sms/${deleteTarget.id}?delete_spool=${deleteSpool ? "true" : "false"}`,
        { method: "DELETE" },
      );
      const removedId = deleteTarget.id;
      setDeleteTarget(null);
      setDeleteSpool(false);
      setError("");
      setMessages((prev) => prev.filter((m) => m.id !== removedId));
      await load();
    } catch (e) {
      const msg = e instanceof Error ? e.message : "Failed to delete SMS message";
      setDeleteError(msg);
    } finally {
      setDeleting(false);
    }
  };

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === id ? null : cur));
      }, 1500);
    } catch {
      // Clipboard API unavailable in non-secure contexts; fail quietly.
    }
  };

  const handleRetryFailed = (m: SMSMessage) => {
    if (!activeConversation) return;
    const peer = activeConversation.peer;
    setSlotOverridesByPeer((prev) => ({ ...prev, [peer]: normalizeSlot(m.slot) }));
    setDraftsByPeer((prev) => ({ ...prev, [peer]: m.body }));
    window.requestAnimationFrame(() => composerRef.current?.focus());
  };

  return (
    <div className="space-y-4">
      {/* Compact Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Messages</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Dual-SIM conversations synced from <code className="font-mono">/etc/spool/sms</code>.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={handleSync} disabled={syncing}>
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
            Sync Spool
          </Button>
          <Button size="sm" onClick={openComposeDialog} data-testid="new-message-btn">
            <SquarePen className="h-3.5 w-3.5" />
            New Message
          </Button>
        </div>
      </div>

      {error && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={() => setError("")}
            className="rounded p-0.5 hover:bg-red-100 dark:hover:bg-red-900/40"
            aria-label="Dismiss error"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Modern Master-Detail Messaging Shell */}
      <div className="flex h-[calc(100dvh-16rem)] min-h-[420px] max-h-[860px] overflow-hidden rounded-2xl border border-slate-200/90 bg-white shadow-xs dark:border-slate-800 dark:bg-slate-900/75 dark:shadow-sm md:h-[calc(100vh-12rem)] md:min-h-[540px]">
        {/* LEFT PANE: Conversation List Sidebar */}
        <aside
          className={cn(
            "flex w-full shrink-0 flex-col border-r border-slate-200/90 bg-slate-50/60 dark:border-slate-800 dark:bg-slate-950/35 md:w-80 lg:w-[348px]",
            mobileShowThread ? "hidden md:flex" : "flex",
          )}
        >
          {/* Search & Dual-SIM Filters */}
          <div className="space-y-2.5 border-b border-slate-200/80 p-3 dark:border-slate-800/80">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-400 dark:text-slate-500" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search contacts or messages..."
                className="h-9 rounded-xl border-slate-200/90 bg-white pr-8 pl-9 text-xs dark:border-slate-800 dark:bg-slate-900/90"
                data-testid="sms-search-input"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery("")}
                  aria-label="Clear search"
                  className="absolute top-2 right-2 rounded-md p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {/* Dual-SIM Slot Segmented Filter */}
            <div
              role="radiogroup"
              aria-label="Filter by SIM slot"
              className="grid grid-cols-3 gap-1 rounded-xl border border-slate-200/80 bg-slate-100/90 p-0.5 dark:border-slate-800 dark:bg-slate-900"
            >
              {(
                [
                  { value: "all", label: "All SIMs" },
                  { value: "1", label: "SIM 1" },
                  { value: "2", label: "SIM 2" },
                ] as const
              ).map((opt) => {
                const active = slotFilter === opt.value;
                const info = opt.value === "all" ? null : simMap[opt.value === "1" ? 1 : 2];
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    title={info?.name ? `${opt.label} · ${info.name}` : opt.label}
                    onClick={() => setSlotFilter(opt.value)}
                    className={cn(
                      "inline-flex cursor-pointer items-center justify-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium transition-all",
                      active
                        ? "bg-white text-slate-900 shadow-2xs ring-1 ring-slate-200/90 dark:bg-slate-800 dark:text-slate-100 dark:shadow-none dark:ring-slate-700"
                        : "text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200",
                    )}
                  >
                    {opt.value !== "all" && (
                      <SimChipIcon slot={opt.value === "1" ? 1 : 2} className="h-3 w-2.5" />
                    )}
                    <span>{opt.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Unread & Direction Compact Pills */}
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => setUnreadOnly((v) => !v)}
                aria-pressed={unreadOnly}
                className={cn(
                  "inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors",
                  unreadOnly
                    ? "border-blue-300 bg-blue-50 text-blue-700 dark:border-blue-500/40 dark:bg-blue-500/20 dark:text-blue-300"
                    : "border-slate-200/90 bg-white text-slate-600 hover:bg-slate-100/70 hover:text-slate-900 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200",
                )}
              >
                <span
                  className={cn(
                    "h-1.5 w-1.5 rounded-full",
                    unreadOnly || totalUnread > 0 ? "bg-blue-500" : "bg-slate-300 dark:bg-slate-600",
                  )}
                />
                <span>Unread</span>
                {totalUnread > 0 && (
                  <span className="rounded-full bg-blue-600/15 px-1.5 text-[10px] font-semibold text-blue-700 dark:bg-blue-400/20 dark:text-blue-200">
                    {totalUnread}
                  </span>
                )}
              </button>

              <div
                role="radiogroup"
                aria-label="Filter by direction"
                className="inline-flex items-center rounded-lg border border-slate-200/80 bg-slate-100/90 p-0.5 text-[11px] dark:border-slate-800 dark:bg-slate-900"
              >
                {(
                  [
                    { value: "all", label: "All" },
                    { value: "inbound", label: "In" },
                    { value: "outbound", label: "Out" },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    role="radio"
                    aria-checked={dirFilter === opt.value}
                    onClick={() => setDirFilter(opt.value)}
                    className={cn(
                      "cursor-pointer rounded-md px-2 py-0.5 font-medium transition-colors",
                      dirFilter === opt.value
                        ? "bg-white text-slate-900 shadow-2xs dark:bg-slate-800 dark:text-slate-100 dark:shadow-none"
                        : "text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200",
                    )}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Scrollable Conversation List */}
          <div className="flex-1 overflow-y-auto p-2">
            {loading ? (
              <div className="flex h-40 items-center justify-center text-xs text-slate-400 dark:text-slate-500">
                Loading conversations...
              </div>
            ) : conversations.length === 0 ? (
              <div className="flex flex-col items-center justify-center px-4 py-12 text-center">
                <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full bg-slate-100 text-slate-400 dark:bg-slate-800 dark:text-slate-500">
                  <MessageSquare className="h-5 w-5" />
                </div>
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  {hasActiveFilters ? "No matching conversations" : "No messages yet"}
                </p>
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  {hasActiveFilters
                    ? "Try adjusting your search or SIM filters."
                    : "Sync the router spool or start a new conversation."}
                </p>
                {hasActiveFilters && (
                  <Button variant="outline" size="sm" onClick={clearFilters} className="mt-3">
                    Clear Filters
                  </Button>
                )}
              </div>
            ) : (
              <div className="space-y-1" role="listbox" aria-label="SMS conversations">
                {conversations.map((conv) => (
                  <ConversationListItem
                    key={conv.peer}
                    conversation={conv}
                    selected={conv.peer === activeConversation?.peer}
                    simMap={simMap}
                    onSelect={() => handleSelectConversation(conv.peer)}
                  />
                ))}

                {hasMore && (
                  <div className="pt-2 pb-1 text-center">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={loadMore}
                      disabled={loadingMore}
                      className="w-full text-xs text-slate-500"
                    >
                      {loadingMore ? "Loading older messages..." : "Load older messages"}
                    </Button>
                  </div>
                )}
              </div>
            )}
          </div>
        </aside>

        {/* RIGHT PANE: Active Conversation Bubble Timeline & Composer */}
        <section
          className={cn(
            "flex min-w-0 flex-1 flex-col bg-white dark:bg-slate-900/40",
            mobileShowThread ? "flex" : "hidden md:flex",
          )}
        >
          {!activeConversation ? (
            <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
              <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-blue-50 text-blue-600 dark:bg-blue-500/15 dark:text-blue-400">
                <MessageSquare className="h-7 w-7" />
              </div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {conversations.length === 0 ? "Your SMS inbox is empty" : "Select a conversation"}
              </h2>
              <p className="mt-1 max-w-sm text-xs text-slate-500 dark:text-slate-400">
                {conversations.length === 0
                  ? "Messages from both SIM slots are grouped by sender here with instant Dual-SIM reply."
                  : "Pick a conversation on the left to read messages or send a reply from SIM 1 or SIM 2."}
              </p>
              <div className="mt-4 flex items-center gap-2">
                <Button variant="secondary" size="sm" onClick={handleSync} disabled={syncing}>
                  <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
                  Sync Spool
                </Button>
                <Button size="sm" onClick={openComposeDialog}>
                  <SquarePen className="h-3.5 w-3.5" />
                  New Message
                </Button>
              </div>
            </div>
          ) : (
            <>
              {/* Thread Header */}
              <div className="flex items-center justify-between gap-3 border-b border-slate-200/90 bg-white/95 px-4 py-3 backdrop-blur dark:border-slate-800 dark:bg-slate-900/80 sm:px-5">
                <div className="flex min-w-0 items-center gap-3">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="-ml-1.5 shrink-0 md:hidden"
                    onClick={() => {
                      setMobileShowThread(false);
                      setSelectedPeer(null);
                    }}
                    aria-label="Back to conversations"
                  >
                    <ArrowLeft className="h-4 w-4" />
                  </Button>
                  <PeerAvatar peer={activeConversation.peer} size="md" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <h2
                        className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100 sm:text-base"
                        data-testid="active-peer-title"
                      >
                        {activeConversation.peer}
                      </h2>
                      <button
                        type="button"
                        onClick={() =>
                          handleCopy(`peer-${activeConversation.peer}`, activeConversation.peer)
                        }
                        title="Copy sender / number"
                        className="shrink-0 cursor-pointer rounded p-1 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 dark:text-slate-500 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                      >
                        {copiedId === `peer-${activeConversation.peer}` ? (
                          <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                      <span>
                        {activeConversation.messages.length}{" "}
                        {activeConversation.messages.length === 1 ? "message" : "messages"}
                      </span>
                      <span className="opacity-40">•</span>
                      {activeConversation.slots.map((slot) => (
                        <SimBadge key={slot} slot={slot} name={simMap[slot].name} compact />
                      ))}
                      {!activeConversation.isDialable && (
                        <span className="rounded-full border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400">
                          Read-only sender
                        </span>
                      )}
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={clearFilters}
                          className="cursor-pointer rounded-full border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 hover:bg-amber-100 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300"
                          title="Filters are active; click to show all messages"
                        >
                          Filtered ×
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {activeConversation.unreadCount > 0 && hasOffscreenUnread && (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={markingThreadRead}
                      onClick={() => markConversationRead(activeConversation)}
                      title={`Mark conversation as read (${activeConversation.unreadCount} unread)`}
                      aria-label={`Mark conversation as read (${activeConversation.unreadCount} unread)`}
                      data-testid="mark-conversation-read-btn"
                    >
                      <CheckCheck className="h-3.5 w-3.5" />
                      <span className="hidden sm:inline">
                        {markingThreadRead
                          ? "Marking..."
                          : `Mark Conversation as Read (${activeConversation.unreadCount})`}
                      </span>
                      <span className="sm:hidden">
                        {markingThreadRead
                          ? "Marking..."
                          : `Mark Read (${activeConversation.unreadCount})`}
                      </span>
                    </Button>
                  )}
                </div>
              </div>

              {/* Bubble Message Timeline */}
              <div
                ref={timelineRef}
                onScroll={(e) => {
                  const el = e.currentTarget;
                  pinnedToBottomRef.current =
                    el.scrollHeight - el.scrollTop - el.clientHeight <= 24;
                  failedAutoMarkIdsRef.current.clear();
                  if (scrollRafRef.current === null) {
                    scrollRafRef.current = window.requestAnimationFrame(() => {
                      scrollRafRef.current = null;
                      evaluateUnreadVisibility();
                    });
                  }
                }}
                className="flex-1 overflow-y-auto bg-slate-50/50 px-4 dark:bg-slate-950/25 sm:px-6"
                data-testid="message-timeline"
              >
                <div ref={timelineContentRef} className="mx-auto flex max-w-3xl flex-col pt-4 pb-5">
                  {activeConversation.messages.map((m, idx) => {
                    const prev = idx > 0 ? activeConversation.messages[idx - 1] : null;
                    const currDate = getMessageDate(m);
                    const prevDate = prev ? getMessageDate(prev) : null;
                    const currDay = getCalendarDayKey(currDate);
                    const prevDay = prev ? getCalendarDayKey(prevDate) : null;
                    const showDateDivider = idx === 0 || currDay !== prevDay;
                    const sameSideAsPrev =
                      !showDateDivider && prev !== null && prev.direction === m.direction;

                    return (
                      <div key={m.id}>
                        {showDateDivider && currDate && (
                          <div className="my-4 flex justify-center first:mt-0">
                            <span className="rounded-full bg-slate-200/75 px-3 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800/90 dark:text-slate-400">
                              {formatDateDivider(currDate)}
                            </span>
                          </div>
                        )}
                        <MessageBubble
                          bubbleRef={(node) => setBubbleNode(m.id, node)}
                          message={m}
                          simName={resolveMessageSimName(m, simMap)}
                          compactTop={!showDateDivider && sameSideAsPrev}
                          copied={copiedId === m.id}
                          onCopy={() => handleCopy(m.id, m.body)}
                          onToggleRead={() => toggleRead(m)}
                          onRetry={
                            m.direction === "outbound" &&
                            m.status === "failed" &&
                            activeConversation.isDialable
                              ? () => handleRetryFailed(m)
                              : undefined
                          }
                          onDelete={() => {
                            setDeleteError("");
                            setDeleteSpool(false);
                            setDeleteTarget(m);
                          }}
                        />
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Bottom Inline Composer */}
              <div className="border-t border-slate-200/90 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900/90 sm:px-5">
                {activeConversation.isDialable ? (
                  <div className="mx-auto max-w-3xl">
                    <div className="rounded-2xl border border-slate-300/90 bg-slate-50/70 transition-all focus-within:border-blue-500 focus-within:bg-white focus-within:ring-2 focus-within:ring-blue-500/20 dark:border-slate-700/90 dark:bg-slate-950/75 dark:focus-within:border-blue-500 dark:focus-within:bg-slate-950">
                      <textarea
                        ref={composerRef}
                        value={activeDraft}
                        onChange={(e) =>
                          setDraftsByPeer((prev) => ({
                            ...prev,
                            [activeConversation.peer]: e.target.value,
                          }))
                        }
                        onKeyDown={(e) => {
                          if (isSendShortcut(e, isMac)) {
                            e.preventDefault();
                            void handleSendInThread();
                          }
                        }}
                        rows={1}
                        disabled={sendingThread}
                        placeholder={`Text message via SIM ${activeSendSlot}${simMap[activeSendSlot].name ? ` (${simMap[activeSendSlot].name})` : ""}...`}
                        data-testid="thread-composer-input"
                        className="max-h-40 min-h-[42px] w-full resize-none bg-transparent px-3.5 pt-2.5 pb-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none disabled:opacity-50 dark:text-slate-100 dark:placeholder:text-slate-500"
                      />

                      <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 pt-1 pb-2">
                        <div className="flex items-center gap-2">
                          <SimSlotSwitcher
                            value={activeSendSlot}
                            onChange={(slot) =>
                              setSlotOverridesByPeer((prev) => ({
                                ...prev,
                                [activeConversation.peer]: slot,
                              }))
                            }
                            simMap={simMap}
                            disabled={sendingThread}
                          />
                          {simMap[activeSendSlot].registered === false && (
                            <span className="hidden text-[11px] font-medium text-amber-700 dark:text-amber-300 lg:inline">
                              SIM {activeSendSlot} not registered
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-2.5">
                          <span
                            className="hidden items-center gap-1 text-[11px] text-slate-400 dark:text-slate-500 sm:inline-flex"
                            data-testid="send-shortcut-hint"
                          >
                            <kbd className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-sans text-[10px] font-medium text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
                              {isMac ? "⌘" : "Ctrl"}
                            </kbd>
                            <span>+</span>
                            <kbd className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-sans text-[10px] font-medium text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
                              Enter
                            </kbd>
                          </span>
                          <Button
                            type="button"
                            size="sm"
                            onClick={() => void handleSendInThread()}
                            disabled={sendingThread || activeDraft.trim().length === 0}
                            data-testid="thread-send-btn"
                            className="h-8 rounded-xl px-3.5 text-xs"
                          >
                            <Send className="h-3.5 w-3.5" />
                            {sendingThread ? "Sending..." : "Send"}
                          </Button>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/90 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                    <div className="flex items-center gap-2">
                      <Info className="h-4 w-4 shrink-0 text-slate-400" />
                      <span>
                        Replies are unavailable for non-numeric sender IDs (
                        <strong className="font-medium text-slate-800 dark:text-slate-200">
                          {activeConversation.peer}
                        </strong>
                        ).
                      </span>
                    </div>
                    <Button variant="outline" size="sm" onClick={openComposeDialog}>
                      <SquarePen className="h-3.5 w-3.5" />
                      New Message
                    </Button>
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      </div>

      {/* New Message Dialog */}
      <Dialog
        open={composeOpen}
        onOpenChange={(open) => {
          setComposeOpen(open);
          if (!open) setComposeError("");
        }}
        title="New Message"
        description="Outbound messages are staged atomically on /etc/spool/sms without interrupting active cellular data."
      >
        <form onSubmit={handleSendCompose} className="space-y-4">
          {composeError && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
              {composeError}
            </div>
          )}

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Send From
            </label>
            <SimSlotCards
              value={composeSlot}
              onChange={setComposeSlot}
              simMap={simMap}
              disabled={sendingCompose}
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              To (Dialable Number)
            </label>
            <Input
              value={composeRecipient}
              onChange={(e) => setComposeRecipient(e.target.value)}
              placeholder="+15550123456"
              pattern="^\+?[0-9]+$"
              required
              autoFocus
              data-testid="compose-recipient-input"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Message
            </label>
            <Textarea
              value={composeBody}
              onChange={(e) => setComposeBody(e.target.value)}
              onKeyDown={(e) => {
                if (isSendShortcut(e, isMac)) {
                  e.preventDefault();
                  void handleSendCompose();
                }
              }}
              placeholder="Write your message..."
              rows={4}
              required
              data-testid="compose-body-input"
            />
          </div>

          <div className="flex items-center justify-between gap-3 pt-1">
            <span className="text-[11px] text-slate-400 dark:text-slate-500">
              Press{" "}
              <kbd className="rounded border border-slate-200 bg-slate-50 px-1 py-0.5 font-sans text-[10px] dark:border-slate-700 dark:bg-slate-800">
                {isMac ? "⌘" : "Ctrl"}
              </kbd>{" "}
              +{" "}
              <kbd className="rounded border border-slate-200 bg-slate-50 px-1 py-0.5 font-sans text-[10px] dark:border-slate-700 dark:bg-slate-800">
                Enter
              </kbd>{" "}
              to send
            </span>
            <div className="flex items-center gap-2">
              <Button type="button" variant="ghost" onClick={() => setComposeOpen(false)}>
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={
                  sendingCompose || !composeRecipient.trim() || composeBody.trim().length === 0
                }
                data-testid="compose-send-btn"
              >
                <Send className="h-3.5 w-3.5" />
                {sendingCompose ? "Sending..." : `Send via SIM ${composeSlot}`}
              </Button>
            </div>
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
          {deleteTarget && (
            <div className="rounded-lg border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <SimBadge
                  slot={deleteTarget.slot}
                  name={resolveMessageSimName(deleteTarget, simMap)}
                  compact
                />
                <span className="font-mono text-[11px] text-slate-400">
                  {formatFullTimestamp(deleteTarget)}
                </span>
              </div>
              <p className="line-clamp-3 whitespace-pre-wrap text-slate-700 dark:text-slate-300">
                {deleteTarget.body}
              </p>
            </div>
          )}
          <label className="flex items-center gap-2 text-slate-700 dark:text-slate-200">
            <input
              type="checkbox"
              checked={deleteSpool}
              onChange={(e) => setDeleteSpool(e.target.checked)}
            />
            <span>
              Also remove underlying file from router{" "}
              <code>/etc/spool/sms/{deleteTarget?.spool_dir}/</code>
            </span>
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
            <Button variant="destructive" onClick={confirmDelete} disabled={deleting}>
              {deleting ? "Deleting..." : "Confirm Delete"}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}

function PeerAvatar({ peer, size = "md" }: { peer: string; size?: "sm" | "md" }) {
  const meta = getPeerAvatarMeta(peer);
  return (
    <div
      className={cn(
        "flex shrink-0 items-center justify-center rounded-full font-semibold select-none",
        size === "sm" ? "h-9 w-9 text-xs" : "h-10 w-10 text-xs",
        meta.toneClass,
      )}
      aria-hidden="true"
    >
      {meta.kind === "initials" ? (
        <span>{meta.label}</span>
      ) : (
        <UserRound className={size === "sm" ? "h-4 w-4" : "h-[18px] w-[18px]"} />
      )}
    </div>
  );
}

function ConversationListItem({
  conversation,
  selected,
  simMap,
  onSelect,
}: {
  conversation: SMSConversation;
  selected: boolean;
  simMap: Record<1 | 2, SimSlotDisplay>;
  onSelect: () => void;
}) {
  const last = conversation.latestMessage;
  const hasUnread = conversation.unreadCount > 0;
  const lastFailed = last.direction === "outbound" && last.status === "failed";

  return (
    <button
      type="button"
      role="option"
      aria-selected={selected}
      onClick={onSelect}
      data-testid={`conversation-item-${conversation.peer}`}
      className={cn(
        "group relative flex w-full cursor-pointer items-start gap-3 rounded-xl px-3 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500",
        selected
          ? "bg-blue-50/95 ring-1 ring-blue-200/80 dark:bg-blue-500/15 dark:ring-blue-500/30"
          : "hover:bg-slate-200/55 dark:hover:bg-slate-800/60",
      )}
    >
      {/* Avatar with Unread Dot */}
      <div className="relative mt-0.5 shrink-0">
        <PeerAvatar peer={conversation.peer} size="md" />
        {hasUnread && (
          <span
            className="absolute -top-0.5 -left-0.5 h-2.5 w-2.5 rounded-full bg-blue-600 ring-2 ring-white dark:bg-blue-500 dark:ring-slate-950"
            aria-label={`${conversation.unreadCount} unread`}
          />
        )}
      </div>

      {/* Peer Name, Preview, Timestamp, SIM Badges */}
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-2">
          <span
            className={cn(
              "truncate text-sm",
              hasUnread
                ? "font-semibold text-slate-950 dark:text-white"
                : "font-medium text-slate-900 dark:text-slate-100",
            )}
          >
            {conversation.peer}
          </span>
          <span
            title={formatFullTimestamp(last)}
            className={cn(
              "shrink-0 text-[11px] tabular-nums",
              hasUnread
                ? "font-medium text-blue-600 dark:text-blue-400"
                : "text-slate-400 dark:text-slate-500",
            )}
          >
            {formatConversationTime(last)}
          </span>
        </div>

        <div className="mt-0.5 flex items-center justify-between gap-2">
          <p
            className={cn(
              "truncate text-xs",
              lastFailed
                ? "text-red-600 dark:text-red-400"
                : hasUnread
                  ? "font-medium text-slate-700 dark:text-slate-200"
                  : "text-slate-500 dark:text-slate-400",
            )}
          >
            {last.direction === "outbound" && (
              <span className="opacity-75">{lastFailed ? "Failed: " : "You: "}</span>
            )}
            {formatPreviewText(last.body)}
          </p>
          {hasUnread && (
            <span className="inline-flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-full bg-blue-600 px-1.5 text-[10px] font-semibold text-white dark:bg-blue-500">
              {conversation.unreadCount}
            </span>
          )}
        </div>

        <div className="mt-1.5 flex flex-wrap items-center gap-1">
          {conversation.slots.map((slot) => (
            <SimBadge key={slot} slot={slot} name={simMap[slot].name} compact />
          ))}
        </div>
      </div>
    </button>
  );
}

function MessageBubble({
  bubbleRef,
  message,
  simName,
  compactTop,
  copied,
  onCopy,
  onToggleRead,
  onRetry,
  onDelete,
}: {
  bubbleRef?: (el: HTMLDivElement | null) => void;
  message: SMSMessage;
  simName: string;
  compactTop: boolean;
  copied: boolean;
  onCopy: () => void;
  onToggleRead: () => void;
  onRetry?: () => void;
  onDelete: () => void;
}) {
  const isOutbound = message.direction === "outbound";
  const isFailed = isOutbound && message.status === "failed";
  const isUnread = !isOutbound && !message.is_read;

  return (
    <div
      ref={bubbleRef}
      data-sms-id={message.id}
      data-sms-unread={isUnread ? "true" : "false"}
      className={cn(
        "group flex flex-col",
        isOutbound ? "items-end" : "items-start",
        compactTop ? "mt-2" : "mt-4 first:mt-0",
      )}
      data-testid={`sms-bubble-${message.direction}`}
    >
      {/* Bubble Body */}
      <div
        className={cn(
          "max-w-[85%] rounded-2xl px-3.5 py-2.5 sm:max-w-[74%]",
          isOutbound
            ? isFailed
              ? "rounded-br-md border border-red-300 bg-red-50 text-red-950 dark:border-red-500/50 dark:bg-red-950/60 dark:text-red-100"
              : "rounded-br-md bg-blue-600 text-white shadow-xs dark:bg-blue-600 dark:text-white"
            : cn(
                "rounded-bl-md border shadow-2xs",
                isUnread
                  ? "border-blue-300 bg-blue-50/50 text-slate-900 ring-1 ring-blue-500/15 dark:border-blue-500/50 dark:bg-blue-950/40 dark:text-slate-100"
                  : "border-slate-200/90 bg-white text-slate-900 dark:border-slate-700/80 dark:bg-slate-800/95 dark:text-slate-100",
              ),
        )}
      >
        <div
          className="whitespace-pre-wrap break-words font-sans text-sm leading-relaxed"
          data-testid="sms-body"
        >{message.body}</div>
      </div>

      {/* Per-Message Metadata Row: SIM Badge, Timestamp, Status, Actions */}
      <div
        className={cn(
          "mt-1 flex max-w-[90%] flex-wrap items-center gap-1.5 px-1 text-[11px] text-slate-500 dark:text-slate-400",
          isOutbound ? "justify-end" : "justify-start",
        )}
      >
        {!isOutbound && (
          <SimBadge slot={message.slot} name={simName} data-testid="bubble-sim-badge" />
        )}

        {isOutbound && (
          <div className="flex items-center gap-0.5 opacity-100 transition-opacity sm:opacity-0 sm:group-hover:opacity-100 sm:group-focus-within:opacity-100">
            {onRetry && (
              <button
                type="button"
                onClick={onRetry}
                title="Load failed message into composer to retry"
                className="inline-flex cursor-pointer items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-950/40"
              >
                <RotateCcw className="h-3 w-3" />
                Retry
              </button>
            )}
            <BubbleIconAction
              onClick={onCopy}
              title={copied ? "Copied" : "Copy message"}
              active={copied}
            >
              {copied ? <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" /> : <Copy className="h-3 w-3" />}
            </BubbleIconAction>
            <BubbleIconAction
              onClick={onDelete}
              title="Delete message"
              destructive
            >
              <Trash2 className="h-3 w-3" />
            </BubbleIconAction>
          </div>
        )}

        <span title={formatFullTimestamp(message)} className="tabular-nums">
          {formatBubbleTime(message)}
        </span>

        {isUnread && (
          <span className="inline-flex items-center gap-1 font-medium text-blue-600 dark:text-blue-400">
            <span className="h-1.5 w-1.5 rounded-full bg-blue-600 dark:bg-blue-400" />
            Unread
          </span>
        )}

        {isOutbound && <DeliveryStatus status={message.status} />}

        {isOutbound && (
          <SimBadge slot={message.slot} name={simName} data-testid="bubble-sim-badge" />
        )}

        {!isOutbound && (
          <div className="flex items-center gap-0.5 opacity-100 transition-opacity sm:opacity-0 sm:group-hover:opacity-100 sm:group-focus-within:opacity-100">
            <BubbleIconAction
              onClick={onCopy}
              title={copied ? "Copied" : "Copy message"}
              active={copied}
            >
              {copied ? <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" /> : <Copy className="h-3 w-3" />}
            </BubbleIconAction>
            <BubbleIconAction
              onClick={onToggleRead}
              title={message.is_read ? "Mark as unread" : "Mark as read"}
            >
              {message.is_read ? <Mail className="h-3 w-3" /> : <MailOpen className="h-3 w-3" />}
            </BubbleIconAction>
            <BubbleIconAction
              onClick={onDelete}
              title="Delete message"
              destructive
            >
              <Trash2 className="h-3 w-3" />
            </BubbleIconAction>
          </div>
        )}
      </div>
    </div>
  );
}

function DeliveryStatus({ status }: { status: string }) {
  const label = formatSmsStatus(status);
  if (status === "sent") {
    return (
      <span className="inline-flex items-center gap-0.5 font-medium text-emerald-600 dark:text-emerald-400">
        <CheckCheck className="h-3 w-3" />
        {label}
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className="inline-flex items-center gap-0.5 font-medium text-red-600 dark:text-red-400">
        <AlertCircle className="h-3 w-3" />
        {label}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-0.5 text-slate-400 dark:text-slate-500">
      <Clock className="h-3 w-3" />
      {label}
    </span>
  );
}

function BubbleIconAction({
  onClick,
  title,
  destructive = false,
  active = false,
  children,
}: {
  onClick: () => void;
  title: string;
  destructive?: boolean;
  active?: boolean;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      aria-label={title}
      className={cn(
        "inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md transition-colors",
        destructive
          ? "text-slate-400 hover:bg-red-50 hover:text-red-600 dark:text-slate-500 dark:hover:bg-red-950/40 dark:hover:text-red-400"
          : active
            ? "bg-emerald-50 text-emerald-600 dark:bg-emerald-500/15 dark:text-emerald-400"
            : "text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:text-slate-500 dark:hover:bg-slate-800 dark:hover:text-slate-200",
      )}
    >
      {children}
    </button>
  );
}
