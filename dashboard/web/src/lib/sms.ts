import type { KeyboardEvent } from "react";
import type { CellularSnapshot, SIMSlotSnapshot } from "@/pages/CellularPage";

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
  created_at?: string;
  updated_at?: string;
}

export interface SMSConversation {
  peer: string;
  isDialable: boolean;
  /** Chronological order: oldest message first, newest message last. */
  messages: SMSMessage[];
  latestMessage: SMSMessage;
  unreadCount: number;
  /** Distinct SIM slots used in this conversation (sorted ascending, e.g. [1], [2], or [1, 2]). */
  slots: (1 | 2)[];
  latestSlot: 1 | 2;
}

export interface SimSlotDisplay {
  slot: 1 | 2;
  label: string;
  name: string;
  carrier: string;
  typeLabel: string;
  registered: boolean | null;
  activeData: boolean;
}

const DIALABLE_RE = /^\+?[0-9]+$/;

export function getMessagePeer(m: SMSMessage): string {
  const raw = m.direction === "inbound" ? m.sender : m.recipient;
  return raw.trim() || "Unknown";
}

export function isDialablePeer(peer: string): boolean {
  return DIALABLE_RE.test(peer.trim());
}

export function normalizeSlot(slot: number): 1 | 2 {
  return slot === 2 ? 2 : 1;
}

export function findEarliestUnreadMessage(messages: SMSMessage[]): SMSMessage | null {
  for (const m of messages) {
    if (!m.is_read) {
      return m;
    }
  }
  return null;
}

export interface VerticalRect {
  top: number;
  bottom: number;
  height: number;
}

/**
 * Returns true when an item has fully appeared in the scroll container's visible viewport.
 * For tall items that exceed the viewport height, returns true once the item's bottom edge
 * has entered the viewport so the user can read through to the end before it marks read.
 */
export function isRectVisibleInContainer(
  item: VerticalRect,
  container: VerticalRect,
  tolerance = 4,
): boolean {
  if (container.height <= 0 || item.height <= 0) {
    return false;
  }
  if (item.height <= container.height) {
    return item.top >= container.top - tolerance && item.bottom <= container.bottom + tolerance;
  }
  return item.bottom <= container.bottom + tolerance && item.bottom > container.top;
}

/**
 * Groups messages (expected newest-first from /api/sms) strictly by peer
 * (contact / sender / recipient) while preserving per-message SIM metadata.
 * Conversations are ordered by latest message descending; messages inside each
 * conversation are ordered chronologically (oldest first, newest last).
 */
export function groupMessagesByPeer(messages: SMSMessage[]): SMSConversation[] {
  const map = new Map<string, SMSMessage[]>();
  for (const m of messages) {
    const peer = getMessagePeer(m);
    const list = map.get(peer);
    if (list) {
      list.push(m);
    } else {
      map.set(peer, [m]);
    }
  }

  const threads: SMSConversation[] = [];
  for (const [peer, newestFirst] of map.entries()) {
    const latestMessage = newestFirst[0];
    const chronological = [...newestFirst].reverse();
    const slotSet = new Set<1 | 2>();
    let unreadCount = 0;
    for (const m of chronological) {
      slotSet.add(normalizeSlot(m.slot));
      if (!m.is_read) {
        unreadCount++;
      }
    }
    const slots = Array.from(slotSet).sort((a, b) => a - b);
    threads.push({
      peer,
      isDialable: isDialablePeer(peer),
      messages: chronological,
      latestMessage,
      unreadCount,
      slots,
      latestSlot: normalizeSlot(latestMessage.slot),
    });
  }

  return threads;
}

export function buildSimDisplayMap(
  snapshot: CellularSnapshot | null | undefined,
  messages: SMSMessage[],
): Record<1 | 2, SimSlotDisplay> {
  const historicalNames: Partial<Record<1 | 2, string>> = {};
  for (const m of messages) {
    const slot = normalizeSlot(m.slot);
    if (!historicalNames[slot] && m.sim_name?.trim()) {
      historicalNames[slot] = m.sim_name.trim();
    }
  }

  const fromSnapshot = (slot: 1 | 2): SimSlotDisplay => {
    const snapSlot: SIMSlotSnapshot | undefined = snapshot?.slots?.find((s) => s.slot === slot);
    const friendly = snapSlot?.friendly_name?.trim() || "";
    const carrier = snapSlot?.carrier?.trim() || "";
    const name = friendly || carrier || historicalNames[slot] || "";
    return {
      slot,
      label: `SIM ${slot}`,
      name,
      carrier,
      typeLabel: snapSlot?.type_label || "",
      registered: snapshot?.available && snapSlot ? snapSlot.registered : null,
      activeData: Boolean(snapSlot?.active_data),
    };
  };

  return {
    1: fromSnapshot(1),
    2: fromSnapshot(2),
  };
}

export function resolveMessageSimName(
  m: SMSMessage,
  simMap: Record<1 | 2, SimSlotDisplay>,
): string {
  const own = m.sim_name?.trim();
  if (own) return own;
  return simMap[normalizeSlot(m.slot)].name;
}

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  const navWithUAData = navigator as Navigator & { userAgentData?: { platform?: string } };
  const platform = navWithUAData.userAgentData?.platform || navigator.platform || "";
  if (/mac|iphone|ipad|ipod/i.test(platform)) return true;
  return /Macintosh|Mac OS X/i.test(navigator.userAgent || "");
}

/**
 * Matches Cmd+Enter on macOS and Ctrl+Enter on all other platforms,
 * ignoring IME composition events (e.g., CJK input).
 */
export function isSendShortcut(e: KeyboardEvent<HTMLElement>, isMac: boolean): boolean {
  if (e.nativeEvent.isComposing || e.keyCode === 229) return false;
  if (e.key !== "Enter" || e.altKey) return false;
  return isMac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
}

export function getMessageDate(m: SMSMessage): Date | null {
  if (m.received_at) {
    const d = new Date(m.received_at);
    if (!Number.isNaN(d.getTime())) return d;
  }
  if (m.router_timestamp) {
    const normalized = m.router_timestamp.replace(" ", "T");
    const d = new Date(normalized);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return null;
}

export function getCalendarDayKey(d: Date | null): string {
  if (!d) return "unknown";
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function isSameDay(a: Date, b: Date): boolean {
  return (
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate()
  );
}

function isYesterday(d: Date, now: Date): boolean {
  const y = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  return isSameDay(d, y);
}

function formatClockTime(d: Date): string {
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

const fmtWeekdayShort = new Intl.DateTimeFormat("en-US", { weekday: "short" });
const fmtMonthDay = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric" });
const fmtWeekdayMonthDay = new Intl.DateTimeFormat("en-US", { weekday: "short", month: "short", day: "numeric" });
const fmtMonthDayYear = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric" });

export function formatConversationTime(m: SMSMessage, now = new Date()): string {
  const d = getMessageDate(m);
  if (!d) return m.router_timestamp || "";
  if (isSameDay(d, now)) {
    return formatClockTime(d);
  }
  if (isYesterday(d, now)) {
    return "Yesterday";
  }
  const diffDays = Math.floor(
    (new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() -
      new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()) /
      86_400_000,
  );
  if (diffDays > 0 && diffDays < 7) {
    return fmtWeekdayShort.format(d);
  }
  if (d.getFullYear() === now.getFullYear()) {
    return fmtMonthDay.format(d);
  }
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

export function formatBubbleTime(m: SMSMessage): string {
  const d = getMessageDate(m);
  if (!d) {
    if (m.router_timestamp && m.router_timestamp.length >= 16) {
      return m.router_timestamp.slice(11, 16);
    }
    return m.router_timestamp || "";
  }
  return formatClockTime(d);
}

export function formatFullTimestamp(m: SMSMessage): string {
  const d = getMessageDate(m);
  const localStr = d
    ? `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${formatClockTime(d)}:${String(d.getSeconds()).padStart(2, "0")}`
    : "";
  if (m.router_timestamp && localStr && m.router_timestamp !== localStr) {
    return `${localStr} (Router: ${m.router_timestamp})`;
  }
  return localStr || m.router_timestamp || m.received_at;
}

export function formatDateDivider(d: Date, now = new Date()): string {
  if (isSameDay(d, now)) return "Today";
  if (isYesterday(d, now)) return "Yesterday";
  if (d.getFullYear() === now.getFullYear()) {
    return fmtWeekdayMonthDay.format(d);
  }
  return fmtMonthDayYear.format(d);
}

export function formatPreviewText(body: string): string {
  return body.replace(/\s+/g, " ").trim() || "(Empty message)";
}

const AVATAR_TONES = [
  "bg-blue-100 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300",
  "bg-violet-100 text-violet-700 dark:bg-violet-500/20 dark:text-violet-300",
  "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300",
  "bg-sky-100 text-sky-700 dark:bg-sky-500/20 dark:text-sky-300",
  "bg-amber-100 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300",
  "bg-rose-100 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300",
  "bg-teal-100 text-teal-700 dark:bg-teal-500/20 dark:text-teal-300",
  "bg-indigo-100 text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300",
];

export interface PeerAvatarMeta {
  kind: "initials" | "phone";
  label: string;
  toneClass: string;
}

export function getPeerAvatarMeta(peer: string): PeerAvatarMeta {
  const trimmed = peer.trim();
  let hash = 0;
  for (let i = 0; i < trimmed.length; i++) {
    hash = (hash * 31 + trimmed.charCodeAt(i)) | 0;
  }
  const toneClass = AVATAR_TONES[Math.abs(hash) % AVATAR_TONES.length];

  if (!trimmed || trimmed === "Unknown" || DIALABLE_RE.test(trimmed)) {
    return { kind: "phone", label: "", toneClass };
  }

  const cleaned = trimmed.replace(/^[^A-Za-z0-9\u4e00-\u9fff]+/, "");
  const words = cleaned.split(/[\s_-]+/).filter(Boolean);
  let label = "";
  if (words.length >= 2) {
    label = (Array.from(words[0])[0] || "") + (Array.from(words[1])[0] || "");
  } else {
    label = Array.from(cleaned || trimmed)
      .slice(0, 2)
      .join("");
  }

  return {
    kind: "initials",
    label: label.toUpperCase(),
    toneClass,
  };
}
