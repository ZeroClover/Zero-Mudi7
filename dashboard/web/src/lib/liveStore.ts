import { useSyncExternalStore } from "react";
import { apiFetch } from "@/lib/api";
import type { SSEStatus } from "@/lib/sse";
import type { CellularSnapshot } from "@/pages/CellularPage";
import type { RouterPoolStatus } from "@/pages/RouterSettingsPage";

interface LiveState {
  sseStatus: SSEStatus;
  poolStatus: RouterPoolStatus | null;
  cellularSnap: CellularSnapshot | null;
  simNamesKey: string;
  failoverEnabled: boolean;
  smsNonce: number;
  rulesNonce: number;
  monitorsNonce: number;
  monitorsCrudNonce: number;
}

const listeners = new Set<() => void>();
let completedSyncTimer: ReturnType<typeof setTimeout> | null = null;

function syncCompletedSwitchTimer(poolStatus: RouterPoolStatus | null) {
  if (completedSyncTimer !== null) {
    clearTimeout(completedSyncTimer);
    completedSyncTimer = null;
  }
  if (poolStatus?.switch_status?.state === "completed") {
    completedSyncTimer = setTimeout(() => {
      completedSyncTimer = null;
      if (state.poolStatus?.switch_status?.state === "completed") {
        void refreshLiveInitialState();
      }
    }, 6500);
  }
}

let state: LiveState = {
  sseStatus: "disconnected",
  poolStatus: null,
  cellularSnap: null,
  simNamesKey: "",
  failoverEnabled: false,
  smsNonce: 0,
  rulesNonce: 0,
  monitorsNonce: 0,
  monitorsCrudNonce: 0,
};

function emit() {
  for (const fn of listeners) fn();
}

function patch(next: Partial<LiveState>) {
  state = { ...state, ...next };
  emit();
}

function computeSimNamesKey(snap: CellularSnapshot | null): string {
  if (!snap?.slots?.length) return "";
  return snap.slots
    .map(
      (s) =>
        `${s.slot}:${(s.friendly_name || "").trim()}:${(s.carrier || "").trim()}:${s.active_data ? 1 : 0}:${s.iccid && !s.msisdn ? 1 : 0}`,
    )
    .join("|");
}

export function setLiveSseStatus(sseStatus: SSEStatus, isReconnect?: boolean) {
  if (state.sseStatus !== sseStatus) patch({ sseStatus });
  if (sseStatus === "connected" && isReconnect) {
    void refreshLiveInitialState();
  }
}

export function setLivePoolStatus(poolStatus: RouterPoolStatus | null) {
  patch({ poolStatus });
  syncCompletedSwitchTimer(poolStatus);
}

export function setLiveCellularSnapshot(cellularSnap: CellularSnapshot | null) {
  patch({
    cellularSnap,
    simNamesKey: computeSimNamesKey(cellularSnap),
    failoverEnabled: Boolean(cellularSnap?.failover?.enable_switch),
  });
}

export async function refreshLiveInitialState(): Promise<void> {
  try {
    const [poolStatus, cellularSnap] = await Promise.all([
      apiFetch<RouterPoolStatus>("/api/router/status"),
      apiFetch<CellularSnapshot>("/api/cellular/snapshot"),
    ]);
    patch({
      poolStatus,
      cellularSnap,
      simNamesKey: computeSimNamesKey(cellularSnap),
      failoverEnabled: Boolean(cellularSnap?.failover?.enable_switch),
    });
    syncCompletedSwitchTimer(poolStatus);
  } catch {
    // Ignore if session expired
  }
}

export function handleLiveEvent(eventType: string, data: unknown) {
  switch (eventType) {
    case "router.status":
      setLivePoolStatus(data as RouterPoolStatus);
      break;
    case "cellular.updated":
      setLiveCellularSnapshot(data as CellularSnapshot);
      break;
    case "cellular.switch":
      void refreshLiveInitialState();
      break;
    case "sms.updated":
      patch({ smsNonce: state.smsNonce + 1 });
      break;
    case "automation.executed":
      patch({ rulesNonce: state.rulesNonce + 1 });
      break;
    case "monitor.updated": {
      const action = (data as { action?: string } | null)?.action;
      const isCrud =
        action === "created" || action === "updated" || action === "deleted" || action === "reloaded";
      patch({
        monitorsNonce: state.monitorsNonce + 1,
        monitorsCrudNonce: isCrud ? state.monitorsCrudNonce + 1 : state.monitorsCrudNonce,
      });
      break;
    }
  }
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

export function useLiveSelector<T>(selector: (s: LiveState) => T): T {
  return useSyncExternalStore(
    subscribe,
    () => selector(state),
    () => selector(state),
  );
}

export function getLiveCellularSnapshot(): CellularSnapshot | null {
  return state.cellularSnap;
}
