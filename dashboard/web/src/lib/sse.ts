import { useEffect, useRef } from "react";

export type SSEStatus = "connecting" | "connected" | "disconnected";

const EVENT_TYPES = [
  "router.status",
  "cellular.updated",
  "cellular.switch",
  "sms.updated",
  "automation.executed",
  "monitor.updated",
] as const;

export function useEventStream(
  enabled: boolean,
  onEvent: (eventType: string, data: unknown) => void,
  onStatusChange?: (status: SSEStatus, isReconnect?: boolean) => void,
) {
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;
  const onStatusRef = useRef(onStatusChange);
  onStatusRef.current = onStatusChange;

  useEffect(() => {
    if (!enabled) {
      onStatusRef.current?.("disconnected");
      return;
    }

    let es: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    let hasConnected = false;
    let cancelled = false;

    const connect = () => {
      if (cancelled) return;
      onStatusRef.current?.("connecting");
      es = new EventSource("/api/events");

      es.addEventListener("connected", () => {
        const isReconnect = hasConnected;
        hasConnected = true;
        attempt = 0;
        onStatusRef.current?.("connected", isReconnect);
      });

      for (const evt of EVENT_TYPES) {
        es.addEventListener(evt, (e) => {
          const raw = (e as MessageEvent).data;
          try {
            onEventRef.current(evt, JSON.parse(raw));
          } catch {
            onEventRef.current(evt, raw);
          }
        });
      }

      es.onerror = () => {
        onStatusRef.current?.("disconnected");
        es?.close();
        es = null;
        if (cancelled) return;
        const delay = Math.min(15000, 1000 * Math.pow(2, attempt));
        attempt += 1;
        retryTimer = setTimeout(connect, delay);
      };
    };

    connect();

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      es?.close();
    };
  }, [enabled]);
}
