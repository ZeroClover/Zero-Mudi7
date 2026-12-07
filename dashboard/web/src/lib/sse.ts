import { useEffect, useRef, useState } from "react";

export type SSEStatus = "connecting" | "connected" | "disconnected";

export function useEventStream(
  enabled: boolean,
  onEvent: (eventType: string, data: unknown) => void,
) {
  const [status, setStatus] = useState<SSEStatus>("disconnected");
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled) {
      setStatus("disconnected");
      return;
    }

    let es: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    let cancelled = false;

    const eventTypes = [
      "connected",
      "router.status",
      "cellular.updated",
      "cellular.switch",
      "sms.updated",
      "automation.executed",
      "monitor.updated",
    ];

    const connect = () => {
      if (cancelled) return;
      setStatus("connecting");
      es = new EventSource("/api/events");

      es.addEventListener("connected", () => {
        attempt = 0;
        setStatus("connected");
      });

      for (const evt of eventTypes) {
        if (evt === "connected") continue;
        es.addEventListener(evt, (e) => {
          try {
            const parsed = JSON.parse((e as MessageEvent).data);
            onEventRef.current(evt, parsed);
          } catch {
            onEventRef.current(evt, (e as MessageEvent).data);
          }
        });
      }

      es.onerror = () => {
        setStatus("disconnected");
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

  return status;
}
