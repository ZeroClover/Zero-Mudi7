import { memo, useMemo } from "react";

export interface SignalSample {
  timestamp: string;
  rsrp: number | null;
  rsrq: number | null;
  sinr: number | null;
  rssi: number | null;
}

const WIDTH = 560;
const HEIGHT = 140;
const PAD = 24;

function buildPath(samples: SignalSample[], pick: (s: SignalSample) => number | null, minV: number, maxV: number) {
  const pts: string[] = [];
  const n = Math.max(1, samples.length - 1);
  for (let idx = 0; idx < samples.length; idx++) {
    const v = pick(samples[idx]);
    if (v === null || Number.isNaN(v)) continue;
    const x = PAD + (idx / n) * (WIDTH - PAD * 2);
    const clamped = Math.max(minV, Math.min(maxV, v));
    const y = HEIGHT - PAD - ((clamped - minV) / (maxV - minV)) * (HEIGHT - PAD * 2);
    pts.push(`${pts.length === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`);
  }
  return pts.join(" ");
}

export const SignalChart = memo(function SignalChart({
  samples,
  title,
}: {
  samples: SignalSample[];
  title: string;
}) {
  const { rsrpPath, sinrPath, rsrqPath } = useMemo(
    () => ({
      rsrpPath: buildPath(samples, (s) => s.rsrp, -130, -50),
      sinrPath: buildPath(samples, (s) => s.sinr, -10, 35),
      rsrqPath: buildPath(samples, (s) => s.rsrq, -25, -3),
    }),
    [samples],
  );

  const latest = samples[samples.length - 1];

  return (
    <div className="rounded-lg border border-slate-200/90 bg-white p-3 shadow-xs dark:border-slate-800 dark:bg-slate-950/60 dark:shadow-none">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium text-slate-700 dark:text-slate-300">{title}</span>
        <div className="flex items-center gap-3 text-[11px]">
          <span className="text-blue-600 dark:text-blue-400">RSRP: {latest?.rsrp ?? "N/A"} dBm</span>
          <span className="text-emerald-600 dark:text-emerald-400">SINR: {latest?.sinr ?? "N/A"} dB</span>
          <span className="text-amber-600 dark:text-amber-400">RSRQ: {latest?.rsrq ?? "N/A"} dB</span>
        </div>
      </div>
      {samples.length === 0 ? (
        <div className="flex h-28 items-center justify-center text-xs text-slate-500">
          Waiting for signal samples...
        </div>
      ) : (
        <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="h-32 w-full overflow-visible">
          <line x1={PAD} y1={PAD} x2={WIDTH - PAD} y2={PAD} stroke="var(--chart-grid)" strokeDasharray="3 3" />
          <line x1={PAD} y1={HEIGHT / 2} x2={WIDTH - PAD} y2={HEIGHT / 2} stroke="var(--chart-grid)" strokeDasharray="3 3" />
          <line x1={PAD} y1={HEIGHT - PAD} x2={WIDTH - PAD} y2={HEIGHT - PAD} stroke="var(--chart-baseline)" />
          {rsrpPath && <path d={rsrpPath} fill="none" stroke="var(--chart-rsrp)" strokeWidth="2" />}
          {sinrPath && <path d={sinrPath} fill="none" stroke="var(--chart-sinr)" strokeWidth="2" />}
          {rsrqPath && <path d={rsrqPath} fill="none" stroke="var(--chart-rsrq)" strokeWidth="1.5" strokeDasharray="4 2" />}
        </svg>
      )}
    </div>
  );
});
