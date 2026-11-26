export interface SignalSample {
  timestamp: string;
  rsrp: number | null;
  rsrq: number | null;
  sinr: number | null;
  rssi: number | null;
}

export function SignalChart({ samples, title }: { samples: SignalSample[]; title: string }) {
  const width = 560;
  const height = 140;
  const pad = 24;

  const buildPath = (vals: (number | null)[], minV: number, maxV: number) => {
    const pts: string[] = [];
    const n = Math.max(1, vals.length - 1);
    vals.forEach((v, idx) => {
      if (v === null || Number.isNaN(v)) return;
      const x = pad + (idx / n) * (width - pad * 2);
      const clamped = Math.max(minV, Math.min(maxV, v));
      const y = height - pad - ((clamped - minV) / (maxV - minV)) * (height - pad * 2);
      pts.push(`${pts.length === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`);
    });
    return pts.join(" ");
  };

  const rsrpPath = buildPath(samples.map((s) => s.rsrp), -130, -50);
  const sinrPath = buildPath(samples.map((s) => s.sinr), -10, 35);
  const rsrqPath = buildPath(samples.map((s) => s.rsrq), -25, -3);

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
        <svg viewBox={`0 0 ${width} ${height}`} className="h-32 w-full overflow-visible">
          <line x1={pad} y1={pad} x2={width - pad} y2={pad} stroke="var(--chart-grid)" strokeDasharray="3 3" />
          <line x1={pad} y1={height / 2} x2={width - pad} y2={height / 2} stroke="var(--chart-grid)" strokeDasharray="3 3" />
          <line x1={pad} y1={height - pad} x2={width - pad} y2={height - pad} stroke="var(--chart-baseline)" />
          {rsrpPath && <path d={rsrpPath} fill="none" stroke="var(--chart-rsrp)" strokeWidth="2" />}
          {sinrPath && <path d={sinrPath} fill="none" stroke="var(--chart-sinr)" strokeWidth="2" />}
          {rsrqPath && <path d={rsrqPath} fill="none" stroke="var(--chart-rsrq)" strokeWidth="1.5" strokeDasharray="4 2" />}
        </svg>
      )}
    </div>
  );
}
