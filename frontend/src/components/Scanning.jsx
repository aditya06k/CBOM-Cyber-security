import { useEffect, useState } from "react";

const STEPS = ["Fetching repository archive", "Filtering source, config and key files", "Matching cryptographic API signatures", "Classifying against NIST guidance", "Building CycloneDX CBOM"];

export default function Scanning({ target }) {
  const [step, setStep] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const start = Date.now();
    const t = setInterval(() => {
      const s = (Date.now() - start) / 1000;
      setElapsed(s);
      setStep(Math.min(STEPS.length - 1, Math.floor(s / 1.6)));
    }, 200);
    return () => clearInterval(t);
  }, []);

  return (
    <div className="mx-auto max-w-xl px-4 py-24">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm" aria-live="polite">
        <div className="flex items-baseline justify-between gap-4">
          <p className="text-sm font-semibold text-slate-900">Scanning</p>
          <p className="tabular font-mono text-xs text-slate-500">{elapsed.toFixed(1)} s</p>
        </div>
        <p className="mt-1 truncate font-mono text-xs text-slate-500">{target}</p>
        <div className="mt-4 h-1 overflow-hidden rounded-full bg-slate-100">
          <div className="animate-indeterminate h-full w-2/5 rounded-full bg-brand" />
        </div>
        <ol className="mt-5 space-y-2.5">
          {STEPS.map((s, i) => (
            <li key={s} className={`flex items-center gap-3 text-sm ${i <= step ? "text-slate-800" : "text-slate-400"}`}>
              <span className={`flex h-4 w-4 items-center justify-center rounded-full text-[10px] ${
                i < step ? "bg-emerald-500 text-white" : i === step ? "border-2 border-brand" : "border border-slate-300"}`}>
                {i < step ? "✓" : ""}
              </span>
              {s}
            </li>
          ))}
        </ol>
        {elapsed > 20 && (
          <p className="mt-5 border-t border-slate-100 pt-4 text-xs leading-relaxed text-slate-500">
            Large repositories take longer, and a sleeping free-tier server needs up to a minute to start. The scan keeps running.
          </p>
        )}
      </div>
    </div>
  );
}
