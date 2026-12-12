import { CLASSES, LEVELS } from "../lib/meta";

export function Card({ title, subtitle, action, children, className = "", bodyClass = "p-5" }) {
  return (
    <section className={`print-break min-w-0 rounded-xl border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.04)] ${className}`}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-4 border-b border-slate-100 px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function ClassBadge({ value, short = false }) {
  const c = CLASSES[value] ?? CLASSES.needs_review;
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${c.bg} ${c.text} ${c.ring}`}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: c.color }} />
      {short ? c.short : c.label}
    </span>
  );
}

export function LevelBadge({ level, className = "" }) {
  const l = LEVELS[level] ?? LEVELS.none;
  return <span className={`inline-flex rounded-md px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${l.bg} ${l.text} ${className}`}>{l.label}</span>;
}

export function ScoreBar({ score }) {
  const color = score >= 85 ? "#b91c1c" : score >= 65 ? "#c2410c" : score >= 40 ? "#ca8a04" : score > 0 ? "#16a34a" : "#cbd5e1";
  return (
    <div className="flex items-center gap-2">
      <span className="tabular w-7 text-right text-sm font-semibold text-slate-900">{score}</span>
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-100">
        <div className="h-full rounded-full" style={{ width: `${Math.max(score, 2)}%`, background: color }} />
      </div>
    </div>
  );
}

export function ConfidenceDots({ value }) {
  const n = { high: 3, medium: 2, low: 1 }[value] ?? 1;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-slate-600" title={`${value} confidence`}>
      <span className="inline-flex gap-0.5">
        {[1, 2, 3].map((i) => <span key={i} className={`h-2 w-1 rounded-sm ${i <= n ? "bg-slate-700" : "bg-slate-200"}`} />)}
      </span>
      <span className="capitalize">{value}</span>
    </span>
  );
}

// eslint-disable-next-line react-refresh/only-export-components -- icon map, stable across reloads
export const Icon = {
  Shield: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" {...p}>
      <path d="M12 3l7 2.8v5.4c0 4.4-3 8.2-7 9.4-4-1.2-7-5-7-9.4V5.8L12 3z" /><path d="M9 12l2 2 4-4.2" />
    </svg>
  ),
  Github: (p) => (
    <svg viewBox="0 0 24 24" fill="currentColor" {...p}>
      <path d="M12 2C6.5 2 2 6.6 2 12.2c0 4.5 2.9 8.3 6.8 9.7.5.1.7-.2.7-.5v-1.7c-2.8.6-3.4-1.4-3.4-1.4-.5-1.2-1.1-1.5-1.1-1.5-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.6 2.4 1.1 2.9.9.1-.7.4-1.1.6-1.4-2.2-.3-4.6-1.1-4.6-5 0-1.1.4-2 1-2.7-.1-.3-.4-1.3.1-2.7 0 0 .8-.3 2.8 1 .8-.2 1.7-.3 2.5-.3s1.7.1 2.5.3c1.9-1.3 2.8-1 2.8-1 .5 1.4.2 2.4.1 2.7.6.7 1 1.6 1 2.7 0 3.9-2.4 4.7-4.6 5 .4.3.7.9.7 1.9v2.8c0 .3.2.6.7.5 4-1.4 6.8-5.2 6.8-9.7C22 6.6 17.5 2 12 2z" />
    </svg>
  ),
  Upload: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" {...p}>
      <path d="M12 16V4m0 0l-4.5 4.5M12 4l4.5 4.5" /><path d="M4 15v3a2 2 0 002 2h12a2 2 0 002-2v-3" />
    </svg>
  ),
  Download: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" {...p}>
      <path d="M12 4v12m0 0l-4.5-4.5M12 16l4.5-4.5" /><path d="M4 18v1a1 1 0 001 1h14a1 1 0 001-1v-1" />
    </svg>
  ),
  Search: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" {...p}>
      <circle cx="11" cy="11" r="6.5" /><path d="M20 20l-4.2-4.2" />
    </svg>
  ),
  X: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" {...p}><path d="M6 6l12 12M18 6L6 18" /></svg>
  ),
  Spark: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" {...p}>
      <path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3z" />
    </svg>
  ),
  Chevron: (p) => (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" {...p}><path d="M9 6l6 6-6 6" /></svg>
  ),
};
