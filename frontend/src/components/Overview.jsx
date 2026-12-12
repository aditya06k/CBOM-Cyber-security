import { CLASSES, CLASS_ORDER, LEVELS, fmtMs, plural } from "../lib/meta";
import { Card, ClassBadge, LevelBadge, ScoreBar } from "./ui";

function RiskGauge({ score, level }) {
  const r = 52, c = Math.PI * r; // half circle
  const color = LEVELS[level]?.color ?? "#15803d";
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 128 76" className="w-48" role="img" aria-label={`Risk score ${score} out of 100`}>
        <path d="M12 68 A52 52 0 0 1 116 68" fill="none" stroke="#eef2f6" strokeWidth="10" strokeLinecap="round" />
        <path d="M12 68 A52 52 0 0 1 116 68" fill="none" stroke={color} strokeWidth="10" strokeLinecap="round"
          strokeDasharray={`${(c * score) / 100} ${c}`} />
        <text x="64" y="60" textAnchor="middle" className="fill-slate-900" style={{ font: "600 26px Inter, sans-serif" }}>{score}</text>
        <text x="64" y="73" textAnchor="middle" className="fill-slate-400" style={{ font: "500 8px Inter, sans-serif" }}>OUT OF 100</text>
      </svg>
      <LevelBadge level={level} className="mt-2" />
    </div>
  );
}

function Kpi({ label, value, hint, accent }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
      <p className="text-xs font-medium text-slate-500">{label}</p>
      <p className="tabular mt-1.5 text-2xl font-semibold tracking-tight" style={{ color: accent ?? "#0f172a" }}>{value}</p>
      {hint && <p className="mt-0.5 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

export default function Overview({ report, onOpen }) {
  const { summary: s, scan, components, libraries } = report;
  const active = components.filter((c) => !c.informational);
  const maxOcc = Math.max(1, ...CLASS_ORDER.map((k) => s.counts[k]?.occurrences ?? 0));
  const qv = s.counts.quantum_vulnerable;

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Kpi label="Algorithms in use" value={s.algorithms_found} hint={plural(s.total_occurrences, "confirmed usage")} />
        <Kpi label="Quantum-vulnerable" value={qv.components} hint={plural(qv.occurrences, "usage")} accent={qv.components ? "#b91c1c" : undefined} />
        <Kpi label="Need migration" value={s.needs_migration} hint="Vulnerable, weak or exposed keys" accent={s.needs_migration ? "#c2410c" : undefined} />
        <Kpi label="Quantum readiness" value={s.quantum_readiness == null ? "—" : `${s.quantum_readiness}%`}
          hint="Share of usages already quantum-safe" accent={s.quantum_readiness >= 70 ? "#047857" : undefined} />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Overall risk" subtitle="70% worst finding + 30% mean of top five">
          <RiskGauge score={s.risk_score} level={s.risk_level} />
          <dl className="mt-5 space-y-2 border-t border-slate-100 pt-4 text-sm">
            <div className="flex justify-between"><dt className="text-slate-500">Nearest NIST deadline</dt><dd className="font-medium text-slate-900">{s.nearest_deadline ?? "None"}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-500">PQC-capable libraries</dt><dd className="font-medium text-slate-900">{s.pq_libraries} of {libraries.length}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-500">Informational mentions</dt><dd className="font-medium text-slate-900">{s.mentions.toLocaleString()}</dd></div>
          </dl>
        </Card>

        <Card title="Usages by NIST classification" subtitle="Confirmed usages, excluding comments and docs" className="lg:col-span-2">
          <ul className="space-y-3.5">
            {CLASS_ORDER.map((k) => {
              const n = s.counts[k]?.occurrences ?? 0;
              const comps = s.counts[k]?.components ?? 0;
              return (
                <li key={k} className="grid grid-cols-[8.5rem_1fr_4.5rem] sm:grid-cols-[11rem_1fr_5.5rem] items-center gap-3 text-sm" title={`${CLASSES[k].label}: ${n} usages across ${comps} algorithms`}>
                  <span className="flex items-center gap-2 text-slate-700">
                    <span className="h-2.5 w-2.5 rounded-sm" style={{ background: CLASSES[k].color }} />{CLASSES[k].label}
                  </span>
                  <div className="h-5 rounded bg-slate-50">
                    {n > 0 && <div className="h-full rounded-r" style={{ width: `${Math.max(1.5, (n / maxOcc) * 100)}%`, background: CLASSES[k].color, opacity: 0.85 }} />}
                  </div>
                  <span className="tabular text-right text-slate-900"><b className="font-semibold">{n.toLocaleString()}</b> <span className="text-xs text-slate-400">· {comps} alg</span></span>
                </li>
              );
            })}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-5">
        <Card title="Top risks" subtitle="Highest-scoring algorithms" className="lg:col-span-3" bodyClass="">
          {active.filter((c) => c.risk_score > 0).length === 0 ? (
            <p className="p-5 text-sm text-slate-500">No risky cryptography detected with sufficient confidence.</p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {active.filter((c) => c.risk_score > 0).slice(0, 6).map((c) => (
                <li key={c.id}>
                  <button onClick={() => onOpen(c)} className="flex w-full items-center gap-4 px-5 py-3 text-left hover:bg-slate-50">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-900">{c.name}</span>
                        <ClassBadge value={c.classification} short />
                      </div>
                      <p className="mt-0.5 truncate text-xs text-slate-500">→ {c.replacement}</p>
                    </div>
                    <span className="hidden text-xs text-slate-500 sm:block">{plural(c.occurrences, "usage")}</span>
                    <ScoreBar score={c.risk_score} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="File hotspots" subtitle="Files with the most severe findings" className="lg:col-span-2" bodyClass="">
          {s.hotspots.length === 0 ? <p className="p-5 text-sm text-slate-500">No hotspots.</p> : (
            <ul className="divide-y divide-slate-100">
              {s.hotspots.slice(0, 6).map((h) => (
                <li key={h.file} className="px-5 py-2.5">
                  <p className="truncate font-mono text-xs text-slate-800" title={h.file}>{h.file}</p>
                  <p className="mt-0.5 truncate text-xs text-slate-500">{h.algorithms.join(", ")} · {plural(h.findings, "finding")}</p>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Scan details">
        <dl className="grid gap-x-8 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
          {[
            ["Target", scan.target],
            ["Source", scan.ref ? `${scan.source} · ${scan.ref}` : scan.source],
            ["Files scanned", scan.files_scanned.toLocaleString()],
            ["Scan time", `${fmtMs(scan.timing_ms.total)} (fetch ${fmtMs(scan.timing_ms.fetch)}, analysis ${fmtMs(scan.timing_ms.analysis)})`],
          ].map(([k, v]) => (
            <div key={k} className="min-w-0"><dt className="text-xs text-slate-500">{k}</dt><dd className="mt-0.5 truncate font-medium text-slate-900" title={v}>{v}</dd></div>
          ))}
        </dl>
        {Object.keys(scan.languages).length > 0 && (
          <div className="mt-4 flex flex-wrap gap-1.5 border-t border-slate-100 pt-4">
            {Object.entries(scan.languages).map(([lang, n]) => (
              <span key={lang} className="rounded-md bg-slate-100 px-2 py-0.5 text-xs text-slate-700">{lang} <span className="text-slate-400">{n}</span></span>
            ))}
          </div>
        )}
        {(scan.truncated || scan.skipped_large_files > 0) && (
          <p className="mt-3 text-xs text-amber-700">
            {scan.truncated && "Repository exceeded scan limits; results are partial. "}
            {scan.skipped_large_files > 0 && `${scan.skipped_large_files} oversized files were skipped.`}
          </p>
        )}
      </Card>
    </div>
  );
}
