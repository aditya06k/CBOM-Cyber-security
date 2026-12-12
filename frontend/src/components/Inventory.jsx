import { useMemo, useState } from "react";
import { CLASSES, CLASS_ORDER, PRIMITIVES, plural } from "../lib/meta";
import { Card, ClassBadge, ConfidenceDots, Icon, ScoreBar } from "./ui";

const COLUMNS = [
  ["name", "Algorithm"], ["classification", "Classification"], ["risk_score", "Risk"],
  ["occurrences", "Usages"], ["files", "Files"], ["confidence", "Confidence"],
];
const CONF = { high: 3, medium: 2, low: 1 };

export default function Inventory({ report, onOpen }) {
  const [query, setQuery] = useState("");
  const [cls, setCls] = useState("all");
  const [showInfo, setShowInfo] = useState(false);
  const [sort, setSort] = useState({ key: "risk_score", dir: -1 });

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = report.components.filter((c) =>
      (showInfo || !c.informational) &&
      (cls === "all" || c.classification === cls) &&
      (!q || c.name.toLowerCase().includes(q) || c.family.toLowerCase().includes(q) || c.file_list.some((f) => f.toLowerCase().includes(q))));
    const val = (c) => sort.key === "confidence" ? CONF[c.confidence] : sort.key === "classification" ? -CLASS_ORDER.indexOf(c.classification) : c[sort.key];
    return [...list].sort((a, b) => {
      const x = val(a), y = val(b);
      return (typeof x === "string" ? x.localeCompare(y) : x - y) * sort.dir || b.risk_score - a.risk_score;
    });
  }, [report.components, query, cls, showInfo, sort]);

  const infoCount = report.components.filter((c) => c.informational).length;
  const toggleSort = (key) => setSort((s) => ({ key, dir: s.key === key ? -s.dir : key === "name" ? 1 : -1 }));

  return (
    <Card bodyClass="">
      <div className="flex flex-col gap-3 border-b border-slate-100 p-4 lg:flex-row lg:items-center">
        <div className="relative lg:w-72">
          <Icon.Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by algorithm or file"
            className="h-9 w-full rounded-lg border border-slate-300 pl-9 pr-3 text-sm outline-none focus:border-brand focus:ring-4 focus:ring-brand/10" />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {["all", ...CLASS_ORDER].map((k) => (
            <button key={k} onClick={() => setCls(k)}
              className={`h-8 rounded-lg px-3 text-xs font-medium transition ${cls === k ? "bg-slate-900 text-white" : "bg-slate-100 text-slate-700 hover:bg-slate-200"}`}>
              {k === "all" ? "All" : CLASSES[k].label}
            </button>
          ))}
        </div>
        {infoCount > 0 && (
          <label className="flex items-center gap-2 text-xs text-slate-600 lg:ml-auto">
            <input type="checkbox" checked={showInfo} onChange={(e) => setShowInfo(e.target.checked)} className="accent-[#2f5bea]" />
            Show {infoCount} mention-only
          </label>
        )}
      </div>

      <div className="scrollbar-thin overflow-x-auto">
        <table className="w-full min-w-[760px] text-sm">
          <thead>
            <tr className="border-b border-slate-100 bg-slate-50/70 text-left text-xs font-medium text-slate-500">
              {COLUMNS.map(([key, label]) => (
                <th key={key} className="px-4 py-2.5 font-medium">
                  <button onClick={() => toggleSort(key)} className="inline-flex items-center gap-1 hover:text-slate-900">
                    {label}<span className="text-[10px]">{sort.key === key ? (sort.dir > 0 ? "▲" : "▼") : ""}</span>
                  </button>
                </th>
              ))}
              <th className="px-4 py-2.5 font-medium">NIST replacement</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.map((c) => (
              <tr key={c.id} onClick={() => onOpen(c)} className={`cursor-pointer hover:bg-slate-50 ${c.informational ? "opacity-60" : ""}`}>
                <td className="px-4 py-3">
                  <p className="font-semibold text-slate-900">{c.name}</p>
                  <p className="text-xs text-slate-500">{PRIMITIVES[c.primitive]}</p>
                </td>
                <td className="px-4 py-3"><ClassBadge value={c.classification} /></td>
                <td className="px-4 py-3"><ScoreBar score={c.risk_score} /></td>
                <td className="tabular px-4 py-3 text-slate-800">
                  {c.occurrences.toLocaleString()}
                  {c.mentions > 0 && <span className="ml-1 text-xs text-slate-400">+{c.mentions}</span>}
                </td>
                <td className="tabular px-4 py-3 text-slate-800">{c.files}</td>
                <td className="px-4 py-3"><ConfidenceDots value={c.confidence} /></td>
                <td className="max-w-[16rem] px-4 py-3 text-xs text-slate-600"><span className="line-clamp-2">{c.replacement || "—"}</span></td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={7} className="px-4 py-10 text-center text-sm text-slate-500">No algorithms match the current filters.</td></tr>
            )}
          </tbody>
        </table>
      </div>
      <p className="border-t border-slate-100 px-4 py-2.5 text-xs text-slate-500">
        {plural(rows.length, "algorithm")} shown. “+n” counts mentions in comments, strings or docs, which are not scored.
      </p>
    </Card>
  );
}

export function Drawer({ component: c, onClose }) {
  const [onlyConfirmed, setOnlyConfirmed] = useState(true);
  if (!c) return null;
  const evidence = c.evidence.filter((e) => !onlyConfirmed || e.confidence !== "low" || c.informational);
  return (
    <div className="no-print fixed inset-0 z-40 flex justify-end bg-slate-900/30" onClick={onClose}>
      <aside role="dialog" aria-modal="true" aria-label={`${c.name} details`} onClick={(e) => e.stopPropagation()}
        className="animate-drawer flex h-full w-full max-w-2xl flex-col bg-white shadow-2xl">
        <header className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-semibold text-slate-900">{c.name}</h2>
              <ClassBadge value={c.classification} />
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{c.family} · {PRIMITIVES[c.primitive]} · NIST quantum level {c.quantum_level}</p>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100" aria-label="Close"><Icon.X className="h-5 w-5" /></button>
        </header>

        <div className="scrollbar-thin flex-1 space-y-6 overflow-y-auto px-6 py-5">
          <div className="grid grid-cols-3 gap-3">
            {[["Risk score", c.risk_score], ["Usages", c.occurrences], ["Files", c.files]].map(([k, v]) => (
              <div key={k} className="rounded-lg bg-slate-50 p-3"><p className="text-xs text-slate-500">{k}</p><p className="tabular text-xl font-semibold text-slate-900">{v}</p></div>
            ))}
          </div>

          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Assessment</h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-700">{c.rationale}</p>
            {c.notes.map((n) => <p key={n} className="mt-2 rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-800">{n}</p>)}
            <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
              <div><dt className="text-xs text-slate-500">NIST status</dt><dd className="text-slate-900">{c.status}</dd></div>
              <div><dt className="text-xs text-slate-500">Deadline</dt><dd className="text-slate-900">{c.deadline ?? "—"}</dd></div>
              <div className="sm:col-span-2"><dt className="text-xs text-slate-500">Recommended replacement</dt><dd className="font-medium text-slate-900">{c.replacement || "No change required"}</dd></div>
              <div className="sm:col-span-2"><dt className="text-xs text-slate-500">References</dt><dd className="text-slate-700">{c.standards.join(" · ")}</dd></div>
            </dl>
          </section>

          {c.playbook.length > 0 && (
            <section>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Migration steps</h3>
              <ol className="mt-2 space-y-1.5 text-sm text-slate-700">
                {c.playbook.map((p, i) => (
                  <li key={p} className="flex gap-2.5"><span className="tabular mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-slate-100 text-[11px] font-semibold text-slate-600">{i + 1}</span>{p}</li>
                ))}
              </ol>
            </section>
          )}

          <section>
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Evidence</h3>
              {!c.informational && c.mentions > 0 && (
                <label className="flex items-center gap-2 text-xs text-slate-600">
                  <input type="checkbox" checked={!onlyConfirmed} onChange={(e) => setOnlyConfirmed(!e.target.checked)} className="accent-[#2f5bea]" />
                  Include {c.mentions} mentions
                </label>
              )}
            </div>
            <div className="mt-2 space-y-3">
              {evidence.slice(0, 60).map((e) => (
                <div key={`${e.file}:${e.line}`} className="overflow-hidden rounded-lg border border-slate-200">
                  <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-3 py-1.5">
                    <span className="truncate font-mono text-xs text-slate-700" title={e.file}>{e.file}:{e.line}</span>
                    <ConfidenceDots value={e.confidence} />
                  </div>
                  <pre className="scrollbar-thin overflow-x-auto bg-[#0b1220] py-2 font-mono text-[12px] leading-5 text-slate-300">
                    {e.snippet.split("\n").map((l, i) => {
                      const ln = e.snippet_start + i;
                      return (
                        <div key={i} className={`px-3 ${ln === e.line ? "bg-blue-500/15 text-white" : ""}`}>
                          <span className="mr-3 inline-block w-8 select-none text-right text-slate-500">{ln}</span>{l}
                        </div>
                      );
                    })}
                  </pre>
                </div>
              ))}
              {evidence.length > 60 && <p className="text-xs text-slate-500">Showing 60 of {evidence.length}. Export CSV for the full list.</p>}
              {c.occurrences + c.mentions > c.evidence.length && (
                <p className="text-xs text-slate-500">Evidence capped at {c.evidence.length} locations; counts above are exact.</p>
              )}
            </div>
          </section>
        </div>
      </aside>
    </div>
  );
}
