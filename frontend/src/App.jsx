import { useCallback, useEffect, useState } from "react";
import { REQUIRED_API, health, migrationPlan, scanRepo, scanZip } from "./lib/api";
import ErrorBoundary from "./components/ErrorBoundary";
import { exportCbom, exportCsv, fmtMs } from "./lib/meta";
import Inventory, { Drawer } from "./components/Inventory";
import Landing from "./components/Landing";
import Overview from "./components/Overview";
import { Libraries, Roadmap } from "./components/Roadmap";
import Scanning from "./components/Scanning";
import { Icon } from "./components/ui";

const TABS = [["overview", "Overview"], ["inventory", "Crypto inventory"], ["roadmap", "Migration roadmap"], ["libraries", "Dependencies"]];

export default function App() {
  const [phase, setPhase] = useState("idle"); // idle | scanning | done
  const [target, setTarget] = useState("");
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [tab, setTab] = useState("overview");
  const [open, setOpen] = useState(null);
  const [plan, setPlan] = useState({ data: null, loading: false, error: null });
  const [api, setApi] = useState(null);

  useEffect(() => {
    // free-tier hosts sleep when idle; flag a slow first response as "waking up"
    const slow = setTimeout(() => setApi((a) => a ?? { status: "waking" }), 2500);
    health()
      .then((h) => setApi({ ...h, outdated: !h.version || parseInt(h.version, 10) < REQUIRED_API }))
      .catch(() => setApi({ status: "down" }))
      .finally(() => clearTimeout(slow));
    return () => clearTimeout(slow);
  }, []);
  const reset = () => { setPhase("idle"); setReport(null); setOpen(null); };

  const loadPlan = useCallback((r) => {
    setPlan({ data: null, loading: true, error: null });
    migrationPlan(r)
      .then((data) => setPlan({ data, loading: false, error: null }))
      .catch((e) => setPlan({ data: null, loading: false, error: e.message }));
  }, []);

  const run = async (label, fn) => {
    setTarget(label); setError(null); setPhase("scanning"); setOpen(null);
    try {
      const r = await fn();
      setReport(r); setTab("overview"); setPhase("done");
      loadPlan(r);
    } catch (e) {
      setError(e.message); setPhase("idle");
    }
  };

  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && setOpen(null);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="min-h-screen">
      <header className="no-print sticky top-0 z-30 border-b border-white/10 bg-ink text-white">
        <div className="mx-auto flex h-14 max-w-7xl items-center gap-4 px-4 sm:px-6">
          <button onClick={reset} className="flex items-center gap-2.5">
            <span className="flex h-7 w-7 items-center justify-center rounded-md bg-brand"><Icon.Shield className="h-4 w-4" /></span>
            <span className="text-sm font-semibold tracking-tight">CryptoPulse</span>
            <span className="hidden rounded border border-white/15 px-1.5 py-px text-[10px] font-medium uppercase tracking-wider text-slate-300 sm:inline">CBOM</span>
          </button>
          <div className="ml-auto flex items-center gap-3 text-xs text-slate-300">
            {api && (
              <span className="hidden items-center gap-1.5 sm:flex" title={api.version ? `API v${api.version}` : ""}>
                <span className={`h-1.5 w-1.5 rounded-full ${api.status === "ok" && !api.outdated ? "bg-emerald-400" : api.status === "waking" ? "animate-pulse bg-amber-400" : "bg-red-400"}`} />
                {api.status === "waking" ? "Waking up server…" : api.status !== "ok" ? "API offline" : api.outdated ? "API outdated"
                  : api.ai_enabled ? "API online · AI enabled" : "API online · rule-based plans"}
              </span>
            )}
            {phase === "done" && (
              <button onClick={reset} className="rounded-md bg-white/10 px-3 py-1.5 font-medium text-white hover:bg-white/15">New scan</button>
            )}
          </div>
        </div>
      </header>

      {api?.outdated && (
        <div className="no-print border-b border-amber-200 bg-amber-50 px-4 py-2.5 text-center text-sm text-amber-900">
          The connected backend is running an older version and is not compatible with this interface. Redeploy the backend from the latest commit.
        </div>
      )}
      {api?.status === "waking" && phase === "idle" && (
        <div className="no-print border-b border-slate-200 bg-white px-4 py-2.5 text-center text-sm text-slate-600">
          The scanning server is waking up from sleep (free hosting tier). This takes up to a minute the first time.
        </div>
      )}
      {phase === "idle" && (
        <Landing busy={false} error={error}
          onScanRepo={(url) => run(url, () => scanRepo(url))}
          onScanZip={(file) => run(file.name, () => scanZip(file))} />
      )}
      {phase === "scanning" && <Scanning target={target} />}

      {phase === "done" && report && (
        <ErrorBoundary onReset={reset}>
          <div className="border-b border-slate-200 bg-white">
            <div className="mx-auto max-w-7xl px-4 sm:px-6">
              <div className="flex flex-col gap-3 py-5 sm:flex-row sm:items-end sm:justify-between">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-500">Cryptographic bill of materials</p>
                  <h1 className="mt-0.5 truncate text-xl font-semibold tracking-tight text-slate-900" title={report.scan.target}>{report.scan.target}</h1>
                  <p className="mt-1 text-xs text-slate-500">
                    {new Date(report.scan.timestamp).toLocaleString()} · {report.scan.files_scanned.toLocaleString()} files · scanned in {fmtMs(report.scan.timing_ms.total)}
                  </p>
                </div>
                <div className="no-print flex gap-2">
                  <button onClick={() => exportCsv(report)} className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 text-sm font-medium text-slate-700 hover:bg-slate-50">
                    <Icon.Download className="h-4 w-4" />CSV
                  </button>
                  <button onClick={() => exportCbom(report)} className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-slate-900 px-3 text-sm font-medium text-white hover:bg-slate-800">
                    <Icon.Download className="h-4 w-4" />CycloneDX CBOM
                  </button>
                </div>
              </div>
              <nav className="no-print scrollbar-thin -mb-px flex gap-6 overflow-x-auto" role="tablist">
                {TABS.map(([id, label]) => (
                  <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}
                    className={`whitespace-nowrap border-b-2 pb-3 text-sm font-medium transition ${tab === id ? "border-brand text-slate-900" : "border-transparent text-slate-500 hover:text-slate-800"}`}>
                    {label}
                    {id === "inventory" && <span className="ml-1.5 rounded bg-slate-100 px-1.5 text-xs text-slate-600">{report.summary.algorithms_found}</span>}
                    {id === "libraries" && report.libraries.length > 0 && <span className="ml-1.5 rounded bg-slate-100 px-1.5 text-xs text-slate-600">{report.libraries.length}</span>}
                  </button>
                ))}
              </nav>
            </div>
          </div>

          <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
            {tab === "overview" && <Overview report={report} onOpen={setOpen} />}
            {tab === "inventory" && <Inventory report={report} onOpen={setOpen} />}
            {tab === "roadmap" && <Roadmap report={report} plan={plan.data} loading={plan.loading} error={plan.error} onRetry={() => loadPlan(report)} />}
            {tab === "libraries" && <Libraries libraries={report.libraries} />}
          </main>
          <Drawer key={open?.id} component={open} onClose={() => setOpen(null)} />
        </ErrorBoundary>
      )}

      <footer className="no-print mx-auto max-w-7xl px-4 py-8 text-xs text-slate-400 sm:px-6">
        Classifications follow NIST FIPS 203/204/205, IR 8547 and SP 800-131A Rev. 2. Source code is processed in memory and never sent to the AI model.
      </footer>
    </div>
  );
}
