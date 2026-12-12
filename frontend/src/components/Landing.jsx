import { useRef, useState } from "react";
import { Icon } from "./ui";

const EXAMPLES = ["aditya06k/hybrid-tls-sim", "digininja/DVWA", "juice-shop/juice-shop"];

export default function Landing({ onScanRepo, onScanZip, busy, error }) {
  const [url, setUrl] = useState("");
  const [drag, setDrag] = useState(false);
  const fileRef = useRef(null);

  const submit = (e) => {
    e.preventDefault();
    if (url.trim() && !busy) onScanRepo(url.trim());
  };
  const pickFile = (file) => {
    if (file && !busy) onScanZip(file);
  };

  return (
    <div className="mx-auto max-w-5xl px-4 pb-16 pt-12 sm:px-6 sm:pt-20">
      <div className="max-w-3xl">
        <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
          NIST FIPS 203 / 204 / 205 · IR 8547 · CycloneDX 1.6
        </p>
        <h1 className="text-3xl font-semibold tracking-tight text-slate-900 sm:text-[2.6rem] sm:leading-[1.15]">
          Cryptographic Bill of Materials for your codebase
        </h1>
        <p className="mt-4 text-base leading-relaxed text-slate-600 sm:text-lg">
          Inventory every algorithm, key and crypto library in a repository, classify it against NIST post-quantum
          guidance, and get a prioritised migration roadmap.
        </p>
      </div>

      <div className="mt-10 grid gap-4 lg:grid-cols-5">
        <form onSubmit={submit} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-3">
          <label htmlFor="repo" className="text-sm font-semibold text-slate-900">Scan a GitHub repository</label>
          <p className="mt-0.5 text-xs text-slate-500">Public repositories. Branches and sub-folders work too (…/tree/main/src).</p>
          <div className="mt-4 flex flex-col gap-2 sm:flex-row">
            <div className="relative flex-1">
              <Icon.Github className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                id="repo"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://github.com/owner/repository"
                autoComplete="off"
                spellCheck="false"
                className="h-11 w-full rounded-lg border border-slate-300 bg-white pl-9 pr-3 font-mono text-sm text-slate-900 outline-none transition placeholder:font-sans placeholder:text-slate-400 focus:border-brand focus:ring-4 focus:ring-brand/10"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !url.trim()}
              className="h-11 rounded-lg bg-brand px-5 text-sm font-semibold text-white shadow-sm transition hover:bg-brand-dark disabled:cursor-not-allowed disabled:opacity-50"
            >
              Run scan
            </button>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
            Try:
            {EXAMPLES.map((ex) => (
              <button key={ex} type="button" onClick={() => setUrl(`https://github.com/${ex}`)}
                className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700 hover:border-slate-300 hover:bg-white">
                {ex}
              </button>
            ))}
          </div>
        </form>

        <div
          role="button"
          tabIndex={0}
          onClick={() => fileRef.current?.click()}
          onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && fileRef.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => { e.preventDefault(); setDrag(false); pickFile(e.dataTransfer.files?.[0]); }}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 text-center transition lg:col-span-2 ${
            drag ? "border-brand bg-blue-50/60" : "border-slate-300 bg-white hover:border-slate-400"}`}
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-slate-100 text-slate-600"><Icon.Upload className="h-5 w-5" /></div>
          <p className="mt-3 text-sm font-semibold text-slate-900">Upload a ZIP archive</p>
          <p className="mt-0.5 text-xs text-slate-500">Drag &amp; drop or click to browse · up to 300 MB</p>
          <input ref={fileRef} type="file" accept=".zip,application/zip" className="hidden"
            onChange={(e) => { pickFile(e.target.files?.[0]); e.target.value = ""; }} />
        </div>
      </div>

      {error && (
        <div role="alert" className="mt-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          <span className="font-semibold">Scan failed.</span> {error}
        </div>
      )}

      <div className="mt-14 grid gap-px overflow-hidden rounded-xl border border-slate-200 bg-slate-200 sm:grid-cols-3">
        {[
          ["Detect", "API-aware rules for 12 languages plus configs and key files. Comments, docs and test vectors are separated from real usage."],
          ["Classify", "Each algorithm is mapped to NIST status: quantum-vulnerable (deprecated 2030, disallowed 2035), classically weak, or quantum-safe."],
          ["Migrate", "A phased roadmap toward ML-KEM, ML-DSA and SLH-DSA. Only algorithm names and counts reach the AI model, never your code."],
        ].map(([t, d], i) => (
          <div key={t} className="bg-white p-5">
            <p className="font-mono text-xs text-slate-400">0{i + 1}</p>
            <p className="mt-1 text-sm font-semibold text-slate-900">{t}</p>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{d}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
