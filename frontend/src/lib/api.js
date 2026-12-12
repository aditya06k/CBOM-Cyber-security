const BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");
export const REQUIRED_API = 2; // major version of the backend this UI understands

async function request(path, { timeoutMs = 300_000, ...options } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(`${BASE}${path}`, { ...options, signal: ctrl.signal });
  } catch (e) {
    if (e.name === "AbortError") throw new Error("The scanning service did not respond in time. Please try again.", { cause: e });
    throw new Error("Cannot reach the scanning service. It may be starting up; wait a few seconds and try again.", { cause: e });
  } finally {
    clearTimeout(timer);
  }
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON error page */ }
  if (!res.ok) {
    const detail = body?.detail;
    if (typeof detail === "string") throw new Error(detail);
    if (Array.isArray(detail)) throw new Error(detail.map((d) => d.msg).join("; "));
    if (res.status === 502 || res.status === 503) throw new Error("The scanning service is restarting or overloaded. Try again in a minute.");
    throw new Error(`Request failed (HTTP ${res.status}).`);
  }
  return body;
}

export const health = () => request("/health", { timeoutMs: 90_000 });

function checkReport(r) {
  const ok = r && r.scan && r.summary && Array.isArray(r.components) && Array.isArray(r.libraries) && r.summary.counts;
  if (!ok) {
    throw new Error("The backend returned an unexpected response. It is probably running an older version; redeploy the backend from the latest commit.");
  }
  return r;
}

export const scanRepo = (url) =>
  request("/scan/repo", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ github_url: url }) }).then(checkReport);

export const scanZip = (file) => {
  const form = new FormData();
  form.append("file", file, file.name);
  return request("/scan/upload", { method: "POST", body: form }).then(checkReport);
};

/** Request the migration plan. Only metadata is sent (no code snippets). */
export const migrationPlan = (report) => {
  const slim = {
    scan: report.scan,
    summary: report.summary,
    libraries: report.libraries,
    components: report.components.map(({ evidence, ...rest }) => rest), // eslint-disable-line no-unused-vars
  };
  return request("/ai/plan", { method: "POST", timeoutMs: 120_000, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ report: slim }) });
};
