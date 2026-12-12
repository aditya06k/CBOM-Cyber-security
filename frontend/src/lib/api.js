const BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

async function request(path, options = {}) {
  let res;
  try {
    res = await fetch(`${BASE}${path}`, options);
  } catch {
    throw new Error("Cannot reach the scanning service. Check that the backend is running and VITE_API_URL is correct.");
  }
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON error page */ }
  if (!res.ok) {
    const detail = body?.detail;
    throw new Error(typeof detail === "string" ? detail : `Request failed (HTTP ${res.status}).`);
  }
  return body;
}

export const health = () => request("/health");

export const scanRepo = (url) =>
  request("/scan/repo", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ github_url: url }) });

export const scanZip = (file) => {
  const form = new FormData();
  form.append("file", file, file.name);
  return request("/scan/upload", { method: "POST", body: form });
};

/** Request the migration plan. Only metadata is sent (no code snippets). */
export const migrationPlan = (report) => {
  const slim = {
    scan: report.scan,
    summary: report.summary,
    libraries: report.libraries,
    components: report.components.map(({ evidence, ...rest }) => rest), // eslint-disable-line no-unused-vars
  };
  return request("/ai/plan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ report: slim }) });
};
