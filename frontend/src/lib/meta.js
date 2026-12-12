export const CLASSES = {
  quantum_vulnerable: { label: "Quantum-vulnerable", short: "Quantum-vuln.", color: "#dc2626", bg: "bg-red-50", text: "text-red-700", ring: "ring-red-600/20" },
  classically_weak: { label: "Classically weak", short: "Weak", color: "#ea580c", bg: "bg-orange-50", text: "text-orange-700", ring: "ring-orange-600/20" },
  needs_review: { label: "Needs review", short: "Review", color: "#ca8a04", bg: "bg-amber-50", text: "text-amber-800", ring: "ring-amber-600/25" },
  key_risk: { label: "Key exposure", short: "Key exposure", color: "#7c3aed", bg: "bg-violet-50", text: "text-violet-700", ring: "ring-violet-600/20" },
  quantum_safe: { label: "Quantum-safe", short: "Safe", color: "#059669", bg: "bg-emerald-50", text: "text-emerald-700", ring: "ring-emerald-600/20" },
};
export const CLASS_ORDER = ["quantum_vulnerable", "classically_weak", "key_risk", "needs_review", "quantum_safe"];

export const LEVELS = {
  critical: { label: "Critical", color: "#b91c1c", text: "text-red-700", bg: "bg-red-50" },
  high: { label: "High", color: "#c2410c", text: "text-orange-700", bg: "bg-orange-50" },
  medium: { label: "Medium", color: "#a16207", text: "text-amber-700", bg: "bg-amber-50" },
  low: { label: "Low", color: "#15803d", text: "text-green-700", bg: "bg-green-50" },
  none: { label: "None", color: "#15803d", text: "text-green-700", bg: "bg-green-50" },
};

export const PRIMITIVES = {
  pke: "Public-key encryption", signature: "Digital signature", "key-agree": "Key agreement", kem: "Key encapsulation",
  hash: "Hash function", "block-cipher": "Block cipher", "stream-cipher": "Stream cipher", ae: "Authenticated encryption",
  mac: "Message authentication", other: "Other",
};

export const fmtMs = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`);
export const fmtBytes = (b) => (b > 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1e3))} KB`);
export const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const slug = (report) => (report.scan.target || "scan").replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase();

export const exportCbom = (report) => download(`${slug(report)}.cbom.json`, JSON.stringify(report.cbom, null, 2), "application/json");

export function exportCsv(report) {
  const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [["algorithm", "classification", "risk_score", "confidence", "file", "line", "nist_replacement", "status"]];
  for (const c of report.components) {
    for (const e of c.evidence) {
      rows.push([c.name, c.classification, c.risk_score, e.confidence, e.file, e.line, c.replacement, c.status]);
    }
  }
  download(`${slug(report)}.findings.csv`, rows.map((r) => r.map(esc).join(",")).join("\n"), "text/csv");
}
