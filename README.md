# CryptoPulse: Cryptographic Bill of Materials (CBOM)

An SBOM tells you which packages you ship. A **CBOM** tells you which *cryptography* you ship.
CryptoPulse scans a GitHub repository or a ZIP archive, inventories every algorithm, key and crypto
library, classifies each one against NIST post-quantum guidance, and produces a phased migration
roadmap plus a standards-compliant **CycloneDX 1.6** CBOM.

| | |
|---|---|
| **Detect** | API-aware rules for Python, JS/TS, Java, Kotlin, Go, Rust, C/C++, C#, PHP, Ruby, Swift, Solidity, plus configs (nginx, OpenSSL, YAML) and PEM/key files |
| **Classify** | Quantum-vulnerable (RSA, ECC, DH, deprecated 2030 / disallowed 2035, NIST IR 8547) · classically weak (MD5, SHA-1, DES, RC4, ECB…) · needs review · quantum-safe (AES-GCM, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA) · exposed keys and secrets |
| **Migrate** | Deterministic NIST plan, optionally refined by a free Groq-hosted model. Only algorithm names, counts and file paths are sent to the model, never source code |
| **Export** | CycloneDX 1.6 CBOM JSON, findings CSV |

## Accuracy

Detection is rule-based and explainable. Every finding has a file, line, code snippet, detection method and
confidence level:

* **High**: a crypto API call or config directive (`RSA.generate`, `createHash('md5')`, `Cipher.getInstance("DES")`, `ssl_protocols TLSv1`).
* **Medium**: an algorithm token in real code (identifier-aware, so `falcon` the web framework, `describe`, `dest`, `rsa_number` don't match).
* **Low**: a mention in a comment, docstring, string literal or docs. Shown as informational and *not* scored.

Test suites, test vectors, fixtures, examples, docs, i18n files, vendored code, lock files and minified bundles are skipped.
Placeholder secrets (`your_key_here`, `changeme`, `${ENV}`) and low-entropy values are rejected.

`backend/tests/corpus.py` holds a labelled corpus of real-world snippets and false-positive traps across 12+ languages:

| Scanner | Precision | Recall | F1 |
|---|---|---|---|
| Original (v1) | 76.7 % | 41.2 % | 53.7 % |
| Current (v2) | 100 % | 100 % | 100 % |

Run it yourself: `python tests/evaluate.py -v`. Note that the corpus was also used to tune the rules,
so treat it as a regression suite rather than an independent benchmark.

## Performance

The original version did a full `git clone` (entire history) to disk. v2 streams GitHub's tarball over HTTPS
and filters files **in memory**, so nothing is written to disk.

| Repository | v1 | v2 |
|---|---|---|
| Legrandin/pycryptodome (900+ files) | 105 s | **~14 s** (13 s download, 0.7 s analysis) |
| juice-shop/juice-shop | n/a | **~8 s** (0.7 s analysis) |
| aditya06k/hybrid-tls-sim | 9.8 s | **0.6 s** |

Each scan response includes a timing breakdown (`scan.timing_ms`).

## Risk model

* **Component score** = catalog severity × confidence weight (high 1.0, medium 0.85, low 0), +5 for RSA/DH keys under 2048 bits.
* **Overall score** = 0.7 × worst component + 0.3 × mean of the five worst. Levels: ≥85 critical, ≥65 high, ≥40 medium, >0 low.
* **Quantum readiness** = quantum-safe usages ÷ all crypto usages.

## Running locally

```bash
# Backend (Python 3.10+)
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env        # optional: add a free GROQ_API_KEY from console.groq.com
uvicorn main:app --reload --port 8000
python -m pytest -q tests   # 53 tests

# Frontend
cd frontend
npm ci
npm run dev                 # http://localhost:5173 (proxies /scan, /ai, /health to :8000)
```

### Environment variables (backend)

| Variable | Purpose |
|---|---|
| `GROQ_API_KEY` | Enables the AI-refined migration plan. Without it, the rule-based NIST plan is used |
| `GROQ_MODEL` | Preferred model. Falls back automatically through `openai/gpt-oss-120b`, `llama-3.3-70b-versatile`, `openai/gpt-oss-20b` if retired |
| `GITHUB_TOKEN` | Optional: private repositories and higher rate limits |
| `ALLOWED_ORIGINS` | Comma-separated CORS origins (default `*`) |

## API

| Method | Path | Body | |
|---|---|---|---|
| `GET` | `/health` | | Status, version, whether AI is enabled |
| `POST` | `/scan/repo` | `{"github_url": "<repository URL>"}` | See supported URL formats below |
| `POST` | `/scan/upload` | multipart `file` (.zip, ≤300 MB) | |
| `POST` | `/ai/plan` | `{"report": <scan report without evidence>}` | Migration plan (`source: "ai"` or `"rules"`) |

### Supported repository URLs

| Host | Formats |
|---|---|
| GitHub | `https://github.com/owner/repo`, `owner/repo`, `.git` URLs, SSH (`git@github.com:owner/repo.git`), `/tree/<branch>/<folder>`, `/blob/<branch>/<file>`, `/commit/<sha>`; branch names containing `/` are resolved automatically |
| GitLab | `https://gitlab.com/group/subgroup/project`, `/-/tree/<branch>/<folder>` (folder filtered server-side) |
| Bitbucket | `https://bitbucket.org/owner/repo`, `/src/<branch>` |
| Other Git hosts | Any public `https://` Git URL, via a shallow clone |

Private GitHub repositories can be scanned when `GITHUB_TOKEN` is set on the server (a fine-grained token with read-only *Contents* access).
Very large repositories are scanned up to the configured limits and the report is marked as partial.

### Limits

Defaults are sized for a 512 MB container and can be changed with environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `MAX_ARCHIVE_MB` | 500 | Compressed archive bytes read before stopping (partial report) |
| `MAX_TEXT_MB` | 80 | Source text kept in memory |
| `MAX_FILES` | 15000 | Files scanned |

Benchmarks on a laptop (Render's free tier has a fraction of one CPU, so expect slower analysis there):

| Repository | Files scanned | Time | Peak memory |
|---|---|---|---|
| juice-shop/juice-shop | 576 | 8.5 s | 72 MB |
| django/django | 804 | 5.1 s | 91 MB |
| openssl/openssl | 2,236 | 22 s | 119 MB |
| kubernetes/kubernetes | 7,830 | 22 s | 166 MB |

## Project layout

```
backend/
  main.py            FastAPI app and endpoints
  fetcher.py         Streaming GitHub tarball / in-memory ZIP / shallow-clone fallback
  scanner.py         Detection engine (keyword prefilter → per-group regex → context & confidence)
  crypto_catalog.py  NIST classification, replacements, deadlines, migration playbooks
  libraries.py       Crypto dependency detection from manifests
  risk_scorer.py     Scoring model
  cbom_builder.py    Report + CycloneDX 1.6 CBOM
  llm_enricher.py    Rule-based plan + optional Groq refinement
  tests/             pytest suite, labelled corpus, evaluate.py
frontend/            React 19 + Vite + Tailwind v4 security console
testcode/            Sample vulnerable file (UTF-16 encoded)
```

## Deployment

### Frontend (GitHub Pages)

The GitHub Actions workflow runs the backend tests and the frontend lint, then deploys the frontend to GitHub Pages.
Set the `VITE_API_URL` repository secret to the backend URL.

### Backend (Render)

`render.yaml` describes the service. For an existing Render service, confirm these settings:

| Setting | Value |
|---|---|
| Root directory | `backend` |
| Build command | `pip install -r requirements.txt` |
| Start command | `uvicorn main:app --host 0.0.0.0 --port $PORT` |
| Health check path | `/health` |
| Environment | `PYTHON_VERSION=3.12.8`, optional `GROQ_API_KEY`, `GITHUB_TOKEN` |
| Auto-deploy | On, branch `main` |

After deploying, `GET /health` should return `"version": "2.0.0"`. The frontend warns when it is connected to an older backend.
On the free tier the service sleeps when idle, so the first request after a pause can take up to a minute.

## References

NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547 (Transition to PQC Standards),
SP 800-131A Rev. 2, SP 800-57 Part 1 Rev. 5, FIPS 186-5, CycloneDX 1.6 CBOM specification.
