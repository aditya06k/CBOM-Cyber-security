"""Backend test suite: accuracy, fetching, scoring, API.  Run: pytest -q"""

import io
import os
import sys
import zipfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.pop("GROQ_API_KEY", None)  # tests never call the network AI

from fastapi.testclient import TestClient  # noqa: E402

import scanner  # noqa: E402
from cbom_builder import build_report  # noqa: E402
from corpus import CASES  # noqa: E402
from fetcher import FetchError, parse_github, read_zip  # noqa: E402
from llm_enricher import rule_based_plan  # noqa: E402
from main import app  # noqa: E402

client = TestClient(app)


def detected(path, src):
    return {f["algorithm"] for f in scanner.scan_file(path, src) if f["confidence"] in ("high", "medium")}


# ----------------------------------------------------------------- accuracy

@pytest.mark.parametrize("path,src,expected,forbidden", CASES, ids=[c[0] for c in CASES])
def test_corpus_case(path, src, expected, forbidden):
    got = detected(path, src)
    assert expected <= got, f"missed {expected - got}"
    assert not (forbidden & got), f"false positive {forbidden & got}"


def test_corpus_precision_recall():
    tp = fp = fn = 0
    for path, src, expected, _ in CASES:
        got = detected(path, src)
        tp += len(expected & got)
        fp += len(got - expected)
        fn += len(expected - got)
    assert tp / (tp + fp) >= 0.95 and tp / (tp + fn) >= 0.95


def test_comment_mentions_are_low_confidence():
    f = scanner.scan_file("a.py", "# uses RSA\nx = 1\n")
    assert f and all(x["confidence"] == "low" for x in f)


def test_utf16_file_is_decoded():
    data = "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n".encode("utf-16")
    text = scanner.decode(data)
    assert "RSA" in detected("x.py", text)


def test_weak_key_size_flag():
    f = scanner.scan_file("k.py", "from Crypto.PublicKey import RSA\nk = RSA.generate(1024)\n")
    assert any(x["weak_key"] for x in f if x["algorithm"] == "RSA")


def test_skip_rules():
    assert scanner.should_skip_path("node_modules/x/index.js")
    assert scanner.should_skip_path("test_vectors/a/b.json")
    assert scanner.should_skip_path("src/__tests__/a.ts")
    assert not scanner.should_skip_path("src/latest/crypto.py")
    assert scanner.file_kind("package-lock.json") is None
    assert scanner.file_kind("app.min.js") is None


# ----------------------------------------------------------------- fetching

@pytest.mark.parametrize("url,expected", [
    ("https://github.com/pyca/cryptography", ("pyca", "cryptography", None, None)),
    ("https://github.com/pyca/cryptography/", ("pyca", "cryptography", None, None)),
    ("github.com/pyca/cryptography.git", ("pyca", "cryptography", None, None)),
    ("http://www.github.com/a/b", ("a", "b", None, None)),
    ("git@github.com:a/b.git", ("a", "b", None, None)),
    ("ssh://git@github.com/a/b.git", ("a", "b", None, None)),
    ("https://github.com/a/b/tree/dev/src/lib", ("a", "b", "dev", "src/lib")),
    ("https://github.com/a/b/blob/main/src/x.py", ("a", "b", "main", "src/x.py")),
    ("https://github.com/a/b/commit/abc123", ("a", "b", "abc123", None)),
    ("https://github.com/a/b/pulls", ("a", "b", None, None)),
    ("https://github.com/a/b?tab=readme-ov-file", ("a", "b", None, None)),
    ("a/b", ("a", "b", None, None)),
])
def test_parse_github(url, expected):
    assert parse_github(url) == expected


def test_branch_with_slash_candidates():
    from fetcher import _ref_candidates
    assert _ref_candidates("feature", "x/src") == [("feature", "x/src"), ("feature/x", "src"), ("feature/x/src", None)]


def test_gitlab_and_bitbucket_urls():
    from fetcher import _BITBUCKET, _GITLAB
    m = _GITLAB.match("https://gitlab.com/group/sub/proj/-/tree/dev/lib")
    assert (m["path"], m["ref"], m["sub"]) == ("group/sub/proj", "dev", "lib")
    assert _GITLAB.match("https://gitlab.com/group/proj.git")["path"] in ("group/proj", "group/proj.git")  # .git stripped in fetch_repo
    m = _BITBUCKET.match("https://bitbucket.org/o/r/src/main/")
    assert (m["owner"], m["repo"], m["ref"]) == ("o", "r", "main")


def test_generated_and_test_files_skipped():
    for p in ["api/zz_generated.deepcopy.go", "pkg/x.pb.go", "a/b_pb2.py", "src/a.spec.ts", "x/foo_test.go", "web/src/generated/api.ts"]:
        assert scanner.should_skip_path(p), p
    for p in ["src/latest/crypto.py", "src/contest.py", "pkg/generator.go"]:
        assert not scanner.should_skip_path(p), p


def test_parse_rejects_non_github():
    assert parse_github("https://gitlab.com/a/b") is None
    assert parse_github("file:///etc/passwd") is None


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


def test_read_zip_strips_top_folder_and_blocks_traversal():
    data = _zip({"proj/app.py": "import hashlib\nhashlib.md5(b'')\n", "proj/../../evil.py": "x", "proj/README.md": "x"})
    src = read_zip(data)
    assert list(src.files) == ["app.py"]


def test_read_zip_rejects_garbage():
    with pytest.raises(FetchError):
        read_zip(b"not a zip")


# ----------------------------------------------------------------- report & scoring

def _report(files):
    findings = scanner.scan_files(files)
    return build_report(findings, [], {"target": "t", "files_scanned": len(files)})


def test_report_scoring_and_cyclonedx():
    r = _report({"a.py": "import hashlib\nh = hashlib.md5(b'x')\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(k)\n"})
    s = r["summary"]
    assert s["risk_level"] in ("high", "medium") and 0 < s["risk_score"] <= 100
    assert s["quantum_readiness"] == 67  # 2 AES-GCM usages (import + call) vs 1 MD5
    md5 = next(c for c in r["components"] if c["name"] == "MD5")
    assert md5["replacement"].startswith("SHA-256") and md5["evidence"][0]["line"] == 2
    cdx = r["cbom"]
    assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.6"
    assert {c["type"] for c in cdx["components"]} == {"cryptographic-asset"}


def test_safe_only_repo_scores_zero():
    r = _report({"a.py": "import hashlib\nhashlib.sha256(b'x')\n"})
    assert r["summary"]["risk_score"] == 0 and r["summary"]["risk_level"] == "none"


def test_rule_based_plan_orders_phases():
    r = _report({"a.py": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n",
                 "b.py": "import hashlib\nhashlib.md5(b'')\nfrom cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n"})
    plan = rule_based_plan(r)
    assert plan["phases"][0]["name"] == "Contain exposures"
    assert any("ML-KEM" in a for p in plan["phases"] for a in p["actions"])


# ----------------------------------------------------------------- API

def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_upload_endpoint():
    data = _zip({"svc/crypto.js": "const c = require('crypto');\nc.createHash('sha1');\n"})
    r = client.post("/scan/upload", files={"file": ("svc.zip", data, "application/zip")})
    assert r.status_code == 200
    names = {c["name"] for c in r.json()["components"]}
    assert "SHA-1" in names


def test_upload_requires_zip():
    r = client.post("/scan/upload", files={"file": ("a.txt", b"x", "text/plain")})
    assert r.status_code == 400


def test_repo_endpoint_rejects_bad_url():
    r = client.post("/scan/repo", json={"github_url": "--upload-pack=evil"})
    assert r.status_code == 400


def test_ai_plan_falls_back_to_rules_without_key():
    rep = _report({"a.py": "import hashlib\nhashlib.md5(b'')\n"})
    slim = {**rep, "components": [{k: v for k, v in c.items() if k != "evidence"} for c in rep["components"]]}
    slim.pop("cbom")
    r = client.post("/ai/plan", json={"report": slim})
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == "rules" and body["plan"]["phases"]
