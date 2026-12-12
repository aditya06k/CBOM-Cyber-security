"""Measure scanner precision/recall on the labeled corpus.

Usage:  python tests/evaluate.py            (new scanner)
        python tests/evaluate.py --old DIR  (also score an old scanner.py in DIR)
"""
import os, sys, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, HERE)
from corpus import CASES

OLD_MAP = {"SHA1": "SHA-1", "SHA-256": "SHA-2", "Kyber": "ML-KEM", "Dilithium": "ML-DSA", "FALCON": "FN-DSA",
           "DiffieHellman": "DH", "Ed25519": "EdDSA", "secp256": "ECC", "prime256": "ECC", "ChaCha20": "ChaCha20-Poly1305",
           "hex_string": "Hardcoded secret", "hardcoded_credential": "Hardcoded secret"}

def score(name, detect):
    tp = fp = fn = 0; problems = []
    for path, src, expected, forbidden in CASES:
        got = detect(path, src)
        for a in sorted(expected - got): fn += 1; problems.append(f"  MISS {path}: {a}")
        for a in sorted(got - expected): fp += 1; problems.append(f"  FP   {path}: {a}" + ("  (forbidden)" if a in forbidden else ""))
        tp += len(expected & got)
    p = tp / (tp + fp) if tp + fp else 1; r = tp / (tp + fn) if tp + fn else 1
    f1 = 2 * p * r / (p + r) if p + r else 0
    print(f"\n{name}: precision {p:.1%}  recall {r:.1%}  F1 {f1:.1%}   (TP {tp}, FP {fp}, FN {fn})")
    return problems

def new_detect(path, src):
    import scanner
    return {f["algorithm"] for f in scanner.scan_file(path, src) if f["confidence"] in ("high", "medium")}

if __name__ == "__main__":
    verbose = "-v" in sys.argv
    if "--old" in sys.argv:
        d = sys.argv[sys.argv.index("--old") + 1]
        spec = importlib.util.spec_from_file_location("old_scanner", os.path.join(d, "old_scanner.py"))
        old = importlib.util.module_from_spec(spec); spec.loader.exec_module(old)
        def old_detect(path, src):
            return {OLD_MAP.get(f["algorithm"], f["algorithm"]) for f in old.scan_files({path: src})}
        probs = score("ORIGINAL scanner", old_detect)
        if verbose: print("\n".join(probs))
    probs = score("NEW scanner", new_detect)
    print("\n".join(probs) if probs else "  no errors")
