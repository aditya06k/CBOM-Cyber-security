"""Detect cryptographic libraries declared in dependency manifests."""

from __future__ import annotations

import re

MANIFESTS = {
    "requirements.txt": "PyPI", "requirements-dev.txt": "PyPI", "pyproject.toml": "PyPI", "pipfile": "PyPI",
    "setup.py": "PyPI", "setup.cfg": "PyPI", "package.json": "npm", "go.mod": "Go", "cargo.toml": "crates.io",
    "pom.xml": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven", "gemfile": "RubyGems",
    "composer.json": "Packagist",
}

# name -> (display name, post-quantum capable, note, status)
LIBS: dict[str, dict[str, tuple[str, bool, str, str]]] = {
    "PyPI": {
        "pycryptodome": ("PyCryptodome", False, "General-purpose primitives (RSA, ECC, AES, hashes).", "ok"),
        "pycryptodomex": ("PyCryptodomex", False, "General-purpose primitives (RSA, ECC, AES, hashes).", "ok"),
        "pycrypto": ("PyCrypto", False, "Unmaintained since 2013 with known CVEs; replace with pyca/cryptography.", "deprecated"),
        "cryptography": ("pyca/cryptography", False, "Standard Python crypto library backed by OpenSSL.", "ok"),
        "rsa": ("python-rsa", False, "Pure-Python RSA; not constant-time.", "review"),
        "ecdsa": ("python-ecdsa", False, "Pure-Python ECDSA; maintainers state it is not side-channel safe.", "review"),
        "pynacl": ("PyNaCl", False, "libsodium bindings (X25519, Ed25519, XSalsa20).", "ok"),
        "pyopenssl": ("pyOpenSSL", False, "OpenSSL bindings; maintainers recommend pyca/cryptography for new code.", "review"),
        "paramiko": ("Paramiko", False, "SSH implementation (RSA/ECDSA/Ed25519 host keys).", "ok"),
        "pyjwt": ("PyJWT", False, "JWT signing (RS*/ES*/HS*).", "ok"),
        "python-jose": ("python-jose", False, "JOSE/JWT; history of algorithm-confusion CVEs.", "review"),
        "jwcrypto": ("jwcrypto", False, "JOSE/JWT implementation.", "ok"),
        "liboqs-python": ("liboqs-python", True, "Open Quantum Safe bindings (ML-KEM, ML-DSA, SLH-DSA).", "ok"),
        "oqs": ("liboqs-python", True, "Open Quantum Safe bindings (ML-KEM, ML-DSA, SLH-DSA).", "ok"),
        "kyber-py": ("kyber-py", True, "Pure-Python ML-KEM (educational, not constant-time).", "review"),
        "pqcrypto": ("pqcrypto", True, "Post-quantum primitives.", "ok"),
        "bcrypt": ("bcrypt", False, "Password hashing.", "ok"),
        "argon2-cffi": ("argon2-cffi", False, "Argon2 password hashing.", "ok"),
    },
    "npm": {
        "node-forge": ("node-forge", False, "Pure-JS TLS/PKI; several historical signature-verification CVEs.", "review"),
        "crypto-js": ("crypto-js", False, "Discontinued (2023); weak defaults (MD5-based KDF). Use WebCrypto / node:crypto.", "deprecated"),
        "jsonwebtoken": ("jsonwebtoken", False, "JWT signing (RS*/ES*/HS*).", "ok"),
        "jose": ("jose", False, "JOSE/JWT for WebCrypto runtimes.", "ok"),
        "elliptic": ("elliptic", False, "ECDSA/EdDSA; multiple signature-malleability CVEs.", "review"),
        "tweetnacl": ("TweetNaCl.js", False, "X25519 / Ed25519 / XSalsa20.", "ok"),
        "libsodium-wrappers": ("libsodium.js", False, "libsodium (X25519, Ed25519, ChaCha20).", "ok"),
        "@noble/curves": ("@noble/curves", False, "Audited ECC (secp256k1, P-256, Ed25519).", "ok"),
        "@noble/hashes": ("@noble/hashes", False, "Audited hash functions.", "ok"),
        "@noble/post-quantum": ("@noble/post-quantum", True, "ML-KEM, ML-DSA, SLH-DSA in JS.", "ok"),
        "crystals-kyber": ("crystals-kyber", True, "Kyber implementation (pre-FIPS 203).", "review"),
        "mlkem": ("mlkem", True, "ML-KEM (FIPS 203) implementation.", "ok"),
        "node-rsa": ("node-rsa", False, "RSA wrapper.", "ok"),
        "openpgp": ("OpenPGP.js", False, "OpenPGP (RSA/ECC).", "ok"),
        "bcrypt": ("bcrypt", False, "Password hashing.", "ok"),
        "bcryptjs": ("bcryptjs", False, "Password hashing.", "ok"),
        "sjcl": ("SJCL", False, "Unmaintained Stanford JS crypto library.", "deprecated"),
    },
    "Go": {
        "golang.org/x/crypto": ("golang.org/x/crypto", False, "Supplementary Go crypto (curve25519, ssh, ...).", "ok"),
        "github.com/cloudflare/circl": ("Cloudflare CIRCL", True, "ML-KEM, ML-DSA, hybrid KEMs.", "ok"),
        "github.com/open-quantum-safe/liboqs-go": ("liboqs-go", True, "Open Quantum Safe bindings.", "ok"),
        "github.com/golang-jwt/jwt": ("golang-jwt", False, "JWT signing.", "ok"),
    },
    "crates.io": {
        "rsa": ("rsa (RustCrypto)", False, "RSA; RUSTSEC-2023-0071 timing side channel (Marvin).", "review"),
        "ring": ("ring", False, "BoringSSL-derived primitives.", "ok"),
        "rustls": ("rustls", False, "TLS; supports hybrid X25519MLKEM768 in recent versions.", "ok"),
        "openssl": ("rust-openssl", False, "OpenSSL bindings.", "ok"),
        "p256": ("p256", False, "NIST P-256 ECC.", "ok"),
        "k256": ("k256", False, "secp256k1 ECC.", "ok"),
        "ed25519-dalek": ("ed25519-dalek", False, "Ed25519 signatures.", "ok"),
        "x25519-dalek": ("x25519-dalek", False, "X25519 key agreement.", "ok"),
        "ml-kem": ("ml-kem (RustCrypto)", True, "ML-KEM (FIPS 203).", "ok"),
        "ml-dsa": ("ml-dsa (RustCrypto)", True, "ML-DSA (FIPS 204).", "ok"),
        "pqcrypto": ("pqcrypto", True, "Post-quantum primitives.", "ok"),
        "oqs": ("oqs", True, "Open Quantum Safe bindings.", "ok"),
    },
    "Maven": {
        "org.bouncycastle": ("Bouncy Castle", True, "Broad JCA provider incl. ML-KEM / ML-DSA / SLH-DSA.", "ok"),
        "io.jsonwebtoken": ("JJWT", False, "JWT signing.", "ok"),
        "com.nimbusds": ("Nimbus JOSE+JWT", False, "JOSE/JWT.", "ok"),
        "com.google.crypto.tink": ("Google Tink", False, "Misuse-resistant crypto APIs.", "ok"),
        "org.openquantumsafe": ("liboqs-java", True, "Open Quantum Safe bindings.", "ok"),
    },
    "RubyGems": {
        "rbnacl": ("RbNaCl", False, "libsodium bindings.", "ok"),
        "jwt": ("ruby-jwt", False, "JWT signing.", "ok"),
    },
    "Packagist": {
        "phpseclib/phpseclib": ("phpseclib", False, "Pure-PHP RSA/SSH/AES.", "ok"),
        "firebase/php-jwt": ("php-jwt", False, "JWT signing.", "ok"),
        "paragonie/sodium_compat": ("sodium_compat", False, "libsodium polyfill.", "ok"),
        "defuse/php-encryption": ("defuse/php-encryption", False, "Authenticated symmetric encryption.", "ok"),
    },
}


def _declared(manifest: str, eco: str, pkg: str, text: str) -> bool:
    """True only if `pkg` is declared as a dependency (not merely mentioned)."""
    p = re.escape(pkg)
    q = r"['\"]"
    if manifest.startswith("requirements") or manifest in ("setup.cfg",):
        pat = rf"^\s*{p}\s*(?:[<>=!~;\[#]|$)"
    elif manifest in ("pyproject.toml", "setup.py"):
        pat = rf"{q}{p}\s*(?:[<>=!~;\[]|{q})|^\s*{p}\s*="
    elif manifest == "pipfile" or manifest == "cargo.toml":
        pat = rf"^\s*{q}?{p}{q}?\s*=|\[dependencies\.{p}\]"
    elif manifest in ("package.json", "composer.json"):
        pat = rf"{q}{p}{q}\s*:"
    elif manifest == "go.mod":
        pat = rf"^\s*(?:require\s+)?{p}(?:/[\w.\-]+)*\s+v\d"
    elif manifest == "pom.xml":
        pat = rf"<groupId>\s*{p}[\w.\-]*\s*</groupId>"
    elif manifest.startswith("build.gradle"):
        pat = rf"{q}{p}[\w.\-]*:"
    elif manifest == "gemfile":
        pat = rf"\bgem\s+{q}{p}{q}"
    else:
        return False
    return re.search(pat, text, re.MULTILINE) is not None


def detect_libraries(files: dict[str, str]) -> list[dict]:
    found: dict[tuple[str, str], dict] = {}
    for path, text in files.items():
        name = path.rsplit("/", 1)[-1].lower()
        eco = MANIFESTS.get(name) or ("PyPI" if name.startswith("requirements") and name.endswith(".txt") else None)
        if not eco:
            continue
        low = text.lower()
        for pkg, (display, pq, note, status) in LIBS[eco].items():
            if pkg not in low:
                continue
            if not _declared(name, eco, pkg, low):
                continue
            key = (eco, pkg)
            if key not in found:
                found[key] = dict(name=display, package=pkg, ecosystem=eco, post_quantum=pq,
                                  note=note, status=status, manifests=[])
            if path not in found[key]["manifests"]:
                found[key]["manifests"].append(path)
    order = {"deprecated": 0, "review": 1, "ok": 2}
    return sorted(found.values(), key=lambda l: (order[l["status"]], not l["post_quantum"], l["name"].lower()))
