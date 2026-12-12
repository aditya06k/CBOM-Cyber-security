"""Deterministic knowledge base of cryptographic algorithms.

Every classification, NIST replacement and deadline here comes from published
NIST guidance, so the core of the report is reproducible and never depends on
an LLM:

  * FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)  - Aug 2024
  * NIST IR 8547 (Transition to PQC Standards): quantum-vulnerable public-key
    algorithms deprecated after 2030 and disallowed after 2035
  * SP 800-131A Rev. 2: TDEA disallowed for encryption after 2023, SHA-1
    disallowed for digital-signature generation
  * FIPS 186-5: DSA removed for signature generation
  * NIST SHA-1 retirement announcement (Dec 2022): phase out by 31 Dec 2030
  * RFC 7465 (RC4 prohibited in TLS), RFC 8996 (TLS 1.0/1.1 deprecated)
"""

from __future__ import annotations

# Classifications
QV = "quantum_vulnerable"     # broken by Shor's algorithm
WEAK = "classically_weak"     # broken or deprecated today, quantum or not
REVIEW = "needs_review"       # approved, but easy to misuse (e.g. unauthenticated CBC)
SAFE = "quantum_safe"         # acceptable post-quantum (symmetric >=128-bit, SHA-2/3, PQC)
KEY = "key_risk"              # exposed key material / secrets

CLASSIFICATIONS = [QV, WEAK, REVIEW, KEY, SAFE]

_PQ_KEM = "ML-KEM-768 (FIPS 203)"
_PQ_SIG = "ML-DSA-65 (FIPS 204)"
_PQ_SIG_ALT = "SLH-DSA (FIPS 205)"
_AEAD = "AES-256-GCM (FIPS 197 + SP 800-38D)"
_HASH = "SHA-256 / SHA3-256 (FIPS 180-4 / FIPS 202)"

_IR8547 = "NIST IR 8547"
_QV_STATUS = "Deprecated after 2030, disallowed after 2035 (NIST IR 8547)"

ALGORITHMS: dict[str, dict] = {
    # ------------------------------------------------------------------ quantum vulnerable
    "RSA": dict(
        family="RSA", primitive="pke", classification=QV, severity=90, quantum_level=0,
        replacement=f"{_PQ_KEM} for key transport; {_PQ_SIG} for signatures",
        standards=[_IR8547, "FIPS 203", "FIPS 204"], status=_QV_STATUS, deadline=2030,
        rationale="Shor's algorithm recovers RSA private keys on a cryptographically relevant "
                  "quantum computer, so traffic recorded today can be decrypted later.",
    ),
    "DSA": dict(
        family="DSA", primitive="signature", classification=QV, severity=92, quantum_level=0,
        replacement=f"{_PQ_SIG} or {_PQ_SIG_ALT}",
        standards=["FIPS 186-5", _IR8547, "FIPS 204"],
        status="Removed for signature generation in FIPS 186-5; quantum-vulnerable", deadline=2030,
        rationale="DSA is no longer approved for generating signatures and its discrete-log "
                  "security is broken by Shor's algorithm.",
    ),
    "ECDSA": dict(
        family="ECC", primitive="signature", classification=QV, severity=88, quantum_level=0,
        replacement=f"{_PQ_SIG}; {_PQ_SIG_ALT} for long-lived roots",
        standards=[_IR8547, "FIPS 204", "FIPS 205"], status=_QV_STATUS, deadline=2030,
        rationale="Elliptic-curve discrete logarithms are solved efficiently by Shor's algorithm, "
                  "allowing signature forgery.",
    ),
    "EdDSA": dict(
        family="ECC", primitive="signature", classification=QV, severity=88, quantum_level=0,
        replacement=f"{_PQ_SIG}",
        standards=[_IR8547, "FIPS 204"], status=_QV_STATUS, deadline=2030,
        rationale="Ed25519/Ed448 are approved in FIPS 186-5 today but rely on elliptic-curve "
                  "discrete logs, which a quantum computer breaks.",
    ),
    "ECDH": dict(
        family="ECC", primitive="key-agree", classification=QV, severity=94, quantum_level=0,
        replacement=f"{_PQ_KEM}; hybrid X25519MLKEM768 during transition",
        standards=[_IR8547, "FIPS 203", "SP 800-227"], status=_QV_STATUS, deadline=2030,
        rationale="Key exchange is the most urgent target: harvest-now-decrypt-later attacks "
                  "record handshakes today and recover session keys once Shor's algorithm is practical.",
    ),
    "X25519": dict(
        family="ECC", primitive="key-agree", classification=QV, severity=94, quantum_level=0,
        replacement="Hybrid X25519MLKEM768, then ML-KEM-768 (FIPS 203)",
        standards=[_IR8547, "FIPS 203", "SP 800-227"], status=_QV_STATUS, deadline=2030,
        rationale="Curve25519 key agreement is exposed to harvest-now-decrypt-later attacks; "
                  "combine it with ML-KEM in a hybrid exchange.",
    ),
    "DH": dict(
        family="FFDH", primitive="key-agree", classification=QV, severity=94, quantum_level=0,
        replacement=f"{_PQ_KEM}",
        standards=[_IR8547, "FIPS 203"], status=_QV_STATUS, deadline=2030,
        rationale="Finite-field Diffie-Hellman is broken by Shor's algorithm; recorded key "
                  "exchanges can be decrypted retroactively.",
    ),
    "ECC": dict(
        family="ECC", primitive="other", classification=QV, severity=86, quantum_level=0,
        replacement=f"{_PQ_KEM} (key exchange) / {_PQ_SIG} (signatures)",
        standards=[_IR8547, "FIPS 203", "FIPS 204"], status=_QV_STATUS, deadline=2030,
        rationale="Named elliptic curves (P-256, P-384, secp256k1, ...) underpin ECDSA/ECDH, "
                  "both quantum-vulnerable.",
    ),
    # ------------------------------------------------------------------ classically weak
    "MD5": dict(
        family="MD5", primitive="hash", classification=WEAK, severity=80, quantum_level=0,
        replacement=_HASH, standards=["FIPS 180-4", "FIPS 202", "RFC 6151"],
        status="Not approved; practical collisions since 2004", deadline=None,
        rationale="MD5 collisions can be produced in seconds, so it must not be used for "
                  "signatures, integrity or password storage.",
    ),
    "SHA-1": dict(
        family="SHA-1", primitive="hash", classification=WEAK, severity=70, quantum_level=0,
        replacement=_HASH, standards=["SP 800-131A Rev. 2", "FIPS 180-4"],
        status="Disallowed for signatures; NIST retires SHA-1 by 31 Dec 2030", deadline=2030,
        rationale="Chosen-prefix collisions (SHAttered, 2017; Shambles, 2020) make SHA-1 unsafe "
                  "for signatures and certificates.",
    ),
    "DES": dict(
        family="DES", primitive="block-cipher", classification=WEAK, severity=85, quantum_level=0,
        replacement=_AEAD, standards=["FIPS 46-3 (withdrawn 2005)", "FIPS 197"],
        status="Withdrawn; 56-bit key is brute-forceable", deadline=None,
        rationale="A 56-bit key can be exhausted with commodity hardware in hours.",
    ),
    "3DES": dict(
        family="DES", primitive="block-cipher", classification=WEAK, severity=75, quantum_level=0,
        replacement=_AEAD, standards=["SP 800-131A Rev. 2", "SP 800-67 Rev. 2"],
        status="Disallowed for encryption after 2023", deadline=2023,
        rationale="Triple-DES has a 64-bit block, so long sessions leak plaintext (Sweet32).",
    ),
    "RC4": dict(
        family="RC4", primitive="stream-cipher", classification=WEAK, severity=85, quantum_level=0,
        replacement=f"{_AEAD} or ChaCha20-Poly1305", standards=["RFC 7465"],
        status="Prohibited in TLS", deadline=None,
        rationale="RC4's keystream is statistically biased, enabling plaintext recovery.",
    ),
    "RC2": dict(
        family="RC2", primitive="block-cipher", classification=WEAK, severity=80, quantum_level=0,
        replacement=_AEAD, standards=["RFC 8018 (legacy)"], status="Obsolete", deadline=None,
        rationale="RC2 has a 64-bit block and known related-key attacks.",
    ),
    "Blowfish": dict(
        family="Blowfish", primitive="block-cipher", classification=WEAK, severity=65, quantum_level=0,
        replacement=_AEAD, standards=["FIPS 197"], status="Not NIST-approved", deadline=None,
        rationale="Blowfish's 64-bit block is vulnerable to birthday attacks on large data (Sweet32).",
    ),
    "AES-ECB": dict(
        family="AES", primitive="block-cipher", classification=WEAK, severity=75, quantum_level=1,
        replacement=_AEAD, standards=["SP 800-38A", "SP 800-38D"],
        status="Insecure mode for multi-block data", deadline=None,
        rationale="ECB encrypts identical blocks identically, leaking plaintext structure.",
    ),
    "TLS 1.0/1.1": dict(
        family="TLS", primitive="other", classification=WEAK, severity=70, quantum_level=0,
        replacement="TLS 1.3 with hybrid X25519MLKEM768 key exchange",
        standards=["RFC 8996", "SP 800-52 Rev. 2"], status="Deprecated", deadline=None,
        rationale="SSL 3.0, TLS 1.0 and 1.1 lack modern AEAD suites and are formally deprecated.",
    ),
    "RSA-PKCS1v1.5": dict(
        family="RSA", primitive="pke", classification=QV, severity=92, quantum_level=0,
        replacement=f"{_PQ_KEM}; RSA-OAEP only as an interim fix",
        standards=[_IR8547, "SP 800-56B Rev. 2"], status=_QV_STATUS, deadline=2030,
        rationale="PKCS#1 v1.5 encryption padding enables Bleichenbacher-style oracle attacks, "
                  "on top of RSA's quantum exposure.",
    ),
    # ------------------------------------------------------------------ needs review
    "AES-CBC": dict(
        family="AES", primitive="block-cipher", classification=REVIEW, severity=35, quantum_level=1,
        replacement=_AEAD, standards=["SP 800-38A", "SP 800-38D"],
        status="Approved, but unauthenticated", deadline=None,
        rationale="CBC is NIST-approved but provides no integrity; without a MAC it is prone "
                  "to padding-oracle attacks. Prefer an AEAD mode.",
    ),
    "HMAC-SHA1": dict(
        family="HMAC", primitive="mac", classification=REVIEW, severity=30, quantum_level=0,
        replacement="HMAC-SHA256 (FIPS 198-1)", standards=["SP 800-107 Rev. 1", "FIPS 198-1"],
        status="Not broken, but SHA-1 is retired by 2030", deadline=2030,
        rationale="HMAC-SHA1 is not practically broken, but SHA-1 is being phased out; "
                  "migrate to HMAC-SHA256 during routine maintenance.",
    ),
    # ------------------------------------------------------------------ quantum safe
    "AES-GCM": dict(
        family="AES", primitive="ae", classification=SAFE, severity=0, quantum_level=5,
        replacement=None, standards=["FIPS 197", "SP 800-38D"], status="Approved", deadline=None,
        rationale="Authenticated encryption; AES-256 keeps ~128-bit security against Grover's algorithm.",
    ),
    "AES": dict(
        family="AES", primitive="block-cipher", classification=SAFE, severity=0, quantum_level=1,
        replacement=None, standards=["FIPS 197"], status="Approved", deadline=None,
        rationale="Symmetric encryption is only quadratically weakened by Grover; prefer 256-bit keys "
                  "for long-term confidentiality.",
    ),
    "ChaCha20-Poly1305": dict(
        family="ChaCha20", primitive="ae", classification=SAFE, severity=0, quantum_level=5,
        replacement=None, standards=["RFC 8439"], status="Secure (not FIPS-approved)", deadline=None,
        rationale="256-bit AEAD cipher; quantum-resistant, though outside the FIPS boundary.",
    ),
    "XSalsa20-Poly1305": dict(
        family="Salsa20", primitive="ae", classification=SAFE, severity=0, quantum_level=5,
        replacement=None, standards=["NaCl / libsodium secretbox"], status="Secure (not FIPS-approved)", deadline=None,
        rationale="NaCl secretbox AEAD with a 256-bit key; quantum-resistant.",
    ),
    "SHA-2": dict(
        family="SHA-2", primitive="hash", classification=SAFE, severity=0, quantum_level=2,
        replacement=None, standards=["FIPS 180-4"], status="Approved", deadline=None,
        rationale="SHA-256/384/512 remain secure; Grover only offers a square-root speed-up.",
    ),
    "SHA-3": dict(
        family="SHA-3", primitive="hash", classification=SAFE, severity=0, quantum_level=2,
        replacement=None, standards=["FIPS 202"], status="Approved", deadline=None,
        rationale="Keccak-based hashes and XOFs are considered quantum-resistant.",
    ),
    "HMAC": dict(
        family="HMAC", primitive="mac", classification=SAFE, severity=0, quantum_level=2,
        replacement=None, standards=["FIPS 198-1"], status="Approved", deadline=None,
        rationale="HMAC with SHA-2/SHA-3 is quantum-resistant at its stated key size.",
    ),
    "ML-KEM": dict(
        family="ML-KEM", primitive="kem", classification=SAFE, severity=0, quantum_level=3,
        replacement=None, standards=["FIPS 203"], status="NIST PQC standard", deadline=None,
        rationale="Module-lattice KEM (formerly CRYSTALS-Kyber), NIST's primary PQC key-establishment standard.",
    ),
    "ML-DSA": dict(
        family="ML-DSA", primitive="signature", classification=SAFE, severity=0, quantum_level=3,
        replacement=None, standards=["FIPS 204"], status="NIST PQC standard", deadline=None,
        rationale="Module-lattice signature (formerly CRYSTALS-Dilithium), NIST's primary PQC signature.",
    ),
    "SLH-DSA": dict(
        family="SLH-DSA", primitive="signature", classification=SAFE, severity=0, quantum_level=3,
        replacement=None, standards=["FIPS 205"], status="NIST PQC standard", deadline=None,
        rationale="Stateless hash-based signature (formerly SPHINCS+), conservative hash-only security.",
    ),
    "FN-DSA": dict(
        family="FN-DSA", primitive="signature", classification=SAFE, severity=0, quantum_level=1,
        replacement=None, standards=["FIPS 206 (draft)"], status="Being standardized", deadline=None,
        rationale="Lattice signature based on FALCON with compact signatures.",
    ),
    # ------------------------------------------------------------------ key risks
    "Private key": dict(
        family="Key material", primitive="other", classification=KEY, severity=100, quantum_level=0,
        replacement="Remove from the repository, revoke and rotate; store in a secrets manager / HSM",
        standards=["SP 800-57 Part 1 Rev. 5"], status="Exposed key material", deadline=None,
        rationale="A private key committed to source control must be considered compromised.",
    ),
    "API token": dict(
        family="Secret", primitive="other", classification=KEY, severity=90, quantum_level=0,
        replacement="Revoke the token, rotate it and load it from environment / secrets manager",
        standards=["SP 800-57 Part 1 Rev. 5"], status="Exposed credential", deadline=None,
        rationale="A recognisable provider token format was found in source; anyone with repo "
                  "access can use it.",
    ),
    "Hardcoded secret": dict(
        family="Secret", primitive="other", classification=KEY, severity=75, quantum_level=0,
        replacement="Load secrets from environment variables or a secrets manager",
        standards=["SP 800-57 Part 1 Rev. 5"], status="Likely hardcoded credential", deadline=None,
        rationale="A high-entropy literal is assigned to a secret-like variable.",
    ),
}

# Generic, primitive-level migration playbooks (used in the deterministic plan)
PLAYBOOK: dict[str, list[str]] = {
    "key-agree": [
        "Inventory every TLS/SSH/VPN endpoint and library performing this key exchange.",
        "Enable hybrid X25519MLKEM768 where the stack supports it (OpenSSL 3.5+, BoringSSL, Go 1.24+).",
        "Move to standalone ML-KEM-768 once all peers support FIPS 203.",
    ],
    "pke": [
        "Separate encryption uses (key transport) from signature uses.",
        "Replace key transport with ML-KEM-768 (FIPS 203) encapsulation.",
        "Re-issue signing keys and certificates with ML-DSA-65 (FIPS 204).",
    ],
    "signature": [
        "Identify long-lived signatures (firmware, certificates, documents) and migrate them first.",
        "Adopt ML-DSA-65 (FIPS 204); use SLH-DSA (FIPS 205) for roots of trust.",
        "Run dual (classical + PQC) signatures during the transition.",
    ],
    "hash": [
        "Replace the digest with SHA-256 or SHA3-256.",
        "For passwords, use Argon2id, scrypt or PBKDF2 rather than any plain hash.",
        "Rehash stored values on next use where the original input is available.",
    ],
    "block-cipher": [
        "Re-encrypt data with AES-256-GCM using a fresh random 96-bit nonce per message.",
        "Rotate any key previously used with the weak cipher.",
    ],
    "stream-cipher": [
        "Replace with AES-256-GCM or ChaCha20-Poly1305.",
        "Disable the cipher in TLS configuration.",
    ],
    "other": [
        "Review the flagged usage and replace with a NIST-approved post-quantum alternative.",
    ],
}


def info(algorithm: str) -> dict:
    """Return catalog metadata for an algorithm key (falls back to a generic entry)."""
    return ALGORITHMS.get(algorithm) or dict(
        family=algorithm, primitive="other", classification=REVIEW, severity=30, quantum_level=0,
        replacement=None, standards=[], status="Unclassified", deadline=None,
        rationale="Unrecognised cryptographic element; review manually.",
    )
