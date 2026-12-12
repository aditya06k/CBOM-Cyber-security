"""Cryptographic asset scanner.

Design (accuracy first, then speed):

1. *API rules* match concrete library calls in ~12 languages
   (``hashlib.md5``, ``Cipher.getInstance("DES/...")``, ``ec.SECP256R1()``,
   ``crypto.createECDH``, ``EVP_des_ede3_cbc`` ...). They are high confidence.
2. *Token rules* match bare algorithm names (``RSA``, ``sha1``, ``Ed25519``).
   In code they are medium confidence; inside comments, string literals or
   data files they are recorded as low-confidence *mentions* that never
   affect the risk score.
3. *Secret rules* find committed private keys, provider tokens and
   high-entropy literals assigned to secret-like names.

Speed: each rule group is guarded by cheap lowercase substring keywords, so
most files are rejected with a few ``in`` checks; matching groups run one
combined regex over the whole file and map offsets to lines with ``bisect``.
"""

from __future__ import annotations

import math
import os
import re
from bisect import bisect_right
from collections import Counter
from typing import Iterable

from crypto_catalog import info

# --------------------------------------------------------------------------- file types

SOURCE_EXTS = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".kts",
    ".scala", ".groovy", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
    ".cs", ".php", ".rb", ".swift", ".m", ".mm", ".dart", ".sh", ".bash", ".zsh", ".ps1",
    ".pl", ".lua", ".ex", ".exs", ".erl", ".clj", ".vue", ".svelte", ".sol",
}
CONFIG_EXTS = {
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml",
    ".gradle", ".tf", ".env", ".txt", ".config", ".plist", ".cnf",
}
KEY_EXTS = {".pem", ".key", ".p8", ".ppk", ".asc"}
SPECIAL_FILES = {"dockerfile", "nginx.conf", "httpd.conf", "sshd_config", "ssh_config", ".env", "makefile", "cmakelists.txt"}
SKIP_DIRS = {
    "node_modules", ".git", ".hg", ".svn", "__pycache__", "dist", "build", "out", "target",
    "vendor", "third_party", "thirdparty", "external", "bower_components", "site-packages",
    "venv", ".venv", "env", ".tox", ".mypy_cache", ".pytest_cache", ".next", ".nuxt",
    "coverage", ".idea", ".vscode", ".gradle", "pods", "deps",
    # tests, fixtures and test vectors inflate counts without reflecting production crypto
    "test", "tests", "__tests__", "testdata", "test_data", "testing", "spec", "specs",
    "fixtures", "selftest", "vectors", "testvectors", "benchmarks", "docs", "doc", "examples",
}
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "cargo.lock", "go.sum", "composer.lock", "gemfile.lock", "npm-shrinkwrap.json",
}
MAX_FILE_BYTES = 1_500_000

HASH_COMMENT = {".py", ".pyw", ".rb", ".sh", ".bash", ".zsh", ".pl", ".yaml", ".yml", ".toml",
                ".conf", ".cfg", ".tf", ".properties", ".env", ".ex", ".exs", ".ps1", ".cnf", ""}
SLASH_COMMENT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".kts", ".scala",
                 ".groovy", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs",
                 ".swift", ".m", ".mm", ".dart", ".gradle", ".vue", ".svelte", ".sol", ".php"}

LANGUAGES = {
    ".py": "Python", ".pyw": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".kt": "Kotlin",
    ".kts": "Kotlin", ".scala": "Scala", ".go": "Go", ".rs": "Rust", ".c": "C", ".h": "C/C++",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".cs": "C#", ".php": "PHP",
    ".rb": "Ruby", ".swift": "Swift", ".dart": "Dart", ".sh": "Shell", ".bash": "Shell",
    ".m": "Objective-C", ".mm": "Objective-C", ".vue": "Vue", ".svelte": "Svelte", ".sol": "Solidity",
}


def file_kind(path: str) -> str | None:
    """Return 'source', 'config', 'key' or None (not scanned)."""
    name = path.rsplit("/", 1)[-1].lower()
    if name in SKIP_FILES or name.endswith((".min.js", ".min.css", ".map", ".bundle.js")):
        return None
    if name in SPECIAL_FILES or name.startswith(".env"):
        return "config"
    ext = os.path.splitext(name)[1]
    if ext in SOURCE_EXTS:
        return "source"
    if ext in KEY_EXTS:
        return "key"
    if ext in CONFIG_EXTS:
        return "config"
    if name in {"requirements.txt", "go.mod", "gemfile", "pipfile"}:
        return "config"
    return None


_SKIP_DIR_RE = re.compile(r"^(?:tests?|testing|test[_\-.]\w*|\w*[_\-.]tests?|\w*vectors?|fixtures?|examples?|samples?|benchmarks?|docs?|__mocks__|mocks?|i18n|l10n|locales?|translations?|generated|__generated__|gen-?go)$")
# unit-test files that live next to sources (fake credentials, deliberate weak crypto)
# machine-generated code (protobuf, k8s deepcopy, OpenAPI clients ...)
_GENERATED_RE = re.compile(r"(?:^zz_generated|\.pb(?:\.gw)?\.go$|_pb2(?:_grpc)?\.py$|\.pb\.(?:cc|h)$|[._]generated\.\w+$|\.g\.dart$|\.designer\.cs$)")
_TEST_FILE_RE = re.compile(r"(?:\.(?:spec|test)\.[cm]?[jt]sx?|_test\.(?:go|py|rb|exs?)|^test_\w+\.py|Tests?\.(?:java|kt|cs|swift)|_spec\.rb)$")


def should_skip_path(path: str) -> bool:
    norm = path.replace("\\", "/")
    parts = norm.lower().split("/")
    if _TEST_FILE_RE.search(parts[-1]) or _TEST_FILE_RE.search(norm.rsplit("/", 1)[-1]) or _GENERATED_RE.search(parts[-1]):
        return True
    return any(p in SKIP_DIRS or _SKIP_DIR_RE.match(p) for p in parts[:-1])


def decode(data: bytes) -> str | None:
    """Decode file bytes; handles UTF-8/UTF-16 BOMs and rejects binary files."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8-sig", errors="replace")


# --------------------------------------------------------------------------- rules
# (pattern, algorithm, kind)  kind: api | token | config | secret
Q = r"['\"]"  # quote
CIPHCTX = r"(?:createCipher(?:iv)?|createDecipher(?:iv)?|getInstance|openssl_(?:en|de)crypt|Cipher(?:\.new)?|cipher)\s*\([^)\n]{0,80}?"  # cipher-name argument
NAMECTX = r"(?:\bname|\balgorithm|\balg|\bkty|\bhash)\s*[:=]\s*"  # e.g. {name: "ECDH"} in WebCrypto / JWK

GROUPS: dict[str, tuple[tuple[str, ...], list[tuple[str, str, str]]]] = {
    "rsa": (("rsa", "pkcs1", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "publicencrypt", "privatedecrypt",
             "privateencrypt", "publicdecrypt", "openssl_p"), [
        (r"\brsa\.(?:EncryptPKCS1v15|DecryptPKCS1v15(?:SessionKey)?)\b", "RSA-PKCS1v1.5", "api"),
        (r"\bPKCS1_v1_5\.new\b|\bpadding\.PKCS1v15\s*\(|\bRSA_PKCS1_PADDING\b|(?:\bCipher\.)?getInstance\s*\(\s*\"RSA/(?:ECB|NONE)/PKCS1Padding|RSA/(?:ECB|NONE)/PKCS1Padding|\bPkcs1v15Encrypt\b", "RSA-PKCS1v1.5", "api"),
        (r"\bRSA\.(?:generate|import_?[kK]ey|construct)\s*\(", "RSA", "api"),
        (r"\brsa\.(?:generate_private_key|newkeys|RSAPublicNumbers|RSAPrivateNumbers|GenerateKey|GenerateMultiPrimeKey|EncryptOAEP|DecryptOAEP|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS|PrivateKey|PublicKey)\b", "RSA", "api"),
        (r"\bPKCS1_OAEP\.new\b|\bpadding\.(?:OAEP|PSS)\s*\(|RSA/(?:ECB|NONE)/OAEP\w*|\bRSA_PKCS1_OAEP_PADDING\b", "RSA", "api"),
        (r"generateKeyPair(?:Sync)?\s*\(\s*" + Q + r"rsa(?:-pss)?" + Q, "RSA", "api"),
        (r"\bcrypto\.(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\b", "RSA", "api"),
        (NAMECTX + Q + r"(?:RSA-OAEP(?:-256)?|RSASSA-PKCS1-v1_5|RSA-PSS|RSA)" + Q, "RSA", "api"),
        (r"(?:KeyPairGenerator|KeyFactory|Cipher|Signature)\.getInstance\s*\(\s*\"(?:\w+with)?RSA", "RSA", "api"),
        (r"\b(?:RSA_generate_key(?:_ex)?|RSA_new|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify|EVP_PKEY_RSA|EVP_RSA_gen|PEM_read_\w*RSA\w*)\b", "RSA", "api"),
        (r"\b(?:RSACryptoServiceProvider|RSACng|RSAOpenSsl)\b|\bRSA\.Create\s*\(", "RSA", "api"),
        (r"\bOpenSSL::PKey::RSA\b|\bopenssl_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt)\s*\(", "RSA", "api"),
        (r"\bRsa(?:Private|Public)Key\b|\bnew\s+NodeRSA\b|\bpki\.rsa\.\w+|\bparamiko\.RSAKey\b", "RSA", "api"),
        (r"\bssh-rsa\b", "RSA", "config"),
        (r"(?:algorithms?|alg)" + Q + r"?\s*[:=]\s*\[?\s*" + Q + r"(?:RS|PS)(?:256|384|512)" + Q, "RSA", "config"),
        (r"(?<![A-Za-z])(?:RSA|Rsa|rsa)(?![a-z])|(?<=[a-z0-9])Rsa(?![a-z])", "RSA", "token"),
    ]),
    "keysize": (("1024", "512", "768"), [
        (r"(?:RSA\.generate|rsa\.newkeys|key_size|modulusLength|keysize|KeySize|RSA_generate_key(?:_ex)?|rsa\.GenerateKey)\s*[\(:=,]\s*(?:[^,\)\n]{0,40},\s*)?(?:512|768|1024)\b", "RSA", "weakkey"),
    ]),
    "dsa": (("dsa", "dss"), [
        (r"\bDSA\.(?:generate|import_?[kK]ey|construct|Create)\s*\(", "DSA", "api"),
        (r"\bdsa\.(?:generate_private_key|generate_parameters|GenerateKey|GenerateParameters|Sign|Verify)\b", "DSA", "api"),
        (r"getInstance\s*\(\s*\"(?:\w+with)?DSA\"", "DSA", "api"),
        (r"\b(?:DSA_new|DSA_generate_\w+|DSA_sign|DSA_verify|EVP_PKEY_DSA|DSACryptoServiceProvider)\b", "DSA", "api"),
        (r"generateKeyPair(?:Sync)?\s*\(\s*" + Q + r"dsa" + Q + r"|\bparamiko\.DSSKey\b", "DSA", "api"),
        (r"\bssh-dss\b", "DSA", "config"),
        (r"(?<![A-Za-z_\-])DSA(?![a-z])", "DSA", "token"),
    ]),
    "ecc": (("ecdsa", "ecdh", "ec.", "secp", "prime1", "prime2", "p-256", "p-384", "p-521", "nist", "25519", "x448", "ed448", "brainpool",
             "eddsa", "elliptic", "ecc", "es256", "es384", "es512", "ec_key", "nid_x9", "ecdiffie",
             "nacl", "curve", "ecparam", "crypto_box", "crypto_sign", "crypto_scalarmult", "'ec'", '"ec"', "p256", "k256",
             "pkey_ec", "pkey::ec"), [
        # ECDH / key agreement
        (r"\bec\.ECDH\s*\(|\bcreateECDH\s*\(|\bECDiffieHellman\w*\b|getInstance\s*\(\s*\"ECDH\"|\bECDH_compute_key\b|\becdh\.(?:P256|P384|P521)\s*\(", "ECDH", "api"),
        (NAMECTX + Q + r"ECDH" + Q, "ECDH", "api"),
        (r"\bx25519\.X25519(?:PrivateKey|PublicKey)\b|\bX25519(?:PrivateKey|PublicKey)\b|\bx448\.X448\w+|\bX448PrivateKey\b", "X25519", "api"),
        (r"generateKeyPair(?:Sync)?\s*\(\s*" + Q + r"x(?:25519|448)" + Q + r"|\becdh\.X25519\s*\(|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\b", "X25519", "api"),
        (r"\bx25519_dalek::|\bEVP_PKEY_X25519\b|\bcrypto_box(?:_keypair|_easy|_beforenm|_seal)?\b|\bnacl\.(?:box|public)\b|\bcrypto_scalarmult\b|\bagreement::X25519\b", "X25519", "api"),
        (NAMECTX + Q + r"X25519" + Q, "X25519", "api"),
        # ECDSA / EdDSA signatures
        (r"\bec\.ECDSA\s*\(|\becdsa\.(?:GenerateKey|Sign\w*|Verify\w*|PrivateKey|PublicKey)\b|\bECDsa\w*\b|getInstance\s*\(\s*\"(?:\w+with)?ECDSA\"|\bECDSA_(?:do_)?(?:sign|verify)\b", "ECDSA", "api"),
        (r"\b(?:SigningKey|VerifyingKey)\.(?:generate|from_\w+)\s*\(\s*(?:[^)]*curve\s*=\s*)?(?:ecdsa\.)?(?:NIST\d+p|SECP\d+k1|BRAINPOOL\w+)", "ECDSA", "api"),
        (NAMECTX + Q + r"(?:ECDSA|EC)" + Q + r"|\becdsa-sha2-nistp\d+\b", "ECDSA", "api"),
        (r"(?:algorithms?|alg)" + Q + r"?\s*[:=]\s*\[?\s*" + Q + r"ES(?:256K?|384|512)" + Q, "ECDSA", "config"),
        (r"\bed25519\.(?:Ed25519PrivateKey|Ed25519PublicKey|GenerateKey|Sign|Verify|NewKeyFromSeed)\b|\bEd(?:25519|448)PrivateKey\b|\bed448\.Ed448\w+", "EdDSA", "api"),
        (r"generateKeyPair(?:Sync)?\s*\(\s*" + Q + r"ed(?:25519|448)" + Q + r"|\bnacl\.sign(?:ing)?\b|\bed25519_dalek::|\bEVP_PKEY_ED(?:25519|448)\b|\bcrypto_sign_(?:keypair|detached|open|seed_keypair)\b", "EdDSA", "api"),
        (NAMECTX + Q + r"(?:Ed25519|OKP)" + Q + r"|\bssh-ed25519\b|(?:alg)" + Q + r"?\s*[:=]\s*" + Q + r"EdDSA" + Q, "EdDSA", "api"),
        # Curves / generic EC key generation
        (r"\bec\.(?:generate_private_key|SECP\d+[RK]1|BrainpoolP\d+R1|EllipticCurvePrivateKey|derive_private_key)\b|\bECC\.(?:generate|import_key|construct)\s*\(", "ECC", "api"),
        (r"generateKeyPair(?:Sync)?\s*\(\s*" + Q + r"ec" + Q + r"|getInstance\s*\(\s*\"EC\"|\bEC_KEY_(?:new_by_curve_name|generate_key)\b|\bEVP_PKEY_EC\b|\bNID_(?:X9_62_prime\d+v1|secp\d+[rk]1)\b", "ECC", "api"),
        (r"\belliptic\.P(?:224|256|384|521)\s*\(|\bnew\s+(?:EC|elliptic\.ec)\s*\(\s*" + Q + r"\w+" + Q + r"|\b(?:p256|p384|k256)::\w+|\bOpenSSL::PKey::EC\b|namedCurve\s*:\s*" + Q + r"P-(?:256|384|521)" + Q, "ECC", "api"),
        # Tokens
        (r"(?<![A-Za-z])(?:ECDSA|Ecdsa|ecdsa)(?![a-z])|(?<=[a-z0-9])Ecdsa(?![a-z])", "ECDSA", "token"),
        (r"(?<![A-Za-z])(?:ECDH|Ecdh|ecdh)(?![a-z])|(?<=[a-z0-9])Ecdh(?![a-z])", "ECDH", "token"),
        (r"(?<![A-Za-z])[Xx](?:25519|448)(?![A-Za-z0-9])", "X25519", "token"),
        (r"(?<![A-Za-z])(?:Ed25519|ed25519|ED25519|Ed448|ed448|EdDSA|eddsa)(?![a-z])", "EdDSA", "token"),
        (r"\b(?:secp(?:224|256|384|521)[rk]1|prime(?:192|256)v1|nistp(?:256|384|521)|NIST(?:256|384|521)p|P-(?:256|384|521)|brainpoolP\d+[rt]1|[Cc]urve25519)\b", "ECC", "token"),
    ]),
    "dh": (("diffie", "dhparam", "dh.", "createdh", "dh_", "ffdhe", "modp", "'dh'", '"dh"', "getinstance(\"dh", "pkey_dh"), [
        (r"\bdh\.(?:generate_parameters|DHParameterNumbers|DHPrivateKey)\b|\bcreateDiffieHellman(?:Group)?\s*\(|\bgetDiffieHellman\s*\(", "DH", "api"),
        (r"generateKeyPair(?:Sync)?\s*\(\s*" + Q + r"dh" + Q + r"|getInstance\s*\(\s*\"(?:DH|DiffieHellman)\"|\b(?:DH_new|DH_generate_key|DH_compute_key|EVP_PKEY_DH|PEM_read_\w*DHparams)\b", "DH", "api"),
        (r"\b(?:ssl_)?dhparam\b|\bffdhe\d{4}\b|\bmodp\d{4}\b", "DH", "config"),
        (r"(?<![A-Za-z])(?:DiffieHellman|Diffie-Hellman|diffie_hellman|diffiehellman)(?![a-z])", "DH", "token"),
    ]),
    "md5": (("md5",), [
        (r"\bhashlib\.md5\b|\bhashlib\.new\s*\(\s*" + Q + r"md5" + Q + r"|\bMD5\.new\s*\(|\bhashes\.MD5\s*\(", "MD5", "api"),
        (r"create(?:Hash|Hmac)\s*\(\s*" + Q + r"md5" + Q + r"|getInstance\s*\(\s*\"MD5\"|\b(?:MD5_Init|MD5_Update|MD5_Final|EVP_md5)\b|\bMD5\s*\(", "MD5", "api"),
        (r"\bmd5\.(?:New|Sum)\b|\bMD5\.Create\s*\(|\bMD5CryptoServiceProvider\b|\bDigest::MD5\b|\bCryptoJS\.(?:Hmac)?MD5\b|\bhash\s*\(\s*" + Q + r"md5" + Q + r"|\bMd5::new\b|\bmd5::compute\b", "MD5", "api"),
        (r"(?<![\w.$])md5\s*\(", "MD5", "api"),
        (r"(?<![A-Za-z])(?:MD5|Md5|md5)(?![a-z])|(?<=[a-z])Md5(?![a-z])", "MD5", "token"),
    ]),
    "sha1": (("sha1", "sha-1", "sha_1"), [
        (r"createHmac\s*\(\s*" + Q + r"sha1" + Q + r"|\bHmacSHA1\b|\bCryptoJS\.HmacSHA1\b|\bHMAC_?SHA1\b", "HMAC-SHA1", "api"),
        (r"\bhashlib\.sha1\b|\bhashlib\.new\s*\(\s*" + Q + r"sha1" + Q + r"|\bSHA1?\.new\s*\(|\bhashes\.SHA1\s*\(", "SHA-1", "api"),
        (r"createHash\s*\(\s*" + Q + r"sha1" + Q + r"|getInstance\s*\(\s*\"SHA-?1\"|\b(?:SHA1_Init|SHA1_Update|SHA1_Final|EVP_sha1)\b|\bSHA1\s*\(", "SHA-1", "api"),
        (r"\bsha1\.(?:New|Sum)\b|\bSHA1\.Create\s*\(|\bSHA1(?:CryptoServiceProvider|Managed)\b|\bDigest::SHA1\b|\bCryptoJS\.SHA1\b|\bhash\s*\(\s*" + Q + r"sha1" + Q + r"|\bSha1::new\b", "SHA-1", "api"),
        (r"\bSHA1with(?:RSA|ECDSA|DSA)\b|\bsha1WithRSAEncryption\b|(?<![\w.$])sha1\s*\(", "SHA-1", "api"),
        (r"(?<![A-Za-z])(?:SHA-?1|sha-?1|Sha1|SHA_1|sha_1)(?![0-9a-z])|(?<=[a-z])Sha1(?![a-z0-9])", "SHA-1", "token"),
    ]),
    "des": (("des", "tdea"), [
        (r"\bDES3\.(?:new|MODE_\w+)\b|\balgorithms\.TripleDES\s*\(|\bTripleDES(?:\.Create|CryptoServiceProvider)?\b|\bDESede\b|\bdes-ede3?(?:-\w+)?\b|\bDES-EDE3\w*|\bEVP_des_ede3?\w*|\bdes\.NewTripleDESCipher\b|\bCryptoJS\.TripleDES\b", "3DES", "api"),
        (r"\bDES\.(?:new|MODE_\w+)\b|getInstance\s*\(\s*\"DES[/\"]|\bdes-(?:cbc|ecb|cfb|ofb)\b|\bEVP_des_(?:cbc|ecb|cfb\w*|ofb)\b|\bDES\.Create\s*\(|\bDESCryptoServiceProvider\b|\bdes\.NewCipher\b|\bCryptoJS\.DES\b|\bDES_(?:ecb|cbc|ncbc|set_key)\w*", "DES", "api"),
        (r"(?<![A-Za-z0-9])(?:3DES|TDEA|TripleDES|Triple-DES|3des)(?![a-z])", "3DES", "token"),
        (r"(?<![A-Za-z0-9_\-])DES(?![A-Za-z0-9])", "DES", "token"),
    ]),
    "rc4": (("rc4", "arc4", "arcfour"), [
        (r"\bARC4\.new\s*\(|\balgorithms\.ARC4\s*\(|\brc4\.NewCipher\b|\bEVP_rc4\b|\bCryptoJS\.RC4(?:Drop)?\b|" + CIPHCTX + Q + r"(?:rc4|arcfour|RC4|ARCFOUR)" + Q + r"|\bRC4_set_key\b", "RC4", "api"),
        (r"(?<![A-Za-z])(?:RC4|rc4|ARC4|arcfour|ARCFOUR)(?![a-z0-9])", "RC4", "token"),
    ]),
    "rc2": (("rc2", "arc2"), [
        (r"\bARC2\.new\s*\(|\bRC2\.Create\b|\bRC2CryptoServiceProvider\b|\bEVP_rc2_\w+|" + CIPHCTX + Q + r"rc2(?:-\w+)?" + Q, "RC2", "api"),
        (r"(?<![A-Za-z])(?:RC2|ARC2)(?![a-z0-9])", "RC2", "token"),
    ]),
    "blowfish": (("blowfish", "bf-", "bf_"), [
        (r"\bBlowfish\.new\s*\(|\balgorithms\.Blowfish\s*\(|\bblowfish\.NewCipher\b|\bEVP_bf_\w+|" + Q + r"bf-(?:cbc|ecb|cfb|ofb)" + Q + r"|\bBF_set_key\b|getInstance\s*\(\s*\"Blowfish", "Blowfish", "api"),
        (r"(?<![A-Za-z])(?:Blowfish|blowfish|BLOWFISH)(?![a-z])", "Blowfish", "token"),
    ]),
    "aes": (("aes", "ecb", "cbc", "gcm", "rijndael"), [
        (r"\bAES\.MODE_ECB\b|\bmodes\.ECB\s*\(|AES/ECB/|" + Q + r"aes-(?:128|192|256)-ecb" + Q + r"|\bEVP_aes_\d+_ecb\b|\bCipherMode\.ECB\b|\bAES_ecb_encrypt\b|getInstance\s*\(\s*\"AES\"\s*\)", "AES-ECB", "api"),
        (r"\bAES\.MODE_CBC\b|\bmodes\.CBC\s*\(|AES/CBC/|" + Q + r"aes-?(?:128|192|256)-?cbc" + Q + r"|\bEVP_aes_\d+_cbc\b|\bCipherMode\.CBC\b|\bAES_cbc_encrypt\b|\bcipher\.NewCBC(?:En|De)crypter\b|" + NAMECTX + Q + r"AES-CBC" + Q + r"|\bCryptoJS\.(?:mode\.CBC|AES\.(?:encrypt|decrypt))\b", "AES-CBC", "api"),
        (r"\bAESGCM(?:SIV)?\b|\bAES\.MODE_GCM\b|\bmodes\.GCM\s*\(|AES/GCM/|" + Q + r"aes-?(?:128|192|256)-?gcm" + Q + r"|\bEVP_aes_\d+_gcm\b|\bAesGcm\b|\bcipher\.NewGCM\b|" + NAMECTX + Q + r"AES-GCM" + Q + r"|\baes_gcm::|\bAes(?:128|256)Gcm\b", "AES-GCM", "api"),
        (r"\bAES\.new\s*\(|\balgorithms\.AES(?:128|256)?\s*\(|\baes\.NewCipher\b|\bAes\.Create\s*\(|\bAES_set_(?:en|de)crypt_key\b|\bAES\.MODE_(?:CTR|SIV|EAX|CCM|OCB|OFB|CFB)\b|\bAES(?:CCM|OCB3|SIV)\b", "AES", "api"),
        (r"(?<![A-Za-z])(?:AES|Aes)(?![a-z])", "AES", "token"),
    ]),
    "chacha": (("chacha", "salsa", "secretbox", "nacl.secret"), [
        (r"\bChaCha20[-_]?Poly1305\b|\bchacha20poly1305\b|" + Q + r"chacha20-poly1305" + Q + r"|\bXChaCha20\w*|\bcrypto_aead_x?chacha20poly1305\w*|\bChaCha20\.new\s*\(|\balgorithms\.ChaCha20\s*\(", "ChaCha20-Poly1305", "api"),
        (r"\bnacl\.secret\b|\bSecretBox\b|\bcrypto_secretbox\w*", "XSalsa20-Poly1305", "api"),
        (r"(?<![A-Za-z])(?:ChaCha20|chacha20|CHACHA20)", "ChaCha20-Poly1305", "token"),
    ]),
    "hmac": (("hmac",), [
        (r"createHmac\s*\(\s*" + Q + r"sha(?:224|256|384|512)" + Q + r"|\bhmac\.(?:new|New|compare_digest)\b|\bHMAC\.new\s*\(|\bHmacSHA(?:256|384|512)\b|\bHMAC_?SHA(?:256|384|512)\b|\bhashes\.HMAC\b|\bhmac\.HMAC\s*\(", "HMAC", "api"),
    ]),
    "sha2": (("sha256", "sha-256", "sha384", "sha-384", "sha512", "sha-512", "sha224", "sha_256", "sha2"), [
        (r"\bhashlib\.sha(?:224|256|384|512)\b|\bhashes\.SHA(?:224|256|384|512)\s*\(|createHash\s*\(\s*" + Q + r"sha(?:224|256|384|512)" + Q + r"|getInstance\s*\(\s*\"SHA-?(?:224|256|384|512)\"", "SHA-2", "api"),
        (r"\bsha(?:256|512)\.(?:New|Sum\d*)\b|\bSHA(?:256|384|512)\.(?:Create|new|HashData)\s*\(|\bEVP_sha(?:224|256|384|512)\b|\bSHA(?:256|384|512)_Init\b|\bSha(?:256|384|512)::(?:new|digest)\b|\bCryptoJS\.SHA(?:256|512)\b|\bDigest::SHA(?:256|384|512|2)\b", "SHA-2", "api"),
        (r"(?<![A-Za-z])(?:SHA-?(?:224|256|384|512)|sha-?(?:224|256|384|512)|Sha(?:256|384|512)|SHA2)(?![0-9])", "SHA-2", "token"),
    ]),
    "sha3": (("sha3", "sha-3", "shake", "keccak"), [
        (r"\bhashlib\.(?:sha3_\d+|shake_\d+)\b|\bhashes\.(?:SHA3_\d+|SHAKE\d+)\b|\bSHA3_\d+\.new\b|\bsha3\.(?:New\d+|Sum\d+)\b|getInstance\s*\(\s*\"SHA3-\d+\"|\bEVP_sha3_\d+\b|createHash\s*\(\s*" + Q + r"sha3-\d+" + Q, "SHA-3", "api"),
        (r"(?<![A-Za-z])(?:SHA-?3|sha-?3|SHAKE(?:128|256)|Keccak|keccak)(?![a-z])", "SHA-3", "token"),
    ]),
    "pqc": (("kyber", "mlkem", "ml-kem", "ml_kem", "dilithium", "mldsa", "ml-dsa", "ml_dsa", "sphincs", "slh-dsa",
             "slhdsa", "slh_dsa", "falcon", "fn-dsa", "fn_dsa", "fndsa", "oqs_"), [
        (r"(?i:\bml[-_]?kem[-_]?(?:512|768|1024)\b)|\bKyber(?:512|768|1024)\b|(?i:\bX25519(?:MLKEM|Kyber)768\w*)|\bOQS_KEM_alg_(?:ml_kem|kyber)_\w+|\bmlkem\.(?:GenerateKey\d+|NewDecapsulationKey\d+|NewEncapsulationKey\d+)\b", "ML-KEM", "api"),
        (r"(?i:\bml[-_]?dsa[-_]?(?:44|65|87)\b)|\bDilithium[235]\b|\bOQS_SIG_alg_(?:ml_dsa|dilithium)_\w+", "ML-DSA", "api"),
        (r"(?i:\bslh[-_]?dsa(?:[-_](?:sha2|shake)[-_]?\d+[sf])?\b)|(?i:\bsphincs(?:\+|plus)?\b)", "SLH-DSA", "api"),
        (r"(?i:\bfalcon[-_]?(?:512|1024)\b)|(?i:\bfn[-_]?dsa\b)", "FN-DSA", "api"),
        (r"(?i:(?<![a-z])(?:ml[-_]?kem|kyber)(?![a-z]))", "ML-KEM", "token"),
        (r"(?i:(?<![a-z])(?:ml[-_]?dsa|dilithium)(?![a-z]))", "ML-DSA", "token"),
    ]),
    "tls": (("sslv", "tlsv1", "tls1_", "protocol_tls", "versiontls1", "sslprotocols", "minversion"), [
        (r"\bSSLv[23](?:_METHOD|_method)?\b|\bPROTOCOL_SSLv[23]\b|\bPROTOCOL_TLSv1(?:_1)?\b|\bTLSv1(?:_1)?_method\b|\bTLSv1(?:\.1)?\b(?!\.[23])|\btls\.VersionTLS1[01]\b|\bSslProtocols\.(?:Tls|Tls11|Ssl3|Ssl2)\b|\bTLS1_(?:1_)?VERSION\b", "TLS 1.0/1.1", "config"),
    ]),
    "privkey": (("-----begin",), [
        (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----", "Private key", "secret"),
    ]),
    "tokens": (("akia", "ghp_", "gho_", "ghs_", "github_pat_", "gsk_", "xox", "sk_live_", "aiza", "sk-", "glpat-"), [
        (r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}|\bgsk_[A-Za-z0-9]{40,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bsk_live_[A-Za-z0-9]{20,}|\bAIza[0-9A-Za-z_\-]{35}\b|\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b|\bglpat-[A-Za-z0-9_\-]{20}\b", "API token", "secret"),
    ]),
    "secret": (("secret", "passw", "pwd", "api_key", "apikey", "api-key", "access_key", "accesskey", "access-key",
                "private_key", "privatekey", "private-key", "auth_token", "authtoken", "auth-token", "signing_key",
                "signingkey", "signing-key", "encryption_key", "encryptionkey", "encryption-key"), [
        (r"(?i:\b[A-Za-z0-9_]*(?:secret|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|signing[_-]?key|encryption[_-]?key)[A-Za-z0-9_]*)" + Q + r"?\s*[:=]\s*" + Q + r"[^'\"\s]{12,}" + Q, "Hardcoded secret", "secret"),
    ]),
}

# Generic algorithm superseded by a more specific one on the same line
SUBSUMES = {
    "AES": {"AES-ECB", "AES-CBC", "AES-GCM"},
    "RSA": {"RSA-PKCS1v1.5"},
    "ECC": {"ECDSA", "ECDH", "EdDSA", "X25519"},
    "SHA-1": {"HMAC-SHA1"},
    "SHA-2": {"HMAC"},
    "ECDH": {"X25519"},
}

FILE_SUBSUMES = {"AES": SUBSUMES["AES"], "ECC": SUBSUMES["ECC"]}

_PLACEHOLDER = re.compile(r"(?i)example|sample|changeme|change_me|your|xxx|dummy|placeholder|redacted|"
                          r"<[^>]*>|\$\{|\{\{|%s|\*\*\*|todo|fake|test|null|none|undefined|process\.env|os\.environ")


def _entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _compile() -> list[tuple[tuple[str, ...], re.Pattern, list[tuple[str, str]]]]:
    compiled = []
    for _, (keywords, rules) in GROUPS.items():
        parts, meta = [], []
        for i, (pat, algo, kind) in enumerate(rules):
            parts.append(f"(?P<r{i}>{pat})")
            meta.append((algo, kind))
        compiled.append((keywords, re.compile("|".join(parts), re.MULTILINE), meta))
    return compiled


_COMPILED = _compile()
_PY_DOCSTRING = re.compile(r'^[ \t]*[rRbBuUfF]{0,2}("""|\'\'\')[\s\S]*?\1', re.MULTILINE)
_BLOCK_COMMENT = re.compile(r"/\*[\s\S]*?\*/")
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}
# Words that make an identifier like rsa_key / rsaPrivate / md5Hash clearly cryptographic
_CRYPTO_WORDS = {
    "key", "keys", "priv", "private", "pub", "public", "sign", "signer", "signature", "sig", "verify",
    "verifier", "encrypt", "encrypted", "encryption", "encryptor", "decrypt", "decryption", "decryptor",
    "cipher", "ciphertext", "padding", "oaep", "pss", "pkcs", "pkcs1", "bits", "size", "len", "length",
    "modulus", "exponent", "keypair", "pair", "cert", "certificate", "pem", "der", "hash", "hashes",
    "hasher", "digest", "mac", "hmac", "nonce", "iv", "secret", "shared", "exchange", "agreement",
    "curve", "point", "alg", "algo", "algorithm", "gen", "generate", "generator", "wrap", "unwrap",
    "kem", "encap", "decap", "enc", "dec", "ctx", "context", "engine", "provider", "impl", "sum",
    "checksum", "salt", "pass", "password", "token", "jwt", "jwk", "x509", "ssh", "tls", "ssl",
    "block", "stream", "mode", "crypt", "crypto", "util", "utils", "helper", "service", "params",
}
_IDENT_TAIL = re.compile(r"_?([A-Za-z][a-z0-9]*)")
_NL = re.compile("\n")


def _block_ranges(text: str, ext: str) -> list[tuple[int, int]]:
    if ext in (".py", ".pyw"):
        return [m.span() for m in _PY_DOCSTRING.finditer(text)]
    if ext in SLASH_COMMENT or ext in (".css",):
        return [m.span() for m in _BLOCK_COMMENT.finditer(text)]
    return []


def _context(prefix: str, ext: str) -> str:
    """Classify the text before a match on its line: 'comment', 'string' or 'code'."""
    stripped = prefix.lstrip()
    if stripped.startswith(("#", "//", "*", "/*", "--", ";", "<!--", "%")) and not stripped.startswith(("#include", "#define", "#if", "#import")):
        if stripped.startswith("#") and ext in SLASH_COMMENT and ext != ".php":
            return "code"  # C preprocessor etc.
        return "comment"
    quote = None
    i = 0
    while i < len(prefix):
        ch = prefix[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in "\"'`":
                quote = ch
            elif ch == "#" and ext in HASH_COMMENT:
                return "comment"
            elif ch == "/" and prefix[i:i + 2] == "//" and ext in SLASH_COMMENT:
                return "comment"
        i += 1
    return "string" if quote else "code"


def _valid_secret(match: str) -> bool:
    m = re.search(r"[:=]\s*['\"]([^'\"]+)['\"]", match)
    if not m:
        return False
    val = m.group(1)
    if not val.isascii() or " " in val.strip():  # prose / translated UI text, not credentials
        return False
    if _PLACEHOLDER.search(val) or len(set(val)) < 6:
        return False
    if re.fullmatch(r"[a-z_\-.]+", val) or "/" in val and "." in val:  # plain words, paths, URLs
        return False
    return _entropy(val) >= 3.3


def scan_file(path: str, text: str) -> list[dict]:
    """Scan a single file and return deduplicated findings."""
    kind = file_kind(path)
    if kind is None:
        return []
    low = text.lower()
    ext = os.path.splitext(path.lower())[1]
    if path.lower().rsplit("/", 1)[-1].startswith(".env") or path.lower().endswith("dockerfile"):
        ext = ".env" if ".env" in path.lower() else ""
    line_starts: list[int] | None = None
    blocks: list[tuple[int, int]] = []
    block_starts: list[int] = []
    raw: dict[tuple[int, str], dict] = {}

    def candidate_lines(keywords: tuple[str, ...]) -> list[int]:
        """Line indices containing any keyword (C-speed substring search)."""
        hits: set[int] = set()
        for k in keywords:
            i = low.find(k)
            while i != -1:
                li = bisect_right(line_starts, i) - 1
                hits.add(li)
                i = low.find(k, line_starts[li + 1] if li + 1 < len(line_starts) else len(low))
        return sorted(hits)

    big_data = kind != "source" and len(text) > 200_000  # large JSON/YAML data: only look for leaked keys
    for keywords, regex, meta in _COMPILED:
        if (kind == "key" or big_data) and meta[0][1] != "secret":
            continue
        if not any(k in low for k in keywords):
            continue
        if line_starts is None:
            line_starts = [0] + [mm.end() for mm in _NL.finditer(text)]
            blocks = _block_ranges(text, ext)
            block_starts = [a for a, _ in blocks]
        matches = []
        for li in candidate_lines(keywords):
            end = line_starts[li + 1] if li + 1 < len(line_starts) else len(text)
            matches.extend(regex.finditer(text, line_starts[li], end))
        for m in matches:
            algo, rkind = meta[int(m.lastgroup[1:])]
            start = m.start()
            line_idx = bisect_right(line_starts, start) - 1
            line_begin = line_starts[line_idx]
            prefix = text[line_begin:start]
            in_block = False
            if blocks:
                bi = bisect_right(block_starts, start) - 1
                in_block = bi >= 0 and start < blocks[bi][1]
            ctx = "comment" if in_block else _context(prefix, ext)

            if rkind == "secret":
                if algo == "Hardcoded secret" and (kind != "source" and kind != "config" or not _valid_secret(m.group(0))):
                    continue
                if algo == "Private key":
                    nxt = text[m.end():m.end() + 200]
                    conf = "high" if re.search(r"[A-Za-z0-9+/=]{40,}", nxt) else "low"
                else:
                    conf = "low" if ctx == "comment" or _PLACEHOLDER.search(m.group(0)) else "high"
            elif rkind == "weakkey":
                conf = "low" if ctx == "comment" else "high"
            elif rkind in ("api", "config"):
                conf = "low" if ctx == "comment" or (rkind == "api" and kind != "source") else "high"
            else:  # token
                nxt = text[m.end():m.end() + 1]
                if nxt == "_" or (nxt.isalpha() and nxt.isupper()):
                    t = _IDENT_TAIL.match(text, m.end())
                    if not t or t.group(1).lower() not in _CRYPTO_WORDS:
                        continue  # e.g. rsa_number, desCode: not cryptographic
                conf = "medium" if (kind == "source" and ctx == "code") else "low"

            key = (line_idx, algo)
            prev = raw.get(key)
            weak_key = rkind == "weakkey"
            if prev:
                prev["weak_key"] = prev["weak_key"] or weak_key
                if _CONF_RANK[conf] > _CONF_RANK[prev["confidence"]]:
                    prev.update(confidence=conf, detection=rkind if not weak_key else prev["detection"], match=m.group(0)[:80])
                continue
            raw[key] = dict(algorithm=algo, line_idx=line_idx, confidence=conf,
                            detection="api" if weak_key else rkind, context=ctx,
                            match=m.group(0)[:80], weak_key=weak_key)

    if not raw:
        return []

    # Drop generic algorithms superseded by a specific one on the same line
    by_line: dict[int, set[str]] = {}
    for (li, algo) in raw:
        by_line.setdefault(li, set()).add(algo)
    in_file = {algo for (_, algo) in raw}
    lines = text.split("\n")
    findings = []
    for (li, algo), f in raw.items():
        specific = SUBSUMES.get(algo)
        if specific and specific & by_line[li]:
            continue
        # a bare "AES"/curve name (import, type hint) adds nothing when the file shows the concrete mode/scheme
        if f["detection"] == "token" and algo in FILE_SUBSUMES and FILE_SUBSUMES[algo] & in_file:
            continue
        lo, hi = max(0, li - 1), min(len(lines), li + 2)
        findings.append(dict(
            filename=path,
            line_number=li + 1,
            algorithm=algo,
            classification=info(algo)["classification"],
            confidence=f["confidence"],
            detection_method=f["detection"],
            match=f["match"],
            weak_key=f["weak_key"],
            code_snippet="\n".join(l.rstrip()[:180] for l in lines[lo:hi]),
            snippet_start=lo + 1,
        ))
    findings.sort(key=lambda x: x["line_number"])
    return findings


def scan_files(file_map: dict[str, str]) -> list[dict]:
    """Scan every file in ``{path: text}`` and return all findings."""
    out: list[dict] = []
    for path, text in file_map.items():
        if should_skip_path(path):
            continue
        out.extend(scan_file(path, text))
    return out


def language_stats(paths: Iterable[str]) -> dict[str, int]:
    c: Counter = Counter()
    for p in paths:
        lang = LANGUAGES.get(os.path.splitext(p.lower())[1])
        if lang:
            c[lang] += 1
    return dict(c.most_common(8))
