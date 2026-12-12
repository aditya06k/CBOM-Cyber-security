"""Labeled accuracy corpus.

Each case: (path, source, expected, forbidden)
  expected  - algorithms that MUST be reported with medium/high confidence
  forbidden - algorithms that must NOT be reported with medium/high confidence
Anything reported at medium/high that is not expected counts as a false positive.
"""

CASES = [
    # ---------------------------------------------------------------- Python
    ("app/crypto_py.py", '''
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES, DES3
import hashlib

key = RSA.generate(2048)
cipher = PKCS1_OAEP.new(key.publickey())
digest = hashlib.md5(data).hexdigest()
legacy = DES3.new(k, DES3.MODE_CBC, iv)
''', {"RSA", "MD5", "3DES", "AES"}, set()),
    ("app/pyca.py", '''
from cryptography.hazmat.primitives.asymmetric import ec, x25519, ed25519, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes

priv = ec.generate_private_key(ec.SECP256R1())
sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))
shared = x25519.X25519PrivateKey.generate().exchange(peer)
signer = ed25519.Ed25519PrivateKey.generate()
box = AESGCM(AESGCM.generate_key(bit_length=256))
''', {"ECC", "ECDSA", "X25519", "EdDSA", "AES-GCM", "SHA-2"}, set()),
    ("app/weak_rsa.py", '''
from cryptography.hazmat.primitives.asymmetric import rsa, padding
k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ct = k.public_key().encrypt(msg, padding.PKCS1v15())
''', {"RSA", "RSA-PKCS1v1.5"}, set()),
    ("app/ecb.py", '''
from Crypto.Cipher import AES
c = AES.new(key, AES.MODE_ECB)
sha = hashlib.sha1(pw).hexdigest()
''', {"AES-ECB", "SHA-1"}, {"AES"}),
    ("app/pqc.py", '''
import oqs
kem = oqs.KeyEncapsulation("ML-KEM-768")
sig = oqs.Signature("ML-DSA-65")
h = hashlib.sha3_256(b"x")
''', {"ML-KEM", "ML-DSA", "SHA-3"}, set()),
    ("app/nacl_use.py", '''
import nacl.signing, nacl.public, nacl.secret
sk = nacl.signing.SigningKey.generate()
box = nacl.public.Box(alice, bob)
sb = nacl.secret.SecretBox(key)
''', {"EdDSA", "X25519", "XSalsa20-Poly1305"}, set()),
    ("app/ssl_cfg.py", '''
import ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
''', {"TLS 1.0/1.1"}, set()),
    # ---------------------------------------------------------------- JavaScript / TypeScript
    ("web/server.js", '''
const crypto = require('crypto');
const h = crypto.createHash('md5').update(buf).digest('hex');
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const ecdh = crypto.createECDH('prime256v1');
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const legacy = crypto.createCipheriv('des-ede3-cbc', k, iv);
''', {"MD5", "AES-GCM", "ECDH", "RSA", "3DES"}, set()),
    ("web/token.ts", '''
import jwt from 'jsonwebtoken';
export const sign = (p: object) => jwt.sign(p, privateKey, { algorithm: 'RS256' });
const mac = crypto.createHmac('sha256', secret).update(body).digest('hex');
''', {"RSA", "HMAC"}, set()),
    ("web/subtle.ts", '''
const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
const aes = await crypto.subtle.generateKey({ name: "AES-CBC", length: 256 }, true, ["encrypt"]);
''', {"ECDSA", "AES-CBC"}, set()),
    ("web/legacy.js", '''
var enc = CryptoJS.AES.encrypt(msg, pass).toString();
var h = CryptoJS.SHA1(msg);
var r = CryptoJS.RC4.encrypt(msg, k);
''', {"AES-CBC", "SHA-1", "RC4"}, set()),
    # ---------------------------------------------------------------- Java / Kotlin
    ("src/main/java/Crypto.java", '''
Cipher c = Cipher.getInstance("AES");
Cipher r = Cipher.getInstance("RSA/ECB/PKCS1Padding");
MessageDigest md = MessageDigest.getInstance("SHA-1");
KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
Signature s = Signature.getInstance("SHA256withECDSA");
KeyAgreement ka = KeyAgreement.getInstance("ECDH");
SecretKeyFactory f = SecretKeyFactory.getInstance("DESede");
Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
''', {"AES-ECB", "RSA-PKCS1v1.5", "SHA-1", "ECC", "ECDSA", "ECDH", "3DES", "AES-GCM"}, set()),
    ("app/Auth.kt", '''
val md = MessageDigest.getInstance("MD5")
val kpg = KeyPairGenerator.getInstance("RSA")
kpg.initialize(2048)
''', {"MD5", "RSA"}, set()),
    # ---------------------------------------------------------------- Go
    ("pkg/crypto.go", '''
import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/md5"
    "crypto/rsa"
    "crypto/sha256"
)
func run() {
    k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    r, _ := rsa.GenerateKey(rand.Reader, 2048)
    h := md5.Sum(data)
    s := sha256.Sum256(data)
    ct, _ := rsa.EncryptPKCS1v15(rand.Reader, &r.PublicKey, msg)
}
''', {"ECDSA", "RSA", "MD5", "SHA-2", "RSA-PKCS1v1.5"}, set()),
    ("pkg/kex.go", '''
func kex() {
    priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
    dk, _ := mlkem.GenerateKey768()
    cfg := &tls.Config{MinVersion: tls.VersionTLS10}
}
''', {"X25519", "ML-KEM", "TLS 1.0/1.1"}, set()),
    # ---------------------------------------------------------------- Rust
    ("src/lib.rs", '''
use rsa::{RsaPrivateKey, Pkcs1v15Encrypt};
use ed25519_dalek::SigningKey;
use aes_gcm::Aes256Gcm;
let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;
let enc = pub_key.encrypt(&mut rng, Pkcs1v15Encrypt, &data[..])?;
let mut h = Sha256::new();
''', {"RSA", "RSA-PKCS1v1.5", "EdDSA", "AES-GCM", "SHA-2"}, set()),
    # ---------------------------------------------------------------- C / C++
    ("native/crypto.c", '''
#include <openssl/rsa.h>
#include <openssl/md5.h>
RSA *r = RSA_generate_key(1024, RSA_F4, NULL, NULL);
MD5_Init(&ctx);
EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);
EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
''', {"RSA", "MD5", "3DES", "AES-GCM", "ECC"}, set()),
    # ---------------------------------------------------------------- C#
    ("Services/Hash.cs", '''
using var md5 = MD5.Create();
using var sha1 = SHA1.Create();
var rsa = RSA.Create(2048);
using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
aes.Mode = CipherMode.ECB;
var gcm = new AesGcm(key);
''', {"MD5", "SHA-1", "RSA", "ECDSA", "AES-ECB", "AES-GCM"}, set()),
    # ---------------------------------------------------------------- PHP / Ruby
    ("web/legacy.php", '''
<?php
$h = md5($password);
$e = openssl_encrypt($data, 'aes-128-ecb', $key);
openssl_public_encrypt($data, $out, $pub);
''', {"MD5", "AES-ECB", "RSA"}, set()),
    ("lib/sign.rb", '''
key = OpenSSL::PKey::RSA.new(2048)
digest = Digest::SHA1.hexdigest(body)
''', {"RSA", "SHA-1"}, set()),
    # ---------------------------------------------------------------- Config / keys / secrets
    ("deploy/nginx.conf", '''
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256';
ssl_dhparam /etc/ssl/dhparam.pem;
''', {"TLS 1.0/1.1", "DH"}, set()),
    ("config/id_rsa.pem", '''-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun
VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK
-----END RSA PRIVATE KEY-----
''', {"Private key"}, set()),
    ("app/settings.py", '''
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLQ"
DB_PASSWORD = "Tr0ub4dor&3-xK9#mQ2v"
''', {"API token", "Hardcoded secret"}, set()),

    # ================================================================ false-positive traps
    ("app/web.py", '''
import falcon
app = falcon.App()
def describe(design, destination):
    """Describe the design."""
    return design.description
''', set(), {"FN-DSA", "DES"}),
    ("app/docs_comment.py", '''
# We previously used RSA and MD5 here; migrated to ML-KEM.
def handler(req):
    return ok()
''', set(), {"RSA", "MD5", "ML-KEM"}),
    ("web/ui.js", '''
// TODO: explain ECDH vs RSA in the tooltip
const label = "This simulator shows how ECDH and RSA handshakes work";
const desc = "Les données des utilisateurs";
''', set(), {"ECDH", "RSA", "DES"}),
    ("ci/.travis.yml", '''
  - pyenv_uri=https://github.com/yyuu/pyenv/archive/59c796c138a04a315171ee3d3275222a0f3bc781.tar.gz
  - echo "7f196bfa6fafc7944b6dcc9bf4d037f91625a677463a69a2a3be6c31dcac91bb *${file}"
''', set(), {"Hardcoded secret", "API token"}),
    ("app/env_example.py", '''
GROQ_API_KEY = "your_key_here"
password = "changeme123456"
api_key = os.environ.get("API_KEY", "")
SECRET_KEY = "${SECRET_KEY_FROM_VAULT}"
''', set(), {"Hardcoded secret", "API token"}),
    ("app/models.py", '''
class Address:
    des_code = models.CharField()
    rsa_number = None  # Regional Service Area number
    def process(self):
        return self.address
''', set(), {"DES"}),
    ("web/hybrid.ts", '''
const group = "X25519MLKEM768";
const kem = new MlKem768();
''', {"ML-KEM"}, {"X25519"}),
    ("docs_like/readme_snippet.txt", '''
To generate a key run: openssl genrsa -out key.pem 2048
-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----
''', set(), {"Private key", "RSA"}),
    ("app/tls_ok.go", '''
cfg := &tls.Config{MinVersion: tls.VersionTLS12}
proto := "TLSv1.2"
''', set(), {"TLS 1.0/1.1"}),
    ("app/ssldes.java", '''
String label = "Cipher suites";
int dest = describeDestination();
''', set(), {"DES"}),
]
