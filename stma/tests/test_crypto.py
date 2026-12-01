"""Unit tests of the cryptographic building blocks."""

import pytest
from Crypto.Cipher import DES

from stma.common import crypto_utils as cu
from stma.common import e2e


@pytest.fixture(scope="module")
def rsa_keys():
    return cu.generate_rsa_keypair(), cu.generate_rsa_keypair()


# ------------------------------------------------------------------- DES
def test_des_roundtrip_and_random_iv():
    key = cu.generate_des_key()
    assert len(key) == 8
    iv1, ct1 = cu.des_encrypt(key, b"Summer training report")
    iv2, ct2 = cu.des_encrypt(key, b"Summer training report")
    assert iv1 != iv2 and ct1 != ct2                       # same plaintext -> different ciphertext
    assert cu.des_decrypt(key, iv1, ct1) == b"Summer training report"


def test_des_key_has_odd_parity():
    key = cu.generate_des_key()
    assert all(bin(b).count("1") % 2 == 1 for b in key)


def test_des_matches_reference_implementation():
    key = cu.generate_des_key()
    iv, ct = cu.des_encrypt(key, b"12345678")
    raw = DES.new(key, DES.MODE_CBC, iv=iv).decrypt(ct)
    assert raw[:8] == b"12345678" and raw[8:] == b"\x08" * 8   # PKCS#7 block


def test_des_wrong_key_fails():
    iv, ct = cu.des_encrypt(cu.generate_des_key(), b"secret grade: A")
    with pytest.raises(cu.CryptoError):
        for _ in range(20):                                    # padding check may pass by luck
            cu.des_decrypt(cu.generate_des_key(), iv, ct)


# ------------------------------------------------------------------- RSA
def test_rsa_oaep_wrap_unwrap(rsa_keys):
    priv, other = rsa_keys
    secret = cu.generate_des_key()
    wrapped = cu.rsa_wrap(cu.public_pem(priv), secret)
    assert len(wrapped) == 256
    assert cu.rsa_unwrap(priv, wrapped) == secret
    with pytest.raises(cu.CryptoError):
        cu.rsa_unwrap(other, wrapped)


def test_rsa_pss_signature(rsa_keys):
    priv, other = rsa_keys
    sig = cu.sign(priv, b"evaluation: passed")
    assert cu.verify(cu.public_pem(priv), b"evaluation: passed", sig)
    assert not cu.verify(cu.public_pem(priv), b"evaluation: failed", sig)
    assert not cu.verify(cu.public_pem(other), b"evaluation: passed", sig)


def test_private_key_export_is_password_protected(rsa_keys):
    priv, _ = rsa_keys
    pem = cu.private_pem(priv, "correct horse")
    assert b"ENCRYPTED PRIVATE KEY" in pem
    assert cu.load_key(pem, "correct horse").n == priv.n
    with pytest.raises(cu.CryptoError):
        cu.load_key(pem, "wrong password")


def test_fingerprint_stable(rsa_keys):
    priv, other = rsa_keys
    assert cu.fingerprint(cu.public_pem(priv)) == cu.fingerprint(cu.public_pem(priv))
    assert cu.fingerprint(cu.public_pem(priv)) != cu.fingerprint(cu.public_pem(other))


# --------------------------------------------------------------- passwords
def test_password_hashing():
    h, salt, it = cu.hash_password("MyPassw0rd!")
    assert cu.verify_password("MyPassw0rd!", h, salt, it)
    assert not cu.verify_password("mypassw0rd!", h, salt, it)
    h2, salt2, _ = cu.hash_password("MyPassw0rd!")
    assert salt != salt2 and h != h2                         # salted


# ---------------------------------------------------------------- envelopes
def test_message_sign_then_encrypt(rsa_keys):
    priv, _ = rsa_keys
    key = cu.generate_des_key()
    iv, ct = e2e.seal_message(key, priv, 1, "alice", "bob", "sid", "hello")
    assert b"hello" not in ct
    inner, sig, ver = e2e.open_message(key, iv, ct)
    assert inner["text"] == "hello" and ver == 1
    assert e2e.verify_inner(cu.public_pem(priv), inner, sig)
    inner["text"] = "hacked"
    assert not e2e.verify_inner(cu.public_pem(priv), inner, sig)


def test_document_tamper_detection(rsa_keys):
    priv, _ = rsa_keys
    key = cu.generate_des_key()
    data = b"%PDF-1.4 training report contents " * 100
    iv, ct, inner = e2e.seal_document(key, priv, 3, "alice", "bob", "sid",
                                      "training_report", "report.pdf", data)
    assert data[:20] not in ct
    inner2, data2, sig, ver = e2e.open_document(key, iv, ct)
    assert data2 == data and ver == 3 and inner2 == inner
    assert e2e.verify_inner(cu.public_pem(priv), inner2, sig)
    # flip one ciphertext bit in the middle of the file: it still decrypts (CBC has
    # no integrity of its own), so the signed SHA-256 is what must expose it
    bad = bytearray(ct)
    bad[len(bad) // 2] ^= 0x01
    inner3, data3, sig3, _ = e2e.open_document(key, iv, bytes(bad))
    assert data3 != data
    assert e2e.verify_inner(cu.public_pem(priv), inner3, sig3)      # header is intact...
    assert cu.sha256_hex(data3) != inner3["sha256"]                 # ...the content is not


def test_key_record_rotation_chain(rsa_keys):
    old_sig, new_sig = rsa_keys
    enc = cu.generate_rsa_keypair()
    rec = e2e.key_record("alice", 2, cu.public_pem(enc), cu.public_pem(new_sig), 1.0)
    sig = e2e.sign_key_record(old_sig, rec)
    assert e2e.verify_key_record(cu.public_pem(old_sig), rec, sig)
    assert not e2e.verify_key_record(cu.public_pem(new_sig), rec, sig)
    rec["enc_pem"] = cu.public_pem(new_sig)                  # attacker swaps a key
    assert not e2e.verify_key_record(cu.public_pem(old_sig), rec, sig)
