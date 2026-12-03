#!/usr/bin/env python3
"""Prove an INSTALLED kunuleco_xwing wheel is libsodium 1.0.22's X-Wing from the lock, and that it refuses what it must.

Usage:  <venv>/bin/python -I prove_xwing.py <xwing/lock.json> <xwing/vectors.json>

Run it with the interpreter of a fresh venv into which the wheel under test, and nothing else, was installed; every build job
runs it on the runner that built the wheel (as prove_slhdsa.py).

What it asserts, in order:
1. The module that imports is the venv's own, and the wheel holds exactly one extension module.
2. The linked libsodium is the lock's version, at run time (sodium_version_string), and the sizes are X-Wing's (typed here).
3. libsodium's own IETF KATs (kem_xwing.c: the pk and ct prefixes and the full secret) and its tv_kem_xwing (kem_xwing.exp),
   then the same KATs made FULL by a second implementation (RustCrypto): public_key(seed) is the whole pk,
   encapsulate_deterministic is the whole ct and the secret, and decapsulate gives the secret back.
4. A generated key and a fresh encapsulation round-trip; two generated keys differ, and two encapsulations to one key differ in
   ct and secret (libsodium draws the randomness), so a constant cannot pass.
5. NEGATIVE: one byte flipped in the ML-KEM part of a ct, in its X25519 part, and in the secret key each give a DIFFERENT
   secret (implicit rejection: no error, and nothing that matches); an X25519 part that is the all-zero point (low order) is
   refused by decapsulate and by encapsulate (in the pk), with Error, and the caller's output buffer is left zeroed; every
   argument of the wrong length is refused with Error before libsodium is called; a secret key or a secret output given as
   bytes (not a bytearray the caller can clear) is a TypeError.

Step 5 is what makes the rest mean something: a decapsulation that returned the encapsulated secret for ANY input would pass
steps 3 and 4's positive halves.

Exit 0 = PASS. Any failure raises and the job fails.
"""
import json
import os
import sys

#: X-Wing's sizes (draft-connolly-cfrg-xwing-kem; libsodium crypto_kem_xwing.h), typed here.
SIZES = {"PUBLICKEYBYTES": 1216, "SECRETKEYBYTES": 32, "CIPHERTEXTBYTES": 1120, "SHAREDSECRETBYTES": 32, "SEEDBYTES": 32}
MLKEM_CT = 1088          # ML-KEM-768's ciphertext; the X25519 part is the last 32 bytes of an X-Wing ct
MLKEM_PK = 1184          # ML-KEM-768's encapsulation key; the X25519 part is the last 32 bytes of an X-Wing pk


def check(cond, what):
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    print(f"ok   {what}")


def refused(m, call, what, exc=None):
    try:
        call()
    except (exc or m.Error):
        check(True, what)
        return
    raise SystemExit(f"FAIL: {what}: not refused")


def main(lock_path, vectors_path):
    lock = json.load(open(lock_path))
    import kunuleco_xwing as m

    ext = os.path.realpath(m.__file__)
    check(ext.startswith(os.path.realpath(sys.prefix) + os.sep), f"the extension is the venv's own: {ext}")
    site = os.path.dirname(ext)
    mine = [f for f in os.listdir(site) if f.startswith("kunuleco_xwing") and f.endswith((".so", ".pyd", ".dylib"))]
    check(len(mine) == 1, f"exactly one kunuleco_xwing extension: {mine}")

    check(m.sodium_version() == lock["libsodium"]["version"], f"the linked libsodium is the lock's: {m.sodium_version()}")
    for name, size in SIZES.items():
        check(getattr(m, name) == size, f"{name} = {size}")
    check(issubclass(m.Error, ValueError) and m.Error.__module__ == "kunuleco_xwing", "Error is the module's own exception")

    v = json.load(open(vectors_path))
    for i, k in enumerate(v["ietf_kats"]):
        sk = bytearray.fromhex(k["seed"])
        pk = m.public_key(sk)
        ss = bytearray(32)
        ct = m.encapsulate_deterministic(pk, bytes.fromhex(k["randomness"]), ss)
        check(pk.hex().startswith(k["ek_prefix"]) and ct.hex().startswith(k["ct_prefix"]) and ss.hex() == k["ss"],
              f"libsodium's IETF KAT {i}: pk prefix, ct prefix, secret")
        back = bytearray(32)
        m.decapsulate(ct, sk, back)
        check(back == ss, f"libsodium's IETF KAT {i}: decapsulate gives the secret")
    e = v["libsodium_exp"]
    sk = bytearray.fromhex(e["seed"])
    check(sk.hex() == e["sk"], "kem_xwing.exp: the secret key is the seed")
    pk = m.public_key(sk)
    ss = bytearray(32)
    ct = m.encapsulate_deterministic(pk, bytes.fromhex(e["randomness"]), ss)
    check(pk.hex().startswith(e["pk_prefix"]) and ct.hex().startswith(e["ct_prefix"]) and ss.hex() == e["ss"],
          "kem_xwing.exp (seed 00..1f, randomness 40..7f): pk prefix, ct prefix, secret")
    for i, k in enumerate(v["full"]):
        sk = bytearray.fromhex(k["seed"])
        pk = m.public_key(sk)
        check(pk.hex() == k["pk"], f"FULL KAT {i}: the whole public key (RustCrypto's)")
        ss = bytearray(32)
        ct = m.encapsulate_deterministic(pk, bytes.fromhex(k["randomness"]), ss)
        check(ct.hex() == k["ct"] and ss.hex() == k["ss"], f"FULL KAT {i}: the whole ciphertext and the secret")
        back = bytearray(32)
        m.decapsulate(bytes.fromhex(k["ct"]), sk, back)
        check(back.hex() == k["ss"], f"FULL KAT {i}: decapsulate of RustCrypto's ciphertext gives the secret")

    sk1, sk2 = bytearray(32), bytearray(32)
    pk1, pk2 = m.generate(sk1), m.generate(sk2)
    check(sk1 != sk2 and pk1 != pk2 and any(sk1), "two generated keys differ")
    check(m.public_key(sk1) == pk1, "a generated key's public key is public_key(its secret key)")
    s1, s2 = bytearray(32), bytearray(32)
    c1, c2 = m.encapsulate(pk1, s1), m.encapsulate(pk1, s2)
    check(c1 != c2 and s1 != s2 and len(c1) == 1120, "two encapsulations to one key differ in ct and secret")
    for c, s in ((c1, s1), (c2, s2)):
        back = bytearray(32)
        m.decapsulate(c, sk1, back)
        check(back == s, "a fresh encapsulation decapsulates to its secret")

    # 5. NEGATIVE
    for at, part in ((0, "the ML-KEM part (first byte)"), (MLKEM_CT - 1, "the ML-KEM part (last byte)"),
                     (MLKEM_CT, "the X25519 part (first byte)"), (1119, "the X25519 part (last byte)")):
        bad = bytearray(c1)
        bad[at] ^= 0x01
        back = bytearray(32)
        try:
            m.decapsulate(bytes(bad), sk1, back)
            check(back != s1 and any(back), f"a ct with one byte flipped in {part} gives a different secret")
        except m.Error:
            check(back == bytearray(32), f"a ct with one byte flipped in {part} is refused, the output zeroed")
    other = bytearray(sk1)
    other[0] ^= 0x01
    back = bytearray(32)
    m.decapsulate(c1, other, back)
    check(back != s1, "another secret key gives a different secret")
    low = bytearray(c1)
    low[MLKEM_CT:] = bytes(32)
    back = bytearray(b"\xff" * 32)
    refused(m, lambda: m.decapsulate(bytes(low), sk1, back), "a ct whose X25519 part is the zero point is refused")
    check(back == bytearray(32), "the refused decapsulation left the output zeroed")
    lowpk = bytearray(pk1)
    lowpk[MLKEM_PK:] = bytes(32)
    out = bytearray(b"\xff" * 32)
    refused(m, lambda: m.encapsulate(bytes(lowpk), out), "a pk whose X25519 part is the zero point is refused")
    check(out == bytearray(32), "the refused encapsulation left the output zeroed")
    for n in (0, 1215, 1217):
        refused(m, lambda: m.encapsulate(bytes(n), bytearray(32)), f"a pk of {n} bytes is refused")
    for n in (0, 1119, 1121):
        refused(m, lambda: m.decapsulate(bytes(n), bytearray(sk1), bytearray(32)), f"a ct of {n} bytes is refused")
    for n in (0, 31, 33):
        refused(m, lambda: m.public_key(bytearray(n)), f"a secret key of {n} bytes is refused (public_key)")
        refused(m, lambda: m.generate(bytearray(n)), f"an sk_out of {n} bytes is refused (generate)")
        refused(m, lambda: m.decapsulate(c1, bytearray(n), bytearray(32)), f"a secret key of {n} bytes is refused (decapsulate)")
        refused(m, lambda: m.encapsulate(pk1, bytearray(n)), f"an ss_out of {n} bytes is refused (encapsulate)")
    for n in (0, 63, 65):
        refused(m, lambda: m.encapsulate_deterministic(pk1, bytes(n), bytearray(32)), f"randomness of {n} bytes is refused")
    refused(m, lambda: m.public_key(bytes(32)), "a secret key as bytes is a TypeError (public_key)", TypeError)
    refused(m, lambda: m.generate(bytes(32)), "sk_out as bytes is a TypeError (generate)", TypeError)
    refused(m, lambda: m.decapsulate(c1, bytes(sk1), bytearray(32)), "a secret key as bytes is a TypeError (decapsulate)",
            TypeError)
    refused(m, lambda: m.encapsulate(pk1, bytes(32)), "ss_out as bytes is a TypeError (encapsulate)", TypeError)
    refused(m, lambda: m.decapsulate(c1, sk1, bytes(32)), "ss_out as bytes is a TypeError (decapsulate)", TypeError)
    print("PASS: kunuleco_xwing", m.sodium_version())


if __name__ == "__main__":
    main(*sys.argv[1:])
