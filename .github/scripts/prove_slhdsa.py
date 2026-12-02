#!/usr/bin/env python3
"""Prove an INSTALLED kunuleco_slhdsa wheel is OpenSSL's SLH-DSA from the lock, and that it refuses what it must.

Usage:  <venv>/bin/python -I prove_slhdsa.py <sqlcipher3/lock.json> <slhdsa/lock.json> <slhdsa/vectors.json> [<openssl CLI>]

Run it with the interpreter of a fresh venv into which the wheel under test, and nothing else, was installed; every build job
runs it on the runner that built the wheel (as prove_sqlcipher.py). The optional OpenSSL command line is a test-only build of the
same verified tarball (Linux): when given, it signs and the wheel verifies, and the wheel signs and it verifies.

What it asserts, in order:
1. The module that imports is the venv's own, and the wheel holds exactly one extension module.
2. The linked OpenSSL is the lock's version, at run time (OpenSSL_version).
3. The sets are exactly the lock's three; any other set or algorithm is refused.
4. NIST's FIPS 205 vectors (a subset of the node's fixture): sigVer accepted exactly when NIST says, deterministic sigGen byte-exact.
5. A generated key has FIPS 205's layout, signs (hedged: two signatures differ) and verifies, and the caller's key is unchanged.
6. NEGATIVE: one byte flipped in each region of the signature (R, FORS, the hypertree's layers), a truncated and an over-long
   signature, a public key of the wrong length, another public key and the wrong context are all refused, and a context over
   255 bytes is refused by sign and verify.
7. With a CLI: OpenSSL's own pkeyutl and the wheel verify each other's signatures, under a context.

Step 6 is what makes the rest mean something: a verifier that accepts everything passes steps 4 and 5's positive halves.

Exit 0 = PASS. Any failure raises and the job fails.
"""
import json
import os
import subprocess
import sys
import tempfile

#: FIPS 205 Table 2 (SHA2, small), typed here: n, d, h', a, k, len, |sig|.
PARAMS = {
    "SLH-DSA-SHA2-128s": (16, 7, 9, 12, 14, 35, 7856),
    "SLH-DSA-SHA2-192s": (24, 7, 9, 14, 17, 51, 16224),
    "SLH-DSA-SHA2-256s": (32, 8, 8, 14, 22, 67, 29792),
}
REFUSED = ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128s", "ML-DSA-87", "ED25519", "")


def check(cond, what):
    if not cond:
        raise SystemExit(f"FAIL: {what}")
    print(f"ok   {what}")


def regions(name):
    n, d, hp, a, k, ln, size = PARAMS[name]
    ht = n + k * (a + 1) * n
    return {"R": 0, "FORS first tree": n + 1, "FORS last tree": n + (k - 1) * (a + 1) * n + 1, "HT first WOTS+": ht + 1,
            "HT first auth path": ht + ln * n + 1, "HT last layer": ht + (d - 1) * (ln + hp) * n + 1, "last byte": size - 1}


def main(sqlcipher_lock, slh_lock, vectors, openssl_cli=None):
    ossl = json.load(open(sqlcipher_lock))["openssl"]
    lock = json.load(open(slh_lock))
    import kunuleco_slhdsa as m

    ext = os.path.realpath(m.__file__)
    check(ext.startswith(os.path.realpath(sys.prefix) + os.sep), f"the extension is the venv's own: {ext}")
    site = os.path.dirname(ext)
    mine = [f for f in os.listdir(site) if f.startswith("kunuleco_slhdsa") and f.endswith((".so", ".pyd", ".dylib"))]
    check(len(mine) == 1, f"exactly one kunuleco_slhdsa extension: {mine}")

    check(m.openssl_version().startswith(f"OpenSSL {ossl['version']} "), f"the linked OpenSSL is the lock's: {m.openssl_version()}")
    check(tuple(m.SETS) == tuple(lock["sets"]) == tuple(PARAMS), f"the sets are the lock's three: {m.SETS}")
    for name in REFUSED:
        for call in (lambda: m.generate(name, bytearray(64)), lambda: m.sign(name, bytes(64), b"m"),
                     lambda: m.verify(name, bytes(32), b"m", bytes(7856))):
            try:
                call()
            except ValueError:
                continue
            raise SystemExit(f"FAIL: {name!r} was not refused")
    check(True, f"every other set or algorithm is refused: {REFUSED}")

    v = json.load(open(vectors))
    n_ver = 0
    for g in v["sigVer"]:
        for t in g["tests"]:
            got = m.verify(g["parameterSet"], bytes.fromhex(t["pk"]), bytes.fromhex(t["message"]),
                           bytes.fromhex(t["signature"]), bytes.fromhex(t["context"]))
            check(got is t["testPassed"], f"NIST sigVer {g['parameterSet']} tcId {t['tcId']} -> {got}")
            n_ver += 1
    for g in v["sigGen"]:
        for t in g["tests"]:
            sig = m.sign(g["parameterSet"], bytes.fromhex(t["sk"]), bytes.fromhex(t["message"]), bytes.fromhex(t["context"]),
                         deterministic=True)
            check(sig == bytes.fromhex(t["signature"]), f"NIST sigGen {g['parameterSet']} tcId {t['tcId']} byte-exact")

    for name, (n, d, hp, a, k, ln, size) in PARAMS.items():
        sk = bytearray(4 * n)
        pk = m.generate(name, sk)
        check(len(pk) == 2 * n and bytes(sk[2 * n:]) == pk, f"{name}: a generated key has FIPS 205's layout")
        held = bytes(sk)
        ctx, msg = b"kunuleco/prove", b"the head"
        s1, s2 = m.sign(name, sk, msg, ctx), m.sign(name, sk, msg, ctx)
        check(bytes(sk) == held and len(s1) == size and s1 != s2, f"{name}: hedged signatures of {size} B, the key unchanged")
        check(m.verify(name, pk, msg, s1, ctx) and m.verify(name, pk, msg, s2, ctx), f"{name}: both verify")
        for region, at in regions(name).items():
            bad = bytearray(s1)
            bad[at] ^= 1
            check(m.verify(name, pk, msg, bytes(bad), ctx) is False, f"{name}: a flip in {region} is refused")
        other = bytearray(pk)
        other[0] ^= 1
        for what, args in (("truncated", (pk, msg, s1[:-1], ctx)), ("over-long", (pk, msg, s1 + b"\0", ctx)),
                           ("a short public key", (pk[:-1], msg, s1, ctx)), ("a long public key", (pk + b"\0", msg, s1, ctx)),
                           ("another public key", (bytes(other), msg, s1, ctx)), ("the wrong context", (pk, msg, s1, b"")),
                           ("another message", (pk, msg + b"x", s1, ctx)), ("a context over 255 bytes", (pk, msg, s1, bytes(256)))):
            check(m.verify(name, *args) is False, f"{name}: {what} is refused")
        try:
            m.sign(name, sk, msg, bytes(256))
            raise SystemExit(f"FAIL: {name}: sign took a 256-byte context")
        except ValueError:
            check(True, f"{name}: sign refuses a context over 255 bytes")

        if openssl_cli:
            with tempfile.TemporaryDirectory() as tmp:
                def p(x):
                    return os.path.join(tmp, x)
                subprocess.run([openssl_cli, "genpkey", "-algorithm", name, "-out", p("k.pem")], check=True)
                spki = subprocess.run([openssl_cli, "pkey", "-in", p("k.pem"), "-pubout", "-outform", "DER"], check=True,
                                      capture_output=True).stdout
                cli_pk = spki[-2 * n:]
                open(p("m"), "wb").write(msg)
                subprocess.run([openssl_cli, "pkeyutl", "-sign", "-inkey", p("k.pem"), "-in", p("m"), "-rawin", "-out", p("s"),
                                "-pkeyopt", "hexcontext-string:" + ctx.hex()], check=True)
                check(m.verify(name, cli_pk, msg, open(p("s"), "rb").read(), ctx), f"{name}: the CLI signs, the wheel verifies")
                open(p("pk.der"), "wb").write(spki[:-2 * n] + pk)
                open(p("s1"), "wb").write(s1)
                r = subprocess.run([openssl_cli, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", p("pk.der"),
                                    "-in", p("m"), "-rawin", "-sigfile", p("s1"), "-pkeyopt", "hexcontext-string:" + ctx.hex()],
                                   capture_output=True, text=True)
                check(r.returncode == 0 and "Verified Successfully" in r.stdout, f"{name}: the wheel signs, the CLI verifies")
        for i in range(len(sk)):
            sk[i] = 0
    print(f"PASS: {n_ver} NIST sigVer cases, {sum(len(g['tests']) for g in v['sigGen'])} sigGen, three sets, negatives"
          + (", both directions with OpenSSL's CLI" if openssl_cli else ""))


if __name__ == "__main__":
    main(*sys.argv[1:])
