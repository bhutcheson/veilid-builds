#!/usr/bin/env python3
"""Prove an INSTALLED kunuleco_slhdsa wheel is OpenSSL's SLH-DSA from the lock, and that it refuses what it must.

Usage:  <venv>/bin/python -I prove_slhdsa.py <sqlcipher3/lock.json> <slhdsa/lock.json> <slhdsa/vectors.json> [<openssl CLI>]

Run it with the interpreter of a fresh venv into which the wheel under test, and nothing else, was installed; every build job
runs it on the runner that built the wheel (as prove_sqlcipher.py). The optional OpenSSL command line is a test-only build of the
same verified tarball (Linux): when given, it signs and the wheel verifies, and the wheel signs and it verifies.

What it asserts, in order:
1. The module that imports is the venv's own, and the wheel holds exactly one extension module.
2. The linked OpenSSL is the lock's version, at run time (OpenSSL_version).
3. The sets are exactly the lock's three; any other set or algorithm is refused with the module's one exception, `Error`;
   `deterministic` is keyword-only.
4. NIST's FIPS 205 vectors (a subset of the node's fixture): sigVer accepted exactly when NIST says, deterministic sigGen byte-exact,
   and every keyGen case's public key from its private key through OpenSSL's pairwise check (a flipped PK.root refused).
4b. load_private_pem: the CLI-made PEM test keys give their printed public keys; the CLI-encrypted one decrypts (OpenSSL's own
   PKCS#8 decryption) with its passphrase as a bytearray; with none, a wrong one, bytes or str it is refused; with a passphrase a
   plain PEM is refused (R1143); another set's PEM is refused; and a refused load leaves the caller's buffer zeroed.
5. A generated key has FIPS 205's layout, signs (hedged: two signatures differ) and verifies, and the caller's key is unchanged.
6. NEGATIVE: one byte flipped in each region of the signature (R, FORS, the hypertree's layers), a truncated and an over-long
   signature, a public key of the wrong length, another public key and the wrong context are all refused, and a context over
   255 bytes is refused by sign and verify.
7. With a CLI: OpenSSL's own pkeyutl and the wheel verify each other's signatures, under a context; a fresh `genpkey` PEM loads
   to the CLI's public key; and every ACVP keyGen seed, replayed through `genpkey -pkeyopt hexseed:`, gives NIST's sk and pk (the
   wheel has no seeded key generation, SERVER 2026-12-02 05:35, so FIPS 205 keyGen is checked on the same OpenSSL here).

8. ML-DSA-87 (0.4.0; FORMAT_0364 add.3, SERVER 2026-12-02 23:06 (a)-(e)): (a) every NIST keyGen seed gives NIST's public key;
   (d) the same seed, message and context sign to the same bytes, and one byte changed in the context or the message changes
   them (so determinism cannot pass on a constant); a bytes seed is a TypeError, a seed that is not 32 bytes and a context over
   255 bytes are refused. With a CLI (whose version must be the lock's): (b) the CLI signs every case of NIST's deterministic
   external/pure sigGen group, from NIST's expanded sk (a priv-only PKCS#8), byte-equal to NIST's signature, which anchors
   OpenSSL's deterministic ML-DSA-87 to NIST; (c) for every keyGen seed the wheel's signature equals the CLI's under a key
   `genpkey -pkeyopt hexseed:` makes from that seed. NIST's sigGen gives no seed, so (b) and (c) together carry it to the wheel.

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
            except m.Error:
                continue
            raise SystemExit(f"FAIL: {name!r} was not refused")
    check(True, f"every other set or algorithm is refused with kunuleco_slhdsa.Error: {REFUSED}")
    check(issubclass(m.Error, Exception) and m.Error.__module__ == "kunuleco_slhdsa", "Error is the module's own exception")
    try:
        m.sign("SLH-DSA-SHA2-128s", bytes(64), b"m", b"", True)
        raise SystemExit("FAIL: a positional deterministic was taken")
    except TypeError:
        check(True, "deterministic is keyword-only")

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

    n_kg = 0
    for g in v["keyGen"]:
        for t in g["tests"]:
            sk = bytes.fromhex(t["sk"])
            check(m.public_from_private(g["parameterSet"], sk) == bytes.fromhex(t["pk"]),
                  f"NIST keyGen {g['parameterSet']} tcId {t['tcId']}: public_from_private gives NIST's pk")
            n_kg += 1
        bad = bytearray(sk)
        bad[-1] ^= 1
        try:
            m.public_from_private(g["parameterSet"], bytes(bad))
            raise SystemExit(f"FAIL: {g['parameterSet']}: a flipped PK.root passed the pairwise check")
        except m.Error:
            check(True, f"{g['parameterSet']}: a flipped PK.root is refused by the pairwise check")

    for name, key in v["pem"]["keys"].items():
        n = PARAMS[name][0]
        sk = bytearray(4 * n)
        check(m.load_private_pem(name, key["pem"].encode(), sk) == bytes.fromhex(key["pk"]),
              f"{name}: the CLI's PEM loads to its printed public key")
        check(m.public_from_private(name, bytes(sk)) == bytes.fromhex(key["pk"]), f"{name}: and its private key holds it")
        for i in range(len(sk)):
            sk[i] = 0
    enc = v["pem"]["encrypted"]
    n = PARAMS[enc["parameterSet"]][0]
    sk, pw = bytearray(4 * n), bytearray(enc["passphrase"].encode())
    check(m.load_private_pem(enc["parameterSet"], enc["pem"].encode(), sk, pw) == bytes.fromhex(enc["pk"]),
          "an encrypted PEM decrypts with its passphrase (a bytearray) to its printed public key")
    for i in range(len(sk)):
        sk[i] = 0
    for i in range(len(pw)):
        pw[i] = 0
    out = bytearray(4 * n)
    try:
        m.load_private_pem(enc["parameterSet"], enc["pem"].encode(), out, bytearray(b"not-the-passphrase"))
        raise SystemExit("FAIL: a wrong passphrase decrypted")
    except m.Error:
        check(not any(out), "a wrong passphrase is refused, and the buffer is left zeroed")
    plain = v["pem"]["keys"][enc["parameterSet"]]["pem"]
    for what, pem in (("a plain PEM", plain), ("an encrypted block with a plain one after it", enc["pem"] + plain)):
        out = bytearray(b"\xff" * (4 * n))
        try:
            m.load_private_pem(enc["parameterSet"], pem.encode(), out, bytearray(enc["passphrase"].encode()))
            raise SystemExit(f"FAIL: {what} was taken with a passphrase (R1143)")
        except m.Error:
            check(not any(out), f"with a passphrase, {what} is refused and the buffer left zeroed (R1143)")
    for kind in (enc["passphrase"].encode(), enc["passphrase"]):
        try:
            m.load_private_pem(enc["parameterSet"], enc["pem"].encode(), bytearray(4 * n), kind)
            raise SystemExit(f"FAIL: a {type(kind).__name__} passphrase was taken")
        except TypeError:
            check(True, f"a {type(kind).__name__} passphrase is refused (the caller could not clear it)")
    for what, pem_name, pem in (("an encrypted PEM with no passphrase", enc["parameterSet"], enc["pem"]),
                                ("another set's PEM", "SLH-DSA-SHA2-256s", v["pem"]["keys"]["SLH-DSA-SHA2-128s"]["pem"]),
                                ("not a PEM", "SLH-DSA-SHA2-256s", "garbage")):
        out = bytearray(4 * PARAMS[pem_name][0])
        try:
            m.load_private_pem(pem_name, pem.encode(), out)
            raise SystemExit(f"FAIL: load_private_pem took {what}")
        except m.Error:
            check(not any(out), f"load_private_pem refuses {what}, and leaves the buffer zeroed")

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
        except m.Error:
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
                fresh = bytearray(4 * n)
                check(m.load_private_pem(name, open(p("k.pem"), "rb").read(), fresh) == cli_pk,
                      f"{name}: a fresh genpkey PEM loads to the CLI's public key")
                subprocess.run([openssl_cli, "pkcs8", "-topk8", "-in", p("k.pem"), "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
                                "-passout", "pass:fresh-ceremony-test", "-out", p("k_enc.pem")], check=True)
                pw = bytearray(b"fresh-ceremony-test")
                check(m.load_private_pem(name, open(p("k_enc.pem"), "rb").read(), fresh, pw) == cli_pk,
                      f"{name}: the same key, encrypted by the CLI (PKCS#8 v2, AES-256-CBC), decrypts to the CLI's public key")
                for i in range(len(pw)):
                    pw[i] = 0
                for i in range(len(fresh)):
                    fresh[i] = 0
        for i in range(len(sk)):
            sk[i] = 0
    if openssl_cli:
        for g in v["keyGen"]:
            for t in g["tests"]:
                with tempfile.TemporaryDirectory() as tmp:
                    pem = os.path.join(tmp, "k.pem")
                    subprocess.run([openssl_cli, "genpkey", "-algorithm", g["parameterSet"], "-pkeyopt",
                                    "hexseed:" + t["skSeed"] + t["skPrf"] + t["pkSeed"], "-out", pem], check=True)
                    text = subprocess.run([openssl_cli, "pkey", "-in", pem, "-text", "-noout"], check=True,
                                          capture_output=True, text=True).stdout
                    priv = text.split("priv:")[1].split("pub:")[0]
                    pub = text.split("pub:")[1]
                    got_sk = bytes.fromhex("".join(priv.split()).replace(":", ""))
                    got_pk = bytes.fromhex("".join(pub.split()).replace(":", ""))
                    check(got_sk == bytes.fromhex(t["sk"]) and got_pk == bytes.fromhex(t["pk"]),
                          f"NIST keyGen {g['parameterSet']} tcId {t['tcId']} through the CLI's seeded genpkey")
    n_ml = prove_mldsa87(m, v["mldsa87"], openssl_cli, ossl["version"])
    print(f"PASS: {n_ml}; {n_kg} NIST keyGen (public_from_private), PEM loading, {n_ver} NIST sigVer cases, {sum(len(g['tests']) for g in v['sigGen'])} sigGen, three sets, negatives"
          + (", both directions with OpenSSL's CLI" if openssl_cli else ""))


def _der(tag, body):
    n = len(body)
    head = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + head + body


#: id-ml-dsa-87, 2.16.840.1.101.3.4.3.19 (RFC 9881), as a DER OID.
ML_DSA_87_OID = bytes.fromhex("0609608648016503040313")


def _priv_only_pkcs8(sk):
    """PKCS#8 holding ML-DSA-87's EXPANDED private key only (the `priv-only` form OpenSSL 3.5 reads): an encoding, no crypto."""
    return _der(0x30, _der(0x02, b"\x00") + _der(0x30, ML_DSA_87_OID) + _der(0x04, _der(0x04, sk)))


def prove_mldsa87(m, v, openssl_cli, version):
    n = 0
    for t in v["keyGen"]:                                                             # (a)
        seed = bytearray(bytes.fromhex(t["seed"]))
        check(m.mldsa87_public_from_seed(seed) == bytes.fromhex(t["pk"]), f"NIST ML-DSA-87 keyGen tcId {t['tcId']}: the seed's public key")
        n += 1
    seed = bytearray(bytes.fromhex(v["keyGen"][0]["seed"]))                           # (d)
    msg, ctx = b"a key event", b"kunuleco/keri/pq-rotation/v1"
    one = m.mldsa87_sign_deterministic(seed, msg, ctx)
    check(len(one) == 4627 and one == m.mldsa87_sign_deterministic(seed, msg, ctx), "ML-DSA-87: the same seed, message and context sign to the same 4,627 bytes")
    check(one != m.mldsa87_sign_deterministic(seed, msg, ctx[:-1] + bytes([ctx[-1] ^ 1])), "ML-DSA-87: one context byte changed changes the signature")
    check(one != m.mldsa87_sign_deterministic(seed, msg[:-1] + bytes([msg[-1] ^ 1]), ctx), "ML-DSA-87: one message byte changed changes the signature")
    check(m.mldsa87_sign_deterministic(seed, msg, b"") != one, "ML-DSA-87: the empty context is a context of its own")
    for what, call, exc in (("a bytes seed (public key)", lambda: m.mldsa87_public_from_seed(bytes(32)), TypeError),
                            ("a bytes seed (sign)", lambda: m.mldsa87_sign_deterministic(bytes(32), b"m", b""), TypeError),
                            ("a 31-byte seed", lambda: m.mldsa87_public_from_seed(bytearray(31)), m.Error),
                            ("a 33-byte seed", lambda: m.mldsa87_sign_deterministic(bytearray(33), b"m", b""), m.Error),
                            ("a context over 255 bytes", lambda: m.mldsa87_sign_deterministic(bytearray(32), b"m", bytes(256)), m.Error)):
        try:
            call()
        except exc:
            check(True, f"ML-DSA-87: {what} is refused ({exc.__name__})")
            continue
        raise SystemExit(f"FAIL: ML-DSA-87: {what} was taken")
    if not openssl_cli:
        return f"{n} NIST ML-DSA-87 keyGen, determinism, refusals (no CLI here: (b) and (c) run on the Linux job)"
    got = subprocess.run([openssl_cli, "version"], check=True, capture_output=True, text=True).stdout
    check(got.startswith(f"OpenSSL {version} "), f"the CLI is the lock's OpenSSL: {got.strip()}")
    with tempfile.TemporaryDirectory() as tmp:
        def p(x):
            return os.path.join(tmp, x)
        for t in v["sigGen"]["tests"]:                                                 # (b)
            open(p("k.der"), "wb").write(_priv_only_pkcs8(bytes.fromhex(t["sk"])))
            open(p("m"), "wb").write(bytes.fromhex(t["message"]))
            subprocess.run([openssl_cli, "pkeyutl", "-sign", "-inkey", p("k.der"), "-keyform", "DER", "-rawin", "-in", p("m"),
                            "-out", p("s"), "-pkeyopt", "deterministic:1", "-pkeyopt", "hexcontext-string:" + t["context"]],
                           check=True)
            check(open(p("s"), "rb").read() == bytes.fromhex(t["signature"]),
                  f"NIST ML-DSA-87 sigGen tcId {t['tcId']}: the CLI's deterministic signature from NIST's sk is NIST's")
        open(p("m"), "wb").write(msg)
        for t in v["keyGen"]:                                                          # (c)
            seed = bytearray(bytes.fromhex(t["seed"]))
            subprocess.run([openssl_cli, "genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", "hexseed:" + t["seed"], "-out", p("k.pem")],
                           check=True)
            subprocess.run([openssl_cli, "pkeyutl", "-sign", "-inkey", p("k.pem"), "-rawin", "-in", p("m"), "-out", p("s"),
                            "-pkeyopt", "deterministic:1", "-pkeyopt", "hexcontext-string:" + ctx.hex()], check=True)
            check(m.mldsa87_sign_deterministic(seed, msg, ctx) == open(p("s"), "rb").read(),
                  f"ML-DSA-87 keyGen tcId {t['tcId']}'s seed: the wheel's deterministic signature is the CLI's")
            for i in range(len(seed)):
                seed[i] = 0
    return (f"{n} NIST ML-DSA-87 keyGen, {len(v['sigGen']['tests'])} NIST sigGen through the CLI, {len(v['keyGen'])} wheel == CLI, "
            "determinism, refusals")


if __name__ == "__main__":
    main(*sys.argv[1:])
