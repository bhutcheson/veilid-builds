/*
 * kunuleco_slhdsa: OpenSSL's SLH-DSA (FIPS 205), bound for the Kunuleco node and installer, and nothing else.
 *
 * Kunuleco 0.3.164 (PLAN_POST_QUANTUM_BREAK add.9 §2, Brad 2026-12-01 13:20): B1's release-key verifier and release signing,
 * and B7's dormant commitment. The API is FORMAT_0364_B1_B7_SLHDSA §3's (0.2.0; SERVER 2026-12-02 05:35). NO ALGORITHM IS
 * OURS. Every operation below is OpenSSL's, reached by name through EVP and OSSL_DECODER in a library context of our own that
 * loads only OpenSSL's default provider; this file only moves bytes between Python and those calls.
 *
 * Surface (and only this):
 *   SETS                                   the three SHA2 "small" parameter sets; any other name is refused
 *   Error                                  the one exception this module raises (TypeError aside, for a wrong Python type)
 *   openssl_version() -> str               the linked OpenSSL's own version string
 *   generate(set, sk_out) -> pk            a fresh random key pair; the private key is written INTO sk_out, a writable
 *                                          buffer of exactly 4n bytes the caller owns and clears; the public key returned
 *   load_private_pem(set, pem, sk_out, passphrase=None) -> pk
 *                                          a PKCS#8 PEM private key of that set (the ceremony's `openssl genpkey` output),
 *                                          decoded by OpenSSL from memory; checked pairwise; written into sk_out as generate
 *                                          does. An ENCRYPTED PKCS#8 PEM is decrypted by OpenSSL's own decoder with the given
 *                                          passphrase, a bytearray the caller clears (bytes and str are refused); with a
 *                                          passphrase, a PEM that is not one ENCRYPTED PRIVATE KEY block is refused (R1143);
 *                                          with no passphrase an encrypted PEM is refused, and OpenSSL never prompts (0.3.0)
 *   public_from_private(set, sk) -> pk     the public key a raw private key holds, after OpenSSL's pairwise check that the
 *                                          key's PK.root is the one its seeds make
 *   sign(set, sk, message, context=b"", *, deterministic=False) -> signature
 *                                          FIPS 205 external, pure: hedged by default (OpenSSL draws opt_rand), or the
 *                                          deterministic variant (opt_rand = PK.seed), keyword-only, for known-answer tests
 *   verify(set, pk, message, signature, context=b"") -> bool
 *                                          False for ANY malformed input (wrong lengths, context over 255 bytes, a bad
 *                                          signature); it raises only for a wrong Python type or an unknown set
 *   mldsa87_public_from_seed(seed) -> pk   0.4.0 (FORMAT add.3, Brad 2026-12-02 20:48 ruling 3): ML-DSA-87's public key
 *                                          (2,592 bytes) from a FIPS 204 key-generation seed, xi: a 32-byte bytearray the
 *                                          caller owns and clears (bytes refused), after OpenSSL's pairwise check
 *   mldsa87_sign_deterministic(seed, message, context) -> signature
 *                                          FIPS 204 external, pure, DETERMINISTIC (rnd = 0): the 4,627-byte signature of
 *                                          message under the key the seed makes; context 0 to 255 bytes. There is no hedged
 *                                          ML-DSA call and no ML-DSA verify here: pyca does both (the ruling)
 *
 * Secrets: a private key reaches OpenSSL through OSSL_PARAM or OSSL_DECODER straight from the caller's buffer and is never
 * copied into a Python object here; the EVP_PKEY that holds OpenSSL's copy is freed (OpenSSL cleanses SLH-DSA private keys on
 * free, slh_dsa_key.c, REVIEW R1140), and the only buffers this file fills with a private key are the caller's own sk_out,
 * cleansed on any failure. The GIL is released around every OpenSSL call that does work; the caller's buffers stay pinned by
 * their Py_buffer views for the duration.
 *
 * Built statically against the lock's OpenSSL (no-shared no-module no-dso no-autoload-config no-engine no-legacy), so no
 * code and no config is loaded from a file, and linked so that only PyInit_kunuleco_slhdsa is exported: the node also holds
 * pyca's, CPython's and sqlcipher3's OpenSSL, and none of their symbols can be bound here, or ours there.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

typedef struct {
    const char *name;
    size_t n;                 /* FIPS 205 Table 2 */
    size_t sig_len;
} slh_set;

static const slh_set SETS[] = {
    {"SLH-DSA-SHA2-128s", 16, 7856},
    {"SLH-DSA-SHA2-192s", 24, 16224},
    {"SLH-DSA-SHA2-256s", 32, 29792},
};
#define NSETS (sizeof(SETS) / sizeof(SETS[0]))
#define MAX_CONTEXT 255       /* FIPS 205 §10.2 */
#define MAX_PEM (64 * 1024)   /* a 256s PKCS#8 PEM is under 300 bytes; anything near this is not one */

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *prov = NULL;
static PyObject *Error = NULL;

static const slh_set *find_set(const char *name)
{
    for (size_t i = 0; i < NSETS; i++)
        if (strcmp(SETS[i].name, name) == 0)
            return &SETS[i];
    return NULL;
}

static const slh_set *set_or_error(const char *name)
{
    const slh_set *s = find_set(name);
    if (s == NULL)
        PyErr_Format(Error, "not a set this binding offers: %s", name);
    return s;
}

/* OpenSSL's last error as Error (the error queue is always emptied). */
static PyObject *ossl_error(const char *what)
{
    unsigned long e = ERR_get_error();
    char buf[256];
    if (e)
        ERR_error_string_n(e, buf, sizeof buf);
    else
        snprintf(buf, sizeof buf, "no OpenSSL error recorded");
    ERR_clear_error();
    PyErr_Format(Error, "%s: %s", what, buf);
    return NULL;
}

/* An EVP_PKEY from a raw public or private key, or NULL (the error queue says why). */
static EVP_PKEY *pkey_from_raw(const slh_set *s, const char *param, const unsigned char *raw, size_t len)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, s->name, NULL);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(param, (void *)raw, len);
    params[1] = OSSL_PARAM_construct_end();
    int selection = strcmp(param, OSSL_PKEY_PARAM_PRIV_KEY) == 0 ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 || EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* OpenSSL's pairwise check: the key's public half is the one its private seeds make. */
static int pairwise_ok(EVP_PKEY *pkey)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
    int ok = ctx != NULL && EVP_PKEY_pairwise_check(ctx) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* The key's private half into the caller's sk_out and its public half into pk[2n]; 1 on success. */
static int export_pair(const slh_set *s, EVP_PKEY *pkey, Py_buffer *sk_out, unsigned char *pk, size_t pk_size)
{
    size_t sk_len = 0, pk_len = 0;
    return EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, sk_out->buf, (size_t)sk_out->len, &sk_len) > 0
           && EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, pk_size, &pk_len) > 0
           && sk_len == 4 * s->n && pk_len == 2 * s->n;
}

static PyObject *py_openssl_version(PyObject *self, PyObject *noargs)
{
    (void)self;
    (void)noargs;
    return PyUnicode_FromString(OpenSSL_version(OPENSSL_VERSION));
}

static PyObject *py_generate(PyObject *self, PyObject *args)
{
    (void)self;
    const char *name;
    Py_buffer sk_out;
    if (!PyArg_ParseTuple(args, "sw*", &name, &sk_out))
        return NULL;
    const slh_set *s = set_or_error(name);
    PyObject *result = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char pk[64];
    int ok = 0;
    if (s == NULL)
        goto done;
    if ((size_t)sk_out.len != 4 * s->n) {
        PyErr_Format(Error, "%s's private key is %zu bytes", s->name, 4 * s->n);
        goto done;
    }
    Py_BEGIN_ALLOW_THREADS
    ctx = EVP_PKEY_CTX_new_from_name(libctx, s->name, NULL);
    ok = ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_generate(ctx, &pkey) > 0
         && export_pair(s, pkey, &sk_out, pk, sizeof pk);
    Py_END_ALLOW_THREADS
    if (!ok) {
        OPENSSL_cleanse(sk_out.buf, (size_t)sk_out.len);
        ossl_error("SLH-DSA key generation failed");
        goto done;
    }
    result = PyBytes_FromStringAndSize((const char *)pk, (Py_ssize_t)(2 * s->n));
done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    PyBuffer_Release(&sk_out);
    return result;
}

/* R1143, SERVER 2026-12-02 05:44: with a passphrase the PEM MUST be encrypted. OpenSSL's decoder falls back to a plain
 * PrivateKeyInfo when the encrypted form does not parse (decode_epki2pki.c), so a decrypted or replaced key file would load
 * quietly. The PEM's own armour decides, before decoding: it begins with exactly this line and holds no other PEM block. */
static const char ENCRYPTED_ARMOUR[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----";

static int is_one_encrypted_pem(const unsigned char *pem, size_t len)
{
    const size_t armour = sizeof ENCRYPTED_ARMOUR - 1;
    if (len <= armour || memcmp(pem, ENCRYPTED_ARMOUR, armour) != 0 || (pem[armour] != '\n' && pem[armour] != '\r'))
        return 0;
    static const char begin[] = "-----BEGIN ";
    const size_t blen = sizeof begin - 1;
    for (size_t i = 1; i + blen <= len; i++)
        if (memcmp(pem + i, begin, blen) == 0)
            return 0;                      /* a second block: never let one ride behind the encrypted header */
    return 1;
}

/* No passphrase is ever supplied: an encrypted PEM fails to decode, and OpenSSL never prompts on a terminal. */
static int refuse_passphrase(char *pass, size_t pass_size, size_t *pass_len, const OSSL_PARAM params[], void *arg)
{
    (void)pass;
    (void)pass_size;
    (void)params;
    (void)arg;
    *pass_len = 0;
    return 0;
}

static PyObject *py_load_private_pem(PyObject *self, PyObject *args, PyObject *kw)
{
    (void)self;
    static char *kwlist[] = {"set", "pem", "sk_out", "passphrase", NULL};
    const char *name;
    Py_buffer pem, sk_out, pass = {0};
    PyObject *pass_obj = Py_None;
    if (!PyArg_ParseTupleAndKeywords(args, kw, "sy*w*|O", kwlist, &name, &pem, &sk_out, &pass_obj))
        return NULL;
    /* The passphrase must be a WRITABLE buffer (a bytearray), so the caller can clear it: bytes and str are refused. */
    if (pass_obj != Py_None && PyObject_GetBuffer(pass_obj, &pass, PyBUF_WRITABLE | PyBUF_C_CONTIGUOUS) < 0) {
        PyBuffer_Release(&pem);
        PyBuffer_Release(&sk_out);
        PyErr_SetString(PyExc_TypeError, "passphrase must be a bytearray the caller clears, or None");
        return NULL;
    }
    const slh_set *s = set_or_error(name);
    PyObject *result = NULL;
    OSSL_DECODER_CTX *dctx = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char pk[64];
    int ok = 0;
    if (s == NULL)
        goto done;
    if ((size_t)sk_out.len != 4 * s->n) {
        PyErr_Format(Error, "%s's private key is %zu bytes", s->name, 4 * s->n);
        goto done;
    }
    if (pem.len <= 0 || (size_t)pem.len > MAX_PEM) {
        PyErr_SetString(Error, "not a PEM private key of a plausible size");
        goto done;
    }
    if (pass.obj != NULL && (pass.len <= 0 || pass.len > 1024)) {
        PyErr_SetString(Error, "a passphrase is 1 to 1024 bytes");
        goto done;
    }
    if (pass.obj != NULL && !is_one_encrypted_pem(pem.buf, (size_t)pem.len)) {
        PyErr_SetString(Error, "a passphrase was given, so the PEM must be one ENCRYPTED PRIVATE KEY block; this one is not");
        goto done;
    }
    Py_BEGIN_ALLOW_THREADS
    const unsigned char *data = pem.buf;
    size_t len = (size_t)pem.len;
    dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "PEM", NULL, s->name, EVP_PKEY_KEYPAIR, libctx, NULL);
    /* With a passphrase, OpenSSL's own PKCS#8 decryption (it keeps a copy it clears on free); without, a callback that refuses. */
    ok = dctx != NULL
         && (pass.obj != NULL ? OSSL_DECODER_CTX_set_passphrase(dctx, pass.buf, (size_t)pass.len)
                              : OSSL_DECODER_CTX_set_passphrase_cb(dctx, refuse_passphrase, NULL)) > 0
         && OSSL_DECODER_from_data(dctx, &data, &len) > 0 && pkey != NULL && EVP_PKEY_is_a(pkey, s->name)
         && pairwise_ok(pkey) && export_pair(s, pkey, &sk_out, pk, sizeof pk);
    Py_END_ALLOW_THREADS
    if (!ok) {
        OPENSSL_cleanse(sk_out.buf, (size_t)sk_out.len);
        ossl_error("not a PEM private key of this set that OpenSSL accepts (or the passphrase is wrong, or missing)");
        goto done;
    }
    result = PyBytes_FromStringAndSize((const char *)pk, (Py_ssize_t)(2 * s->n));
done:
    if (result == NULL)                    /* every refusal, before decoding or after: the caller's buffer leaves zeroed */
        OPENSSL_cleanse(sk_out.buf, (size_t)sk_out.len);
    OSSL_DECODER_CTX_free(dctx);
    EVP_PKEY_free(pkey);
    PyBuffer_Release(&pem);
    PyBuffer_Release(&sk_out);
    if (pass.obj != NULL)
        PyBuffer_Release(&pass);
    return result;
}

static PyObject *py_public_from_private(PyObject *self, PyObject *args)
{
    (void)self;
    const char *name;
    Py_buffer sk;
    if (!PyArg_ParseTuple(args, "sy*", &name, &sk))
        return NULL;
    const slh_set *s = set_or_error(name);
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char pk[64];
    size_t pk_len = 0;
    int ok = 0;
    if (s == NULL)
        goto done;
    if ((size_t)sk.len != 4 * s->n) {
        PyErr_Format(Error, "%s's private key is %zu bytes", s->name, 4 * s->n);
        goto done;
    }
    Py_BEGIN_ALLOW_THREADS
    pkey = pkey_from_raw(s, OSSL_PKEY_PARAM_PRIV_KEY, sk.buf, (size_t)sk.len);
    ok = pkey != NULL && pairwise_ok(pkey)
         && EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof pk, &pk_len) > 0 && pk_len == 2 * s->n;
    Py_END_ALLOW_THREADS
    if (!ok) {
        ossl_error("not a private key of this set whose public half its seeds make");
        goto done;
    }
    result = PyBytes_FromStringAndSize((const char *)pk, (Py_ssize_t)pk_len);
done:
    EVP_PKEY_free(pkey);
    PyBuffer_Release(&sk);
    return result;
}

/* The signature context for one message: the set's EVP_SIGNATURE with the context string and, when asked, deterministic. */
static EVP_PKEY_CTX *message_ctx(const slh_set *s, EVP_PKEY *pkey, int signing, const unsigned char *context,
                                 size_t context_len, int deterministic)
{
    static const unsigned char empty[1] = {0};
    if (context == NULL) {                 /* no context given: FIPS 205's empty context, never an absent parameter */
        context = empty;
        context_len = 0;
    }
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(libctx, s->name, NULL);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
    OSSL_PARAM params[3];
    int i = 0, det = deterministic ? 1 : 0;
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)context, context_len);
    if (signing)
        params[i++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    params[i] = OSSL_PARAM_construct_end();
    int ok = alg != NULL && ctx != NULL
             && (signing ? EVP_PKEY_sign_message_init(ctx, alg, params) : EVP_PKEY_verify_message_init(ctx, alg, params)) > 0;
    EVP_SIGNATURE_free(alg);
    if (!ok) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static PyObject *py_sign(PyObject *self, PyObject *args, PyObject *kw)
{
    (void)self;
    static char *kwlist[] = {"set", "sk", "message", "context", "deterministic", NULL};
    const char *name;
    Py_buffer sk, msg, context = {0};
    int deterministic = 0;
    /* `$`: deterministic is keyword-only (REVIEW R1141), so a fifth positional argument is a TypeError. */
    if (!PyArg_ParseTupleAndKeywords(args, kw, "sy*y*|y*$p", kwlist, &name, &sk, &msg, &context, &deterministic))
        return NULL;
    const slh_set *s = set_or_error(name);
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t sig_len = 0;
    int ok = 0;
    if (s == NULL)
        goto done;
    if ((size_t)sk.len != 4 * s->n) {
        PyErr_Format(Error, "%s's private key is %zu bytes", s->name, 4 * s->n);
        goto done;
    }
    if (context.buf != NULL && (size_t)context.len > MAX_CONTEXT) {
        PyErr_SetString(Error, "a context string is at most 255 bytes (FIPS 205)");
        goto done;
    }
    result = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)s->sig_len);
    if (result == NULL)
        goto done;
    sig_len = s->sig_len;
    Py_BEGIN_ALLOW_THREADS
    pkey = pkey_from_raw(s, OSSL_PKEY_PARAM_PRIV_KEY, sk.buf, (size_t)sk.len);
    ctx = pkey ? message_ctx(s, pkey, 1, context.buf, context.buf ? (size_t)context.len : 0, deterministic) : NULL;
    ok = ctx != NULL && EVP_PKEY_sign(ctx, (unsigned char *)PyBytes_AS_STRING(result), &sig_len, msg.buf, (size_t)msg.len) > 0
         && sig_len == s->sig_len;
    Py_END_ALLOW_THREADS
    if (!ok) {
        Py_CLEAR(result);
        ossl_error("SLH-DSA signing failed");
    }
done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    PyBuffer_Release(&sk);
    PyBuffer_Release(&msg);
    if (context.obj != NULL)
        PyBuffer_Release(&context);
    return result;
}

static PyObject *py_verify(PyObject *self, PyObject *args, PyObject *kw)
{
    (void)self;
    static char *kwlist[] = {"set", "pk", "message", "signature", "context", NULL};
    const char *name;
    Py_buffer pk, msg, sig, context = {0};
    if (!PyArg_ParseTupleAndKeywords(args, kw, "sy*y*y*|y*", kwlist, &name, &pk, &msg, &sig, &context))
        return NULL;
    const slh_set *s = set_or_error(name);
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int ok = 0;
    if (s == NULL)
        goto done;
    /* Malformed input is a refusal, never an exception: a verifier's caller must not be able to mistake one for the other. */
    if ((size_t)pk.len == 2 * s->n && (size_t)sig.len == s->sig_len
        && (context.buf == NULL || (size_t)context.len <= MAX_CONTEXT)) {
        Py_BEGIN_ALLOW_THREADS
        pkey = pkey_from_raw(s, OSSL_PKEY_PARAM_PUB_KEY, pk.buf, (size_t)pk.len);
        ctx = pkey ? message_ctx(s, pkey, 0, context.buf, context.buf ? (size_t)context.len : 0, 0) : NULL;
        ok = ctx != NULL && EVP_PKEY_verify(ctx, sig.buf, (size_t)sig.len, msg.buf, (size_t)msg.len) == 1;
        Py_END_ALLOW_THREADS
    }
    ERR_clear_error();
    result = PyBool_FromLong(ok);
done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    PyBuffer_Release(&pk);
    PyBuffer_Release(&msg);
    PyBuffer_Release(&sig);
    if (context.obj != NULL)
        PyBuffer_Release(&context);
    return result;
}

/* ── ML-DSA-87 (0.4.0): two calls, deterministic only ─────────────────────────────────────────────────────────────────── */

#define MLDSA87 "ML-DSA-87"
#define MLDSA_SEED_LEN 32     /* FIPS 204 xi */
#define MLDSA87_PK_LEN 2592   /* FIPS 204 Table 2 */
#define MLDSA87_SIG_LEN 4627

/* ML-DSA-87's key pair from its seed, checked pairwise, or NULL (the error queue says why). OpenSSL expands the seed itself. */
static EVP_PKEY *mldsa87_from_seed(const unsigned char *seed)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, MLDSA87, NULL);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, (void *)seed, MLDSA_SEED_LEN);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    if (pkey != NULL && !pairwise_ok(pkey)) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    return pkey;
}

/* The seed must be a WRITABLE buffer of 32 bytes (a bytearray the caller clears): `w*` refuses bytes with a TypeError. */
static int seed_ok(Py_buffer *seed)
{
    if ((size_t)seed->len != MLDSA_SEED_LEN) {
        PyErr_Format(Error, "an ML-DSA-87 seed is %d bytes", MLDSA_SEED_LEN);
        return 0;
    }
    return 1;
}

static PyObject *py_mldsa87_public_from_seed(PyObject *self, PyObject *args)
{
    (void)self;
    Py_buffer seed;
    if (!PyArg_ParseTuple(args, "w*", &seed))
        return NULL;
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char pk[MLDSA87_PK_LEN];
    size_t pk_len = 0;
    int ok = 0;
    if (!seed_ok(&seed))
        goto done;
    Py_BEGIN_ALLOW_THREADS
    pkey = mldsa87_from_seed(seed.buf);
    ok = pkey != NULL && EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof pk, &pk_len) > 0
         && pk_len == MLDSA87_PK_LEN;
    Py_END_ALLOW_THREADS
    if (!ok) {
        ossl_error("no ML-DSA-87 key from this seed");
        goto done;
    }
    result = PyBytes_FromStringAndSize((const char *)pk, (Py_ssize_t)pk_len);
done:
    EVP_PKEY_free(pkey);
    PyBuffer_Release(&seed);
    return result;
}

static PyObject *py_mldsa87_sign_deterministic(PyObject *self, PyObject *args)
{
    (void)self;
    Py_buffer seed, msg, context;
    if (!PyArg_ParseTuple(args, "w*y*y*", &seed, &msg, &context))
        return NULL;
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_SIGNATURE *alg = NULL;
    size_t sig_len = MLDSA87_SIG_LEN;
    int ok = 0, det = 1;
    if (!seed_ok(&seed))
        goto done;
    if ((size_t)context.len > MAX_CONTEXT) {
        PyErr_SetString(Error, "a context string is at most 255 bytes (FIPS 204)");
        goto done;
    }
    result = PyBytes_FromStringAndSize(NULL, MLDSA87_SIG_LEN);
    if (result == NULL)
        goto done;
    Py_BEGIN_ALLOW_THREADS
    static const unsigned char empty[1] = {0};
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  context.len ? context.buf : (void *)empty, (size_t)context.len);
    params[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    params[2] = OSSL_PARAM_construct_end();
    pkey = mldsa87_from_seed(seed.buf);
    alg = pkey ? EVP_SIGNATURE_fetch(libctx, MLDSA87, NULL) : NULL;
    ctx = alg ? EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL) : NULL;
    ok = ctx != NULL && EVP_PKEY_sign_message_init(ctx, alg, params) > 0
         && EVP_PKEY_sign(ctx, (unsigned char *)PyBytes_AS_STRING(result), &sig_len, msg.buf, (size_t)msg.len) > 0
         && sig_len == MLDSA87_SIG_LEN;
    Py_END_ALLOW_THREADS
    if (!ok) {
        Py_CLEAR(result);
        ossl_error("ML-DSA-87 signing failed");
    }
done:
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pkey);
    PyBuffer_Release(&seed);
    PyBuffer_Release(&msg);
    PyBuffer_Release(&context);
    return result;
}

static PyMethodDef methods[] = {
    {"openssl_version", py_openssl_version, METH_NOARGS, "The linked OpenSSL's version string."},
    {"generate", py_generate, METH_VARARGS, "generate(set, sk_out) -> pk: a random key pair, the private key written into sk_out."},
    {"load_private_pem", (PyCFunction)(void (*)(void))py_load_private_pem, METH_VARARGS | METH_KEYWORDS,
     "load_private_pem(set, pem, sk_out, passphrase=None) -> pk: a PKCS#8 PEM of that set (encrypted with a bytearray "
     "passphrase), checked pairwise, into sk_out."},
    {"public_from_private", py_public_from_private, METH_VARARGS,
     "public_from_private(set, sk) -> pk: the public key, after OpenSSL's pairwise check."},
    {"sign", (PyCFunction)(void (*)(void))py_sign, METH_VARARGS | METH_KEYWORDS,
     "sign(set, sk, message, context=b'', *, deterministic=False) -> signature (FIPS 205 external, pure)."},
    {"verify", (PyCFunction)(void (*)(void))py_verify, METH_VARARGS | METH_KEYWORDS,
     "verify(set, pk, message, signature, context=b'') -> bool; False for any malformed input."},
    {"mldsa87_public_from_seed", py_mldsa87_public_from_seed, METH_VARARGS,
     "mldsa87_public_from_seed(seed) -> pk: ML-DSA-87's public key from a 32-byte bytearray seed, checked pairwise."},
    {"mldsa87_sign_deterministic", py_mldsa87_sign_deterministic, METH_VARARGS,
     "mldsa87_sign_deterministic(seed, message, context) -> signature: FIPS 204 external, pure, rnd = 0."},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "kunuleco_slhdsa",
                                    "OpenSSL's SLH-DSA (FIPS 205), the three SHA2 small sets only, and ML-DSA-87's deterministic signing (FIPS 204); "
                                    "statically linked.", -1,
                                    methods, NULL, NULL, NULL, NULL};

PyMODINIT_FUNC PyInit_kunuleco_slhdsa(void)
{
    if (Error == NULL) {
        Error = PyErr_NewException("kunuleco_slhdsa.Error", NULL, NULL);
        if (Error == NULL)
            return NULL;
    }
    if (libctx == NULL) {
        libctx = OSSL_LIB_CTX_new();
        prov = libctx ? OSSL_PROVIDER_load(libctx, "default") : NULL;
        if (prov == NULL) {
            OSSL_LIB_CTX_free(libctx);
            libctx = NULL;
            return ossl_error("OpenSSL's default provider did not load");
        }
    }
    PyObject *m = PyModule_Create(&module);
    if (m == NULL)
        return NULL;
    PyObject *sets = PyTuple_New(NSETS);
    if (sets == NULL) {
        Py_DECREF(m);
        return NULL;
    }
    for (size_t i = 0; i < NSETS; i++) {
        PyObject *name = PyUnicode_FromString(SETS[i].name);
        if (name == NULL) {
            Py_DECREF(sets);
            Py_DECREF(m);
            return NULL;
        }
        PyTuple_SET_ITEM(sets, (Py_ssize_t)i, name);
    }
    if (PyModule_AddObjectRef(m, "Error", Error) < 0 || PyModule_Add(m, "SETS", sets) < 0) {
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
