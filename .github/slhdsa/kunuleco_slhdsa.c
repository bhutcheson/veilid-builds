/*
 * kunuleco_slhdsa: OpenSSL's SLH-DSA (FIPS 205), bound for the Kunuleco node and installer, and nothing else.
 *
 * Kunuleco 0.3.164 (PLAN_POST_QUANTUM_BREAK add.9 §2, Brad 2026-12-01 13:20): B1's release-key verifier and B7's dormant
 * commitment. NO ALGORITHM IS OURS. Every operation below is OpenSSL's, reached by name through EVP in a library context
 * of our own that loads only OpenSSL's default provider; this file only moves bytes between Python and those calls.
 *
 * Surface (and only this):
 *   SETS                                   the three SHA2 "small" parameter sets; any other name is refused
 *   openssl_version() -> str               the linked OpenSSL's own version string
 *   generate(set, sk_out) -> pk            a fresh random key pair; the private key is written INTO sk_out, a writable
 *                                          buffer of exactly 4n bytes the caller owns and clears; the public key returned
 *   sign(set, sk, message, context=b"", deterministic=False) -> signature
 *                                          FIPS 205 external, pure: hedged by default (OpenSSL draws opt_rand), or the
 *                                          deterministic variant (opt_rand = PK.seed) for known-answer tests
 *   verify(set, pk, message, signature, context=b"") -> bool
 *                                          False for ANY malformed input (wrong lengths, context over 255 bytes, a bad
 *                                          signature); it raises only for a wrong Python type or an unknown set
 *
 * Secrets: the private key reaches OpenSSL through OSSL_PARAM straight from the caller's buffer and is never copied into a
 * Python object here; the EVP_PKEY that holds OpenSSL's copy is freed (OpenSSL cleanses SLH-DSA private keys on free), and
 * the one temporary buffer this file fills (generate's export) is the caller's own. The GIL is released around keygen, sign
 * and verify; the caller's buffers stay pinned by their Py_buffer views for the duration.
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

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *prov = NULL;

static const slh_set *find_set(const char *name)
{
    for (size_t i = 0; i < NSETS; i++)
        if (strcmp(SETS[i].name, name) == 0)
            return &SETS[i];
    return NULL;
}

/* OpenSSL's last error as a Python exception (the error queue is always emptied). */
static PyObject *ossl_error(const char *what)
{
    unsigned long e = ERR_get_error();
    char buf[256];
    if (e)
        ERR_error_string_n(e, buf, sizeof buf);
    else
        snprintf(buf, sizeof buf, "no OpenSSL error recorded");
    ERR_clear_error();
    PyErr_Format(PyExc_RuntimeError, "%s: %s", what, buf);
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

static PyObject *py_openssl_version(PyObject *self, PyObject *noargs)
{
    return PyUnicode_FromString(OpenSSL_version(OPENSSL_VERSION));
}

static PyObject *py_generate(PyObject *self, PyObject *args)
{
    const char *name;
    Py_buffer sk_out;
    if (!PyArg_ParseTuple(args, "sw*", &name, &sk_out))
        return NULL;
    const slh_set *s = find_set(name);
    PyObject *result = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char pk[64];
    size_t sk_len = 0, pk_len = 0;
    int ok = 0;
    if (s == NULL) {
        PyErr_Format(PyExc_ValueError, "not a set this binding offers: %s", name);
        goto done;
    }
    if ((size_t)sk_out.len != 4 * s->n) {
        PyErr_Format(PyExc_ValueError, "%s's private key is %zu bytes", s->name, 4 * s->n);
        goto done;
    }
    Py_BEGIN_ALLOW_THREADS
    ctx = EVP_PKEY_CTX_new_from_name(libctx, s->name, NULL);
    ok = ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_generate(ctx, &pkey) > 0
         && EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, sk_out.buf, sk_out.len, &sk_len) > 0
         && EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof pk, &pk_len) > 0
         && sk_len == 4 * s->n && pk_len == 2 * s->n;
    Py_END_ALLOW_THREADS
    if (!ok) {
        OPENSSL_cleanse(sk_out.buf, sk_out.len);
        ossl_error("SLH-DSA key generation failed");
        goto done;
    }
    result = PyBytes_FromStringAndSize((const char *)pk, (Py_ssize_t)pk_len);
done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    PyBuffer_Release(&sk_out);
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
    static char *kwlist[] = {"set", "sk", "message", "context", "deterministic", NULL};
    const char *name;
    Py_buffer sk, msg, context = {0};
    int deterministic = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kw, "sy*y*|y*p", kwlist, &name, &sk, &msg, &context, &deterministic))
        return NULL;
    const slh_set *s = find_set(name);
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t sig_len = 0;
    int ok = 0;
    if (s == NULL) {
        PyErr_Format(PyExc_ValueError, "not a set this binding offers: %s", name);
        goto done;
    }
    if ((size_t)sk.len != 4 * s->n) {
        PyErr_Format(PyExc_ValueError, "%s's private key is %zu bytes", s->name, 4 * s->n);
        goto done;
    }
    if (context.buf != NULL && (size_t)context.len > MAX_CONTEXT) {
        PyErr_SetString(PyExc_ValueError, "a context string is at most 255 bytes (FIPS 205)");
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
    static char *kwlist[] = {"set", "pk", "message", "signature", "context", NULL};
    const char *name;
    Py_buffer pk, msg, sig, context = {0};
    if (!PyArg_ParseTupleAndKeywords(args, kw, "sy*y*y*|y*", kwlist, &name, &pk, &msg, &sig, &context))
        return NULL;
    const slh_set *s = find_set(name);
    PyObject *result = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int ok = 0;
    if (s == NULL) {
        PyErr_Format(PyExc_ValueError, "not a set this binding offers: %s", name);
        goto done;
    }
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

static PyMethodDef methods[] = {
    {"openssl_version", py_openssl_version, METH_NOARGS, "The linked OpenSSL's version string."},
    {"generate", py_generate, METH_VARARGS, "generate(set, sk_out) -> pk: a random key pair, the private key written into sk_out."},
    {"sign", (PyCFunction)(void (*)(void))py_sign, METH_VARARGS | METH_KEYWORDS,
     "sign(set, sk, message, context=b'', deterministic=False) -> signature (FIPS 205 external, pure)."},
    {"verify", (PyCFunction)(void (*)(void))py_verify, METH_VARARGS | METH_KEYWORDS,
     "verify(set, pk, message, signature, context=b'') -> bool; False for any malformed input."},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "kunuleco_slhdsa",
                                    "OpenSSL's SLH-DSA (FIPS 205), statically linked; the three SHA2 small sets only.", -1,
                                    methods};

PyMODINIT_FUNC PyInit_kunuleco_slhdsa(void)
{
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
    for (size_t i = 0; i < NSETS; i++)
        PyTuple_SET_ITEM(sets, (Py_ssize_t)i, PyUnicode_FromString(SETS[i].name));
    if (PyModule_AddObject(m, "SETS", sets) < 0) {
        Py_DECREF(sets);
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
