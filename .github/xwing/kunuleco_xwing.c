/*
 * kunuleco_xwing: libsodium 1.0.22's X-Wing KEM, bound for the Kunuleco node, and nothing else.
 *
 * Kunuleco 0.3.164 (PLAN_RELEASES_0363_0364 add 20:4x item 4, Brad 2026-12-02 20:48): X-Wing in the node comes from libsodium
 * 1.0.22 through one small binding, shared by B6 (the client link's node side) and K6 (the note key wrap). The client's
 * kunuleco_sodium links the SAME release tarball. NO ALGORITHM IS OURS: every operation below is libsodium's
 * crypto_kem_xwing_*, called by name; this file only moves bytes between Python and those calls.
 *
 * Surface (and only this):
 *   Error                                        the one exception this module raises (TypeError aside, for a wrong Python
 *                                                type or a read-only buffer where a secret goes)
 *   sodium_version() -> str                      the linked libsodium's own version string
 *   PUBLICKEYBYTES 1216, SECRETKEYBYTES 32, CIPHERTEXTBYTES 1120, SHAREDSECRETBYTES 32, SEEDBYTES 32
 *                                                libsodium's own sizes, checked against its size functions at import
 *   generate(sk_out) -> pk                       crypto_kem_xwing_keypair: a fresh key pair; the secret key (32 bytes, the
 *                                                X-Wing seed) is written INTO sk_out, a writable 32-byte buffer the caller
 *                                                owns and clears; the public key is returned
 *   public_key(sk) -> pk                         crypto_kem_xwing_seed_keypair: the public key a secret key makes; sk is a
 *                                                writable 32-byte buffer (a bytearray: bytes are refused, so a secret is never
 *                                                an immutable object the caller cannot clear)
 *   encapsulate(pk, ss_out) -> ct                crypto_kem_xwing_enc: a fresh encapsulation to pk, libsodium drawing its 64
 *                                                random bytes; the shared secret is written INTO ss_out (32, writable)
 *   decapsulate(ct, sk, ss_out) -> None          crypto_kem_xwing_dec: the shared secret ct carries, written INTO ss_out.
 *                                                A tampered ML-KEM part yields a DIFFERENT secret (ML-KEM's implicit
 *                                                rejection), not an error; libsodium refuses (-1, raised as Error) only an
 *                                                X25519 part that gives the all-zero point
 *   encapsulate_deterministic(pk, randomness, ss_out) -> ct
 *                                                crypto_kem_xwing_enc_deterministic, the 64 random bytes given: FOR KNOWN-
 *                                                ANSWER TESTS ONLY. The node never calls it (a source pin in the node's tests)
 *
 * Every length is checked before libsodium is called; a wrong one raises Error and fills no output. Secrets: a secret key and a
 * shared secret only ever live in the caller's own writable buffers; on any failure the output buffer is cleared with
 * sodium_memzero. The GIL is released around every libsodium call that does work; the Py_buffer views keep the buffers pinned.
 *
 * Built statically against the lock's libsodium (--disable-shared, -fPIC), and linked so that only PyInit_kunuleco_xwing is
 * exported: the node also holds PyNaCl's statically linked libsodium (1.0.20) and pysodium's shared one, and none of their
 * symbols can be bound here, or ours there.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <string.h>

#include <sodium.h>

#define RANDOMNESS_BYTES 64   /* crypto_kem_xwing_enc_deterministic's seed (crypto_kem_xwing.h) */

static PyObject *Error = NULL;

/* A read-only input of exactly n bytes (any buffer). */
static int get_input(PyObject *obj, Py_buffer *view, size_t n, const char *what)
{
    if (PyObject_GetBuffer(obj, view, PyBUF_SIMPLE) != 0) {
        return -1;
    }
    if ((size_t)view->len != n) {
        PyErr_Format(Error, "%s must be %zu bytes", what, n);
        PyBuffer_Release(view);
        return -1;
    }
    return 0;
}

/* A secret, in or out: a WRITABLE buffer of exactly n bytes (a bytearray; bytes raise TypeError). */
static int get_secret(PyObject *obj, Py_buffer *view, size_t n, const char *what)
{
    if (PyObject_GetBuffer(obj, view, PyBUF_WRITABLE | PyBUF_C_CONTIGUOUS) != 0) {
        PyErr_Clear();
        PyErr_Format(PyExc_TypeError, "%s must be a bytearray the caller clears (bytes are refused)", what);
        return -1;
    }
    if ((size_t)view->len != n) {
        PyErr_Format(Error, "%s must be a writable buffer of %zu bytes", what, n);
        PyBuffer_Release(view);
        return -1;
    }
    return 0;
}

static PyObject *py_sodium_version(PyObject *self, PyObject *noargs)
{
    (void)self;
    (void)noargs;
    return PyUnicode_FromString(sodium_version_string());
}

static PyObject *py_generate(PyObject *self, PyObject *arg)
{
    Py_buffer sk;
    unsigned char pk[crypto_kem_xwing_PUBLICKEYBYTES];
    int rc;
    (void)self;
    if (get_secret(arg, &sk, crypto_kem_xwing_SECRETKEYBYTES, "sk_out") != 0) {
        return NULL;
    }
    Py_BEGIN_ALLOW_THREADS
    rc = crypto_kem_xwing_keypair(pk, (unsigned char *)sk.buf);
    Py_END_ALLOW_THREADS
    if (rc != 0) {
        sodium_memzero(sk.buf, (size_t)sk.len);
        PyBuffer_Release(&sk);
        PyErr_SetString(Error, "crypto_kem_xwing_keypair failed");
        return NULL;
    }
    PyBuffer_Release(&sk);
    return PyBytes_FromStringAndSize((const char *)pk, sizeof pk);
}

static PyObject *py_public_key(PyObject *self, PyObject *arg)
{
    Py_buffer sk;
    unsigned char pk[crypto_kem_xwing_PUBLICKEYBYTES];
    unsigned char scratch[crypto_kem_xwing_SECRETKEYBYTES];
    int rc;
    (void)self;
    if (get_secret(arg, &sk, crypto_kem_xwing_SECRETKEYBYTES, "sk") != 0) {
        return NULL;
    }
    Py_BEGIN_ALLOW_THREADS
    /* seed_keypair copies the seed into its sk output: that copy goes to a local cleared at once, never to the caller's key */
    rc = crypto_kem_xwing_seed_keypair(pk, scratch, (const unsigned char *)sk.buf);
    sodium_memzero(scratch, sizeof scratch);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&sk);
    if (rc != 0) {
        PyErr_SetString(Error, "crypto_kem_xwing_seed_keypair failed");
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)pk, sizeof pk);
}

static PyObject *encapsulate_with(PyObject *pk_obj, PyObject *rnd_obj, PyObject *ss_obj)
{
    Py_buffer pk, rnd, ss;
    unsigned char ct[crypto_kem_xwing_CIPHERTEXTBYTES];
    int rc;
    if (get_input(pk_obj, &pk, crypto_kem_xwing_PUBLICKEYBYTES, "pk") != 0) {
        return NULL;
    }
    if (rnd_obj != NULL && get_input(rnd_obj, &rnd, RANDOMNESS_BYTES, "randomness") != 0) {
        PyBuffer_Release(&pk);
        return NULL;
    }
    if (get_secret(ss_obj, &ss, crypto_kem_xwing_SHAREDSECRETBYTES, "ss_out") != 0) {
        if (rnd_obj != NULL) {
            PyBuffer_Release(&rnd);
        }
        PyBuffer_Release(&pk);
        return NULL;
    }
    Py_BEGIN_ALLOW_THREADS
    if (rnd_obj != NULL) {
        rc = crypto_kem_xwing_enc_deterministic(ct, (unsigned char *)ss.buf, (const unsigned char *)pk.buf,
                                                (const unsigned char *)rnd.buf);
    } else {
        rc = crypto_kem_xwing_enc(ct, (unsigned char *)ss.buf, (const unsigned char *)pk.buf);
    }
    Py_END_ALLOW_THREADS
    if (rc != 0) {
        sodium_memzero(ss.buf, (size_t)ss.len);
    }
    PyBuffer_Release(&ss);
    if (rnd_obj != NULL) {
        PyBuffer_Release(&rnd);
    }
    PyBuffer_Release(&pk);
    if (rc != 0) {
        PyErr_SetString(Error, "crypto_kem_xwing_enc refused the public key");
        return NULL;
    }
    return PyBytes_FromStringAndSize((const char *)ct, sizeof ct);
}

static PyObject *py_encapsulate(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    (void)self;
    if (nargs != 2) {
        PyErr_SetString(PyExc_TypeError, "encapsulate(pk, ss_out)");
        return NULL;
    }
    return encapsulate_with(args[0], NULL, args[1]);
}

static PyObject *py_encapsulate_deterministic(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "encapsulate_deterministic(pk, randomness, ss_out)");
        return NULL;
    }
    return encapsulate_with(args[0], args[1], args[2]);
}

static PyObject *py_decapsulate(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    Py_buffer ct, sk, ss;
    int rc;
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "decapsulate(ct, sk, ss_out)");
        return NULL;
    }
    if (get_input(args[0], &ct, crypto_kem_xwing_CIPHERTEXTBYTES, "ct") != 0) {
        return NULL;
    }
    if (get_secret(args[1], &sk, crypto_kem_xwing_SECRETKEYBYTES, "sk") != 0) {
        PyBuffer_Release(&ct);
        return NULL;
    }
    if (get_secret(args[2], &ss, crypto_kem_xwing_SHAREDSECRETBYTES, "ss_out") != 0) {
        PyBuffer_Release(&sk);
        PyBuffer_Release(&ct);
        return NULL;
    }
    Py_BEGIN_ALLOW_THREADS
    rc = crypto_kem_xwing_dec((unsigned char *)ss.buf, (const unsigned char *)ct.buf, (const unsigned char *)sk.buf);
    Py_END_ALLOW_THREADS
    if (rc != 0) {
        sodium_memzero(ss.buf, (size_t)ss.len);
    }
    PyBuffer_Release(&ss);
    PyBuffer_Release(&sk);
    PyBuffer_Release(&ct);
    if (rc != 0) {
        PyErr_SetString(Error, "crypto_kem_xwing_dec refused the ciphertext");
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyMethodDef methods[] = {
    {"sodium_version", py_sodium_version, METH_NOARGS, "The linked libsodium's version string."},
    {"generate", py_generate, METH_O, "generate(sk_out) -> pk: a fresh X-Wing key pair; the secret key is written into sk_out."},
    {"public_key", py_public_key, METH_O, "public_key(sk) -> pk: the public key an X-Wing secret key (a 32-byte bytearray) makes."},
    {"encapsulate", (PyCFunction)(void (*)(void))py_encapsulate, METH_FASTCALL,
     "encapsulate(pk, ss_out) -> ct: a fresh encapsulation; the shared secret is written into ss_out."},
    {"decapsulate", (PyCFunction)(void (*)(void))py_decapsulate, METH_FASTCALL,
     "decapsulate(ct, sk, ss_out): the shared secret ct carries, written into ss_out."},
    {"encapsulate_deterministic", (PyCFunction)(void (*)(void))py_encapsulate_deterministic, METH_FASTCALL,
     "encapsulate_deterministic(pk, randomness, ss_out) -> ct: KNOWN-ANSWER TESTS ONLY."},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "kunuleco_xwing",
    "libsodium 1.0.22's X-Wing KEM for the Kunuleco node (crypto_kem_xwing_*, statically linked).", -1, methods,
    NULL, NULL, NULL, NULL,
};

PyMODINIT_FUNC PyInit_kunuleco_xwing(void)
{
    PyObject *m;
    if (sodium_init() < 0) {
        PyErr_SetString(PyExc_ImportError, "kunuleco_xwing: sodium_init failed");
        return NULL;
    }
    if (crypto_kem_xwing_publickeybytes() != crypto_kem_xwing_PUBLICKEYBYTES ||
        crypto_kem_xwing_secretkeybytes() != crypto_kem_xwing_SECRETKEYBYTES ||
        crypto_kem_xwing_ciphertextbytes() != crypto_kem_xwing_CIPHERTEXTBYTES ||
        crypto_kem_xwing_sharedsecretbytes() != crypto_kem_xwing_SHAREDSECRETBYTES ||
        crypto_kem_xwing_seedbytes() != crypto_kem_xwing_SEEDBYTES ||
        crypto_kem_xwing_SECRETKEYBYTES != crypto_kem_xwing_SEEDBYTES) {
        PyErr_SetString(PyExc_ImportError, "kunuleco_xwing: libsodium's X-Wing sizes are not the header's");
        return NULL;
    }
    m = PyModule_Create(&module);
    if (m == NULL) {
        return NULL;
    }
    Error = PyErr_NewException("kunuleco_xwing.Error", PyExc_ValueError, NULL);
    if (Error == NULL || PyModule_AddObjectRef(m, "Error", Error) != 0 ||
        PyModule_AddIntConstant(m, "PUBLICKEYBYTES", crypto_kem_xwing_PUBLICKEYBYTES) != 0 ||
        PyModule_AddIntConstant(m, "SECRETKEYBYTES", crypto_kem_xwing_SECRETKEYBYTES) != 0 ||
        PyModule_AddIntConstant(m, "CIPHERTEXTBYTES", crypto_kem_xwing_CIPHERTEXTBYTES) != 0 ||
        PyModule_AddIntConstant(m, "SHAREDSECRETBYTES", crypto_kem_xwing_SHAREDSECRETBYTES) != 0 ||
        PyModule_AddIntConstant(m, "SEEDBYTES", crypto_kem_xwing_SEEDBYTES) != 0) {
        Py_XDECREF(Error);
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
