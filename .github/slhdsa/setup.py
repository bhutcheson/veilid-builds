"""Build kunuleco_slhdsa against the lock's static OpenSSL (OPENSSL_PREFIX), exporting only PyInit_kunuleco_slhdsa.

veilid-builds, Kunuleco 0.3.164 (PLAN_POST_QUANTUM_BREAK add.9 §2). WHEEL_VERSION comes from the workflow (the lock's)."""
import os
import sys

from setuptools import Extension, setup

prefix = os.environ["OPENSSL_PREFIX"]
libdir = os.path.join(prefix, "lib")
if sys.platform == "win32":
    objects = [os.path.join(libdir, "libcrypto.lib")]
    libraries = ["ws2_32", "crypt32", "advapi32", "user32"]
    link_args = []
elif sys.platform == "darwin":
    objects = [os.path.join(libdir, "libcrypto.a")]
    libraries = []
    link_args = ["-Wl,-exported_symbol,_PyInit_kunuleco_slhdsa"]
else:
    lib = os.path.join(libdir, "libcrypto.a")
    if not os.path.exists(lib):
        lib = os.path.join(prefix, "lib64", "libcrypto.a")
    objects = [lib]
    libraries = ["pthread", "dl"]
    # Every static libcrypto symbol is local to this module: the node also holds pyca's, CPython's and sqlcipher3's OpenSSL.
    link_args = ["-Wl,--exclude-libs,ALL", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack"]

here = os.path.dirname(os.path.abspath(__file__))
licences = [f for f in ("OPENSSL_LICENSE.txt",) if os.path.exists(os.path.join(here, f))]

setup(
    name="kunuleco-slhdsa",
    license_files=licences,
    version=os.environ.get("WHEEL_VERSION", "0.0.0+local"),
    description="OpenSSL's SLH-DSA (FIPS 205), statically linked, for the Kunuleco node and installer",
    license="Apache-2.0",
    ext_modules=[Extension(
        "kunuleco_slhdsa",
        sources=["kunuleco_slhdsa.c"],
        include_dirs=[os.path.join(prefix, "include")],
        extra_objects=objects,
        libraries=libraries,
        extra_compile_args=([] if sys.platform == "win32" else ["-fvisibility=hidden", "-O2", "-Wall"]),
        extra_link_args=link_args,
    )],
)
