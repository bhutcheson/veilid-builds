"""Build kunuleco_xwing against the lock's static libsodium (SODIUM_PREFIX), exporting only PyInit_kunuleco_xwing.

veilid-builds, Kunuleco 0.3.164 (PLAN_RELEASES_0363_0364 add 20:4x item 4). WHEEL_VERSION comes from the workflow (the lock's)."""
import os
import sys

from setuptools import Extension, setup

prefix = os.environ["SODIUM_PREFIX"]
libdir = os.path.join(prefix, "lib")
if sys.platform == "win32":
    # libsodium built by MSBuild from the verified tarball (StaticRelease with the /MD runtime override, md_runtime.props): the
    # static library, SODIUM_STATIC defined so its headers declare no dllimport
    objects = [os.path.join(libdir, "libsodium.lib")]
    libraries = ["advapi32"]
    link_args = []
    macros = [("SODIUM_STATIC", "1")]
elif sys.platform == "darwin":
    objects = [os.path.join(libdir, "libsodium.a")]
    libraries = []
    link_args = ["-Wl,-exported_symbol,_PyInit_kunuleco_xwing"]
    macros = []
else:
    objects = [os.path.join(libdir, "libsodium.a")]
    libraries = ["pthread"]
    # Every static libsodium symbol is local to this module: the node also holds PyNaCl's libsodium and pysodium's.
    link_args = ["-Wl,--exclude-libs,ALL", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack"]
    macros = []

here = os.path.dirname(os.path.abspath(__file__))
licences = [f for f in ("LIBSODIUM_LICENSE.txt",) if os.path.exists(os.path.join(here, f))]

setup(
    name="kunuleco-xwing",
    license_files=licences,
    version=os.environ.get("WHEEL_VERSION", "0.0.0+local"),
    description="libsodium 1.0.22's X-Wing KEM, statically linked, for the Kunuleco node",
    license="ISC",
    ext_modules=[Extension(
        "kunuleco_xwing",
        sources=["kunuleco_xwing.c"],
        include_dirs=[os.path.join(prefix, "include")],
        define_macros=macros,
        extra_objects=objects,
        libraries=libraries,
        extra_compile_args=([] if sys.platform == "win32" else ["-fvisibility=hidden", "-O2", "-Wall", "-Wextra"]),
        extra_link_args=link_args,
    )],
)
