Import("env")

from pathlib import Path

# Native tests link only the mbedTLS 2.28 sources needed by MbedTlsCrypto;
# PlatformIO's lib_ignore stops it from building the full upstream tree.
project = Path(env.subst("$PROJECT_DIR"))
library = project / ".pio" / "libdeps" / "native" / "mbedtls"
env.Append(CPPPATH=[str(project), str(library / "include"),
                    str(library / "library")])

sources = [
    "aes.c",
    "asn1parse.c",
    "asn1write.c",
    "bignum.c",
    "cipher.c",
    "cipher_wrap.c",
    "constant_time.c",
    "ctr_drbg.c",
    "ecdh.c",
    "ecdsa.c",
    "ecp.c",
    "ecp_curves.c",
    "entropy.c",
    "error.c",
    "gcm.c",
    "md.c",
    "md_wrap.c",
    "platform.c",
    "platform_util.c",
    "sha256.c",
]
env.BuildSources(
    str(project / ".pio" / "build" / "native" / "mbedtls"),
    str(library / "library"),
    src_filter=" ".join("+<{}>".format(name) for name in sources),
)
