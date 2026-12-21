"""Time three MTP1 verification paths with preloaded OpenSSL public keys."""
import argparse
import csv
import ctypes as C
from ctypes.util import find_library
from pathlib import Path
import random
import statistics
import sys
import tempfile
from time import perf_counter_ns

from mtc import Cache, H, SUITES, build, keygen, parse, run, sign


class EVP:
    def __init__(self):
        self.lib = C.CDLL(find_library("crypto") or "libcrypto.so.3")
        for name, result, args in (
            ("OpenSSL_version", C.c_char_p, [C.c_int]),
            ("BIO_new_file", C.c_void_p, [C.c_char_p, C.c_char_p]),
            ("BIO_free", C.c_int, [C.c_void_p]),
            ("PEM_read_bio_PUBKEY", C.c_void_p, [C.c_void_p] * 4),
            ("EVP_PKEY_free", None, [C.c_void_p]),
            ("EVP_MD_CTX_new", C.c_void_p, []),
            ("EVP_MD_CTX_free", None, [C.c_void_p]),
            ("EVP_DigestVerifyInit", C.c_int, [C.c_void_p] * 5),
            ("EVP_DigestVerify", C.c_int,
             [C.c_void_p, C.c_char_p, C.c_size_t, C.c_char_p, C.c_size_t]),
        ):
            function = getattr(self.lib, name)
            function.restype = result
            function.argtypes = args

    def load(self, path):
        bio = self.lib.BIO_new_file(bytes(path), b"rb")
        if not bio:
            raise RuntimeError(f"Cannot open {path}")
        try:
            key = self.lib.PEM_read_bio_PUBKEY(bio, None, None, None)
            if not key:
                raise RuntimeError(f"Cannot decode {path}")
            return key
        finally:
            self.lib.BIO_free(bio)

    def verify(self, message, signature, key):
        ctx = self.lib.EVP_MD_CTX_new()
        if not ctx:
            raise RuntimeError("EVP context allocation failed")
        try:
            if self.lib.EVP_DigestVerifyInit(ctx, None, None, None, key) != 1:
                raise RuntimeError("EVP verification initialisation failed")
            result = self.lib.EVP_DigestVerify(
                ctx, signature, len(signature), message, len(message)
            )
            if result < 0:
                raise RuntimeError("EVP verification error")
            return result == 1
        finally:
            self.lib.EVP_MD_CTX_free(ctx)


def measure(suite, evp, samples, writer):
    manifest = b"synthetic ePassport manifest".ljust(80, b"\x00")
    digest = H(manifest)
    batch = build([digest] * 16384, b"GBR", suite, b"K" * 16, 1, 0, 16384)
    proof = batch.proof(8191)
    idx = parse(batch.message)[0]
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        batch_private, batch_public = base / "batch.key", base / "batch.pub"
        direct_private, direct_public = base / "direct.key", base / "direct.pub"
        keygen(suite, batch_private, batch_public)
        keygen(suite, direct_private, direct_public)
        batch_sig = sign(batch.message, batch_private)
        (base / "manifest").write_bytes(manifest)
        run("pkeyutl", "-sign", "-rawin", "-inkey", direct_private,
            "-in", base / "manifest", "-out", base / "direct.sig")
        direct_sig = (base / "direct.sig").read_bytes()
        if len(direct_sig) != SUITES[suite][1]:
            raise RuntimeError("Unexpected direct signature length")
        batch_key = evp.load(batch_public)
        try:
            direct_key = evp.load(direct_public)
            try:
                cached = Cache({idx[:3]: batch_key}, verifier=evp.verify)
                cached.install(batch.message, batch_sig)
                fresh = Cache({idx[:3]: batch_key}, verifier=evp.verify)

                def direct():
                    return evp.verify(manifest, direct_sig, direct_key)

                def cached_root():
                    return cached.inspect(proof, H(manifest)) == "included"

                def fresh_root():
                    fresh.install(batch.message, batch_sig)
                    return fresh.inspect(proof, H(manifest)) == "included"

                if (evp.verify(manifest + b"x", direct_sig, direct_key)
                        or cached.inspect(proof, H(manifest + b"x")) != "invalid"
                        or fresh.inspect(proof, digest) != "unavailable"):
                    raise RuntimeError("Negative control failed")

                cases = [("direct", direct), ("cached", cached_root), ("fresh", fresh_root)]
                rng = random.Random(42)
                timings = {name: [] for name, _ in cases}
                for sample in range(-10, samples):
                    rng.shuffle(cases)
                    for name, check in cases:
                        fresh.roots.clear()
                        start = perf_counter_ns()
                        result = check()
                        elapsed = (perf_counter_ns() - start) / 1000
                        if not result:
                            raise RuntimeError(f"{name} verification failed")
                        if sample >= 0:
                            timings[name].append(elapsed)
                            writer.writerow((SUITES[suite][0], name, sample + 1, elapsed))
                for name, values in timings.items():
                    print(f"{SUITES[suite][0]} {name}: {statistics.median(values):.2f} "
                          f"({min(values):.2f}–{max(values):.2f}) us", file=sys.stderr)
            finally:
                evp.lib.EVP_PKEY_free(direct_key)
        finally:
            evp.lib.EVP_PKEY_free(batch_key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=501)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    evp = EVP()
    print(evp.lib.OpenSSL_version(0).decode(), file=sys.stderr)
    writer = csv.writer(sys.stdout)
    writer.writerow(("suite", "path", "sample", "microseconds"))
    for suite in SUITES:
        measure(suite, evp, args.samples, writer)


if __name__ == "__main__":
    main()
