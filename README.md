# Offline Verification of Post-Quantum ePassports (MTP1)

Research implementation accompanying *Offline Verification of Post-Quantum ePassports: Choosing Merkle Batches under Issuance and Distribution Constraints*.

## Requirements
Python 3.10+ and OpenSSL 3.5+ on PATH with ML-DSA-65 and SLH-DSA-SHA2-128s enabled. No Python dependencies.

```sh
python demo.py --suite 1
python demo.py --suite 2
python -m unittest -v
python costs.py --rate 20
python costs.py --rate 1
python benchmark.py > observations.csv
```

## Protocol
The signed message is big-endian `>4s3sB16sQQII32s` (80 bytes); the chip prefix is `>B3s16sQI32s` (64 bytes). Occupied leaves hash `00 || prefix || SHA256(X)`; padding hashes `02 || u32(i)`; internal nodes hash `01 || left || right`. Proofs contain the prefix followed by bottom-up siblings. The position determines orientation. The cache checks the signature at import, and verifies inclusion without network access at presentation. Missing roots return `unavailable`, invalid proofs `invalid`, successful inclusion `included` (not a complete passport acceptance decision).

## Files
- `mtc.py`: encoding, construction, proof checking, OpenSSL signatures and in-memory cache.
- `demo.py`: synthetic issuance and offline verification with a partial batch.
- `costs.py`: exhaustive constrained depth optimisation, strict occupancy threshold.
- `test_mtc.py`: tampering, padding, signature, conflict and cost tests.
- `benchmark.py`: Python timing harness, 11 measured builds and 512 checks each after warm-up.
- `vector.json`: deterministic synthetic partial-batch test vector, unsigned.
- `manuscript.tex`: supplied manuscript, unchanged.

## Reproduction notes
The Python harness includes prefix packing in build time, unlike the paper's precomputed-prefix experiment. Its results are new measurements, not the paper's original observations. Signature operations use the OpenSSL CLI, not the original C timing harness. No original raw measurements were supplied. The demo and tests were executed with OpenSSL 3.5.5; both suites passed.

## Security scope
This is a research prototype, not an ICAO or X.509 MTC profile. `build` and `check` take precomputed manifest digests; the caller must validate canonical LDS DER, required DGs, actual DG hashes and issuing state. Synthetic inputs are not real LDS objects. The signer must receive only approved records and persist unique batch sequences; the demo is not an issuance service. Registry paths are pre-authorised and must be protected against modification; no certificate-chain, historical authority, expiry, revocation, chip authentication or status checking is implemented. Cache state and conflict quarantine are in memory only. Use a dedicated signing key, secure persistent storage and authenticated release policy for any deployment. No real personal data is used. Do not publish private keys or real passport data.

No licence has been selected; the authors should choose one before public distribution.
