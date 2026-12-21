# Offline Verification of Post-Quantum ePassports (MTP1)

This provides the basic evaluation of MTP1.

## Requirements
Python 3.10+ and OpenSSL 3.5+ on PATH with ML-DSA-65 and SLH-DSA-SHA2-128s enabled. 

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




