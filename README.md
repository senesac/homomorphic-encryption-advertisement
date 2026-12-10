# homomorphic-encryption-advertisement
Project for University of Utah course CS 6496 Cryptography and Applications.


Run the server with `.venv-heu/bin/python -m server.server`, then request Paillier scores with
`.venv-heu/bin/python -m client.client --scheme Paillier`. Paillier uses SecretFlow HEU's
implementation (`ZPaillier`), so it runs from the same `.venv-heu` environment as OU (see below).
The client generates a 3072-bit key pair and sends only the public key and
encoded ciphertexts; the server returns encrypted dot products. Like BFV and OU, Paillier
rounds both vectors at `FIXED_SCALE=100` and divides decrypted dot products by `FIXED_SCALE ** 2`.

`.venv-heu/bin/python -m scripts.time_client --runs 20` includes Paillier in the scheme comparison.
With the server running, check that each scheme picks the same top ad as the plaintext baseline
with `.venv-heu/bin/python -m scripts.correctness_client --runs 1000`.

OU (Okamoto–Uchiyama) uses SecretFlow HEU's native implementation. The
validated Linux x86_64 wheel is `sf-heu==0.6.0b0` on Python 3.10; there is no
published wheel compatible with the original Python 3.13 environment. A separate
`.venv-heu` environment has been set up for this backend. The client, server and
scripts all import the HEU backends, so run everything from it. To reproduce it with uv:

```bash
uv venv --python 3.10 .venv-heu
uv pip install --python .venv-heu/bin/python -r requirements-heu.txt
```

Run the server and client in separate terminals:

```bash
.venv-heu/bin/python -m server.server
.venv-heu/bin/python -m client.client --scheme OU
```

Run the benchmark (all six schemes plus the plaintext baseline):

```bash
.venv-heu/bin/python -m scripts.time_client --runs 20
```

HEU uses OpenSSL for big-integer arithmetic unless `BIGINT_LIB` is set
(`ad_targeting/heu.py` sets `openssl` as the default). To compare another HEU
arithmetic backend, such as GMP, set `BIGINT_LIB` before starting both processes.
The OU `key_size=3072` denotes the OU public modulus size; it is a benchmark
choice, not a claim of security equivalence to 3072-bit Paillier.

Only HEU's serialized public key reaches the server, which uses a
`DestinationHeKit` without decryption capabilities. Ciphertexts use HEU's native
serialization inside Base64/JSON; Python pickle is not used.

Like BFV, OU rounds both vectors at `FIXED_SCALE=100` and divides decrypted
dot products by `FIXED_SCALE ** 2`. HEU handles signed integers. Unlike ElGamal,
the OU backend does not check input values or the range of decrypted scores.
Each result includes a fresh encryption of zero to re-randomize it before transmission.

To compare repeated requests using the same client keys, run the benchmark with the `--reuse_keys` flag.
It uses the same default output file as the fresh-key run, so pass `--output` to keep both:

```bash
.venv-heu/bin/python -m scripts.time_client --reuse_keys --runs 20 --output results/client_timing_reused_keys
```

It creates one client per scheme and reuses it for all warmup and measured runs.
One-time client setup is reported separately and recorded in the CSV as
`initial_setup_seconds` (repeated per scheme for reference; do not sum it across
rows). Per-request `setup_seconds` measures profile construction only, and
`total_seconds` excludes initial client setup. Each request still encrypts its
profile and sends the public context, but the server keeps the last 8 loaded public
contexts per scheme (`PUBLIC_CONTEXT_CACHE_SIZE`), so a reused key is only loaded once.
The other options match the fresh-key run; each run writes a CSV, a timing plot
(`.png`) and a size plot (`_sizes.png`).

Exponential EC ElGamal is available as `ElGamal`, using the same `.venv-heu`
environment and pinned HEU dependency as OU. HEU's implementation encodes an
integer as an elliptic-curve point, supports additive homomorphism and plaintext
scalar multiplication, and recovers decrypted integers with a discrete-log
lookup table. This is the additive exponential variant of ElGamal.

Start or restart the server with `.venv-heu/bin/python -m server.server`, then run:

```bash
.venv-heu/bin/python -m client.client --scheme ElGamal
.venv-heu/bin/python -m scripts.time_client --runs 20
.venv-heu/bin/python -m scripts.time_client --reuse_keys --runs 20 --output results/client_timing_reused_keys
```

Both benchmarks include ElGamal automatically in their CSV, plots, and summaries.
The ElGamal client records `implementation=HEU`, HEU version, arithmetic library,
`curve=Ed25519`, and `key_size=256` in its parameters; the benchmark CSV itself only
stores timings and message sizes. This key size describes HEU's curve setting;
it does not mean 256-bit security or a modulus comparable to OU or Paillier.
The pinned HEU implementation reports 127 security bits for this curve and
supports only `key_size=256` through its Python setup API.

ElGamal uses the same `FIXED_SCALE=100` rounding as BFV and OU, with one finite
value in [-1, 1] per category. Both vectors are scaled before the dot product;
decrypted scores are divided by 10,000. The maximum supported encoded score
magnitude is 200,000 (20 categories), and the client rejects results outside that
range. The server receives only a serialized public key and native ciphertexts
inside Base64/JSON, and re-randomizes every score with a fresh encryption of zero.

ElGamal client setup includes HEU's native initialization and table preparation,
as well as key generation. The fresh-key benchmark includes that setup in each
request's total; the reused-key benchmark records one-time client setup
separately in `initial_setup_seconds`. With reused keys, the server's public-context
cache means the key is only loaded on the first request.

Kyber is a simple, naive version of the Module-LWE encryption inside Kyber (ML-KEM),
in `ad_targeting/kyber.py`, written with NumPy only. That encryption is additively
homomorphic, so the server computes `Enc(0) + sum(weight[i] * Enc(profile[i]))` like
ElGamal. It is not ML-KEM itself: q is a 40-bit prime instead of 3329 (so the noise
from the dot product fits), messages are whole numbers mod t = 2^19 instead of bits,
k = 8 keeps about 128-bit security with the bigger q, and the full matrix A is sent
instead of a seed. It uses the same `FIXED_SCALE=100` rounding, and the server rejects
public keys and ciphertexts with the wrong size or out-of-range values.

```bash
.venv-heu/bin/python -m client.client --scheme Kyber
```

`scripts/kyber_estimate.py` runs the lattice estimator
(github.com/malb/lattice-estimator) on these parameters and reports about 167 bits of
security. The estimator is not included in `requirements-heu.txt`.

Other scripts:

```bash
.venv-heu/bin/python -m scripts.time_ad_sizes --reuse_keys
.venv-heu/bin/python -m scripts.generate_ads --count 100 --seed 1 --output results/ads.py
```

`scripts.time_ad_sizes` times each scheme as the number of ads grows (10 to 10,000 by
default; choose with `--schemes` and `--sizes`). It starts its own server for each
size, so no separate server is needed, and writes `results/ad_size_timing.csv` and `.png`.
`scripts.generate_ads` writes random ads; by default it replaces `server/ad_scores.py`,
so pass `--output` to write somewhere else.