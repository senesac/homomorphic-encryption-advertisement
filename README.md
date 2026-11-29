# homomorphic-encryption-advertisement
Project for University of Utah course CS 6496 Cryptography and Applications.


Run the server with `python -m server.server`, then request Paillier scores with
`python -m client.client --scheme Paillier`. Paillier requires `pip install phe`
in the project environment, alongside the existing NumPy, requests, and TenSEAL dependencies.
The client generates a 3072-bit key pair and sends only the public modulus and
encoded ciphertexts; the server returns encrypted dot products. Float encoding
is handled by `phe`, so the existing normalized profiles are supported.

`python -m scripts.time_client --runs 20` includes Paillier in the scheme comparison.
Run the Paillier checks with `python -m unittest discover -s tests -v`.

OU (Okamoto–Uchiyama) uses SecretFlow HEU's native implementation. The
validated Linux x86_64 wheel is `sf-heu==0.6.0b0` on Python 3.10; there is no
published wheel compatible with the original Python 3.13 environment. A separate
`.venv-heu` environment has been set up for this backend. To reproduce it with uv:

```bash
uv venv --python 3.10 .venv-heu
uv pip install --python .venv-heu/bin/python -r requirements-heu.txt
```

Run the server and client in separate terminals:

```bash
.venv-heu/bin/python -m server.server
.venv-heu/bin/python -m client.client --scheme OU
```

Run the six-scheme benchmark and backend tests:

```bash
.venv-heu/bin/python -m scripts.time_client --runs 20
.venv-heu/bin/python -m unittest discover -s tests -v
```

OU defaults to HEU's GMP arithmetic backend by setting `BIGINT_LIB=gmp` before
HEU initializes. To compare another HEU arithmetic backend, set `BIGINT_LIB`
before starting both processes. The benchmark records HEU's version, the selected
library setting, and `key_size=3072` in its parameters. The key size denotes the
OU public modulus size; it is a benchmark choice, not a claim of security
equivalence to 3072-bit Paillier.

Only HEU's serialized public key reaches the server, which uses a
`DestinationHeKit` without decryption capabilities. Ciphertexts use HEU's native
serialization inside Base64/JSON; Python pickle is not used. Restart the server
after switching from LightPHE because the OU wire format has changed.

Profiles and weights must each contain one finite value in [-1, 1] per category.
Like BFV, OU rounds both vectors at `FIXED_SCALE=100` and divides decrypted
dot products by `FIXED_SCALE ** 2`. HEU handles signed integers, and the client
rejects decrypted scores outside the supported dot-product range. Each result
includes a fresh encryption of zero to re-randomize it before transmission.

To compare repeated requests using the same client keys, run the separate benchmark:

```bash
.venv-heu/bin/python -m scripts.time_client_reused_keys --runs 20
```

It creates one client per scheme and reuses it for all warmup and measured runs.
One-time client setup is reported separately and recorded in the CSV as
`initial_setup_seconds` (repeated per scheme for reference; do not sum it across
rows). Per-request `setup_seconds` measures profile construction only, and
`total_seconds` excludes initial client setup. Each request still encrypts its
profile and serializes, sends, and loads the public context on the server.
The options match `scripts.time_client`; the default outputs are
`results/client_timing_reused_keys.csv` and `results/client_timing_reused_keys.png`.

Exponential EC ElGamal is available as `ElGamal`, using the same `.venv-heu`
environment and pinned HEU dependency as OU. HEU's implementation encodes an
integer as an elliptic-curve point, supports additive homomorphism and plaintext
scalar multiplication, and recovers decrypted integers with a discrete-log
lookup table. This is the additive exponential variant of ElGamal.

Start or restart the server with `.venv-heu/bin/python -m server.server`, then run:

```bash
.venv-heu/bin/python -m client.client --scheme ElGamal
.venv-heu/bin/python -m scripts.time_client --runs 20
.venv-heu/bin/python -m scripts.time_client_reused_keys --runs 20
.venv-heu/bin/python -m unittest discover -s tests -v
```

Both benchmarks include ElGamal automatically in their CSV, plots, and summaries.
Its parameters record `implementation=HEU`, HEU version, arithmetic library,
`curve=Ed25519`, and `key_size=256`. This key size describes HEU's curve setting;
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
separately in `initial_setup_seconds`. Public contexts are still loaded on the
server for every request in both modes.
