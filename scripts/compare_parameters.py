"""
Script to run some parameters to give us numbers to report with for the paper/presentation
Run with:  python -m scripts.compare_parameters
"""

import time

import numpy as np

from ad_targeting.fake_data import new_random_source, random_interests
from ad_targeting.profile import build_profile
from ad_targeting.settings import PARAMETER_SETS
from client.encryption.CKKSClient import CKKSClientBackend

RUNS = 20
random_source = new_random_source(0)

for name, parameters in PARAMETER_SETS.items():
    start = time.perf_counter()
    client = CKKSClientBackend(parameters)
    key_seconds = time.perf_counter() - start
    public_context = client.public_context()

    encrypt_seconds = 0
    decrypt_seconds = 0
    biggest_error = 0
    for _ in range(RUNS):
        profile = build_profile(random_interests(random_source))

        start = time.perf_counter()
        encrypted_profile = client.encrypt_data(profile)
        encrypt_seconds += time.perf_counter() - start

        start = time.perf_counter()
        decrypted = client.decrypt_data(encrypted_profile)
        decrypt_seconds += time.perf_counter() - start

        biggest_error = max(biggest_error, np.abs(decrypted - profile).max())

    total_bits = sum(parameters["coeff_mod_bit_sizes"])
    print(f"{name}: N={parameters['poly_modulus_degree']}, total bits={total_bits}, scale=2^{parameters['scale_bits']}")
    print(f"Time to make keys: {key_seconds * 1000:.0f} ms")
    print(f"Time to encrypt: {encrypt_seconds / RUNS * 1000:.1f} ms")
    print(f"Time to decrypt: {decrypt_seconds / RUNS * 1000:.1f} ms")
    print(f"Public context size: {len(public_context) / 1e6:.1f} MB")
    print(f"Encrypted profile size:  {len(encrypted_profile) / 1e3:.0f} KB")
    print(f"Biggest error: {biggest_error:.1e}")
    print()
