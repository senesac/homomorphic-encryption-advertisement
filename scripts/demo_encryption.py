"""
Encrypt a profile, show what the server would receive and decrypt it again.
Run with:  python -m scripts.demo_encryption
"""

import numpy as np

from ad_targeting.profile import build_profile
from client.encryption.CKKSClient import CKKSClientBackend

np.set_printoptions(precision=5, suppress=True)

client = CKKSClientBackend()
interests = ["sports", "music", "technology"]
profile = build_profile(interests)

public_context = client.public_context()
encrypted_profile = client.encrypt_data(profile)
decrypted = client.decrypt_data(encrypted_profile)

print(f"Interests: {interests}")
print(f"Profile: {profile}")
print(f"Sent to server: public context size {len(public_context) / 1e6:.1f} MB")
print(f"Encrypted profile size: {len(encrypted_profile) / 1e3:.0f} KB")
print(f"Decrypted again: {decrypted}")
print(f"Biggest error: {np.abs(decrypted - profile).max():.1e}")
