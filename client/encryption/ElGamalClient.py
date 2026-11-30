"""
Client-side exponential elliptic-curve ElGamal, using HEU. The secret key stays on this instance.

How it works:
  - Keys: a secret number x and a public point h = x*G on the Ed25519 curve.
  - Encrypt a whole number m as the pair of points (r*G, m*G + r*h), with fresh random r.
    Adding two ciphertexts adds the hidden numbers, and multiplying a ciphertext by a
    plain number multiplies the hidden number. That is all the server needs to compute
    profile . weights without ever seeing the profile.
  - Decrypt: c2 - x*c1 = m*G. Getting m back from m*G is a discrete log, which is only
    practical for small m, so HEU keeps a precomputed lookup table (built in create_context).

Parameters (ad_targeting.settings, "ElGamal"):
  - key_size=256 is the only value HEU accepts. It selects curve Ed25519
    (HEU reports 127 bits of security).
  - FIXED_SCALE=100, shared with BFV, so values in [-1, 1] keep two decimal places.
"""

from importlib.metadata import version
import os

from ad_targeting.heu import decrypt_scores, dump_ciphertexts, encode_vector, get_heu, load_ciphertexts
from ad_targeting.settings import get_parameters
from client.encryption.ClientEncryption import ClientEncryptionBackend


class ElGamalClientBackend(ClientEncryptionBackend):
    def __init__(self, parameters=None):
        super().__init__("ElGamal")
        self.parameters = get_parameters("ElGamal") if parameters is None else dict(parameters)
        self.create_context()
        self.parameters.update({
            "implementation": "HEU",
            "heu_version": version("sf-heu"),
            "bigint_lib": os.environ["BIGINT_LIB"],
            "curve": "Ed25519",
        })

    def create_context(self):
        """Make a fresh key pair and the decryption lookup table (about 1.2 s, mostly the table)."""
        key_size = self.parameters.get("key_size")
        if key_size != 256:
            raise ValueError("HEU ElGamal only supports key_size=256 (curve Ed25519)")
        phe = get_heu()
        self.context = phe.setup(phe.SchemaType.ElGamal, key_size)
        self.encryptor = self.context.encryptor()
        self.decryptor = self.context.decryptor()

    def public_context(self):
        """Serialized public key only (60 bytes). The server cannot decrypt with it."""
        return self.context.public_key().serialize()

    def encrypt_data(self, data):
        """
        Fixed-point encode the profile, then encrypt each category separately.
        ElGamal cannot pack several values into one ciphertext like CKKS/BFV,
        so a profile is 20 ciphertexts. Each uses fresh randomness, so encrypting
        the same profile twice gives different bytes.
        """
        encoded = encode_vector(data)
        return dump_ciphertexts(self.encryptor.encrypt_raw(int(value)) for value in encoded)

    def decrypt_data(self, data):
        """Decrypt the server's scores, check their range and undo the fixed-point scaling."""
        return decrypt_scores(self.decryptor, load_ciphertexts(data))