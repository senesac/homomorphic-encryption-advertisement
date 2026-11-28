"""HEU Okamoto-Uchiyama client; the secret key stays on this instance."""

from importlib.metadata import version
import os

import numpy as np

from ad_targeting.ou import (
    MAX_ENCODED_SCORE,
    dump_ciphertexts,
    encode_vector,
    get_heu,
    load_ciphertexts,
)
from ad_targeting.settings import FIXED_SCALE, get_parameters
from client.ClientEncryptionBackend import ClientEncryptionBackend


class OUClientBackend(ClientEncryptionBackend):
    def __init__(self, parameters=None):
        super().__init__("OU")
        self.parameters = get_parameters("OU") if parameters is None else dict(parameters)
        self.create_context()
        self.parameters.update({
            "implementation": "HEU",
            "heu_version": version("sf-heu"),
            "bigint_lib": os.environ["BIGINT_LIB"],
        })

    def create_context(self):
        key_size = self.parameters.get("key_size")
        if type(key_size) is not int or key_size < 1024:
            raise ValueError("HEU OU key_size must be an integer of at least 1024 bits")
        phe = get_heu()
        self.context = phe.setup(phe.SchemaType.OU, key_size)
        self.encryptor = self.context.encryptor()
        self.decryptor = self.context.decryptor()

    def public_context(self):
        return self.context.public_key().serialize()

    def encrypt_data(self, data):
        encoded = encode_vector(data)
        return dump_ciphertexts(self.encryptor.encrypt_raw(int(value)) for value in encoded)

    def decrypt_data(self, data):
        ciphertexts = load_ciphertexts(data)
        values = []
        for ciphertext in ciphertexts:
            # HEU checks the decrypted integer before it leaves native code.
            value = int(self.decryptor.decrypt_in_range(
                ciphertext, MAX_ENCODED_SCORE.bit_length()
            ))
            if abs(value) > MAX_ENCODED_SCORE:
                raise ValueError("OU score is outside the supported dot-product range")
            values.append(value)
        return np.array(values, dtype=float) / (FIXED_SCALE ** 2)
