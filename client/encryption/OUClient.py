import numpy as np
from heu import numpy as hnp
from heu import phe

from ad_targeting.settings import get_parameters, FIXED_SCALE
from client.encryption.ClientEncryption import ClientEncryption


class OUClient(ClientEncryption):
    def __init__(self, parameters=get_parameters("OU")):
        super().__init__("OU")
        self.kit = None
        self.parameters = parameters
        self.create_context()

    def create_context(self):
        self.kit = hnp.setup(phe.SchemaType.OU, self.parameters["key_size"])

    def public_context(self):
        return self.kit.public_key().serialize()

    def encrypt_data(self, data):
        encoded = np.rint(np.asarray(data) * FIXED_SCALE).astype(np.int64)

        plaintext = self.kit.array(encoded)
        return self.kit.encryptor().encrypt(plaintext).serialize()

    def decrypt_data(self, data):
        encrypted_vector = hnp.CiphertextArray.load_from(data)
        plaintext = self.kit.decryptor().decrypt(encrypted_vector)
        scores = np.asarray(plaintext.to_numpy(), dtype=float)
        return scores / (FIXED_SCALE ** 2)