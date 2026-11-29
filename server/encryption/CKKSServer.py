import base64
import json

import tenseal

from server.encryption.ServerEncryption import ServerEncryptionBackend


class CKKSBackend(ServerEncryptionBackend):
    def __init__(self):
        super().__init__("CKKS")

    def load_profile(self, context_bytes, ciphertext_bytes):
        context = tenseal.context_from(context_bytes)
        return tenseal.ckks_vector_from(context, ciphertext_bytes)

    def score(self, encrypted_profile, weights):
        scores = []
        for ad in weights:
            encrypted_score = encrypted_profile.dot(ad["scores"].tolist())
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(encrypted_score.serialize()).decode("ascii")
            })

        return json.dumps(scores).encode("utf-8")