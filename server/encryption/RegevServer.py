import base64
import json
from types import SimpleNamespace

import numpy as np
from eclib import regev

from ad_targeting.heu import encode_vector
from ad_targeting.regev import encrypt_scalar
from ad_targeting.settings import CATEGORIES
from server.encryption.ServerEncryption import ServerEncryption


class RegevServer(ServerEncryption):
    def __init__(self):
        super().__init__("Regev")

    @staticmethod
    def _load_matrix(rows, height, width, q):
        if not isinstance(rows, list) or len(rows) != height:
            raise ValueError("Invalid Regev matrix")
        if any(
                not isinstance(row, list)
                or len(row) != width
                or any(type(value) is not int or not 0 <= value < q for value in row)
                for row in rows
        ):
            raise ValueError("Invalid Regev matrix")
        return np.asarray(rows, dtype=object)

    @classmethod
    def _load_public_context(cls, context_bytes):
        payload = json.loads(context_bytes)
        if not isinstance(payload, dict) or not isinstance(payload.get("parameters"), dict):
            raise ValueError("Invalid Regev public context")

        parameters = payload["parameters"]
        n, m, t, q = (parameters.get(name) for name in ("n", "m", "t", "q"))
        if any(type(value) is not int or value <= 0 for value in (n, m, t, q)) or not 1 < t < q:
            raise ValueError("Invalid Regev parameters")

        # Evaluation only needs the public dimensions and moduli.
        params = SimpleNamespace(n=n, m=m, t=t, q=q)
        public_key = cls._load_matrix(payload.get("public_key"), n + 1, m, q)
        return params, public_key

    def load_profile(self, context_bytes, ciphertext_bytes):
        context = self.get_context(context_bytes, self._load_public_context)
        params, _ = context
        columns = json.loads(ciphertext_bytes)
        if not isinstance(columns, list) or len(columns) != len(CATEGORIES):
            raise ValueError("Expected one ciphertext per category")

        ciphertexts = [self._load_matrix(column, params.n + 1, 1, params.q) for column in columns]
        return context, ciphertexts

    def score(self, encrypted_profile, weights):
        (params, public_key), ciphertexts = encrypted_profile
        scores = []
        for ad in weights:
            result = encrypt_scalar(params, public_key, 0)
            encoded_weights = encode_vector(ad["scores"]).tolist()
            for ciphertext, weight in zip(ciphertexts, encoded_weights):
                if weight:
                    term = regev.int_mult(params, weight, ciphertext)
                    result = regev.add(params, result, term)

            payload = json.dumps([result.tolist()]).encode("utf-8")
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(payload).decode("ascii")
            })
        return json.dumps(scores).encode("utf-8")
