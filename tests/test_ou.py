"""HEU OU correctness, public-only evaluation, validation, and HTTP integration."""

import base64
import json
import threading
import unittest
from http.server import HTTPServer

import numpy as np

from ad_targeting.ou import MAX_ENCODED_SCORE, dump_ciphertexts, get_heu
from ad_targeting.profile import build_profile
from ad_targeting.settings import CATEGORIES, FIXED_SCALE
from client.OUClientBackend import OUClientBackend
from server.OUServerBackend import OUServerBackend
from server.ad_ciphertext_handler import AdCiphertextHandler
from server.ad_scores import ads


class OUBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # HEU requires at least 958 bits; production benchmark uses 3072 bits.
        cls.client = OUClientBackend({"key_size": 1024})
        cls.server = OUServerBackend()
        cls.phe = get_heu()

    def load(self, profile):
        return self.server.load_profile(
            self.client.public_context(), self.client.encrypt_data(profile)
        )

    def test_public_only_context_and_randomized_encryption(self):
        public = self.phe.PublicKey.load_from(self.client.public_context())
        destination = self.phe.setup(public)
        self.assertEqual(destination.get_schema(), self.phe.SchemaType.OU)
        self.assertFalse(hasattr(destination, "secret_key"))
        self.assertFalse(hasattr(destination, "decryptor"))
        zero = np.zeros(len(CATEGORIES))
        self.assertNotEqual(self.client.encrypt_data(zero), self.client.encrypt_data(zero))
        context, _ = self.load(zero)
        self.assertIsInstance(context, self.phe.DestinationHeKit)

    def test_scores_match_fixed_point_reference(self):
        rng = np.random.default_rng(17)
        for profile in (
            build_profile(["sports", "music", "technology"]),
            np.zeros(len(CATEGORIES)),
            np.ones(len(CATEGORIES)),
            -np.ones(len(CATEGORIES)),
            rng.uniform(-1, 1, len(CATEGORIES)),
        ):
            weights = ads + [{
                "name": "signed",
                "scores": rng.uniform(-1, 1, len(CATEGORIES)),
            }, {"name": "zero", "scores": np.zeros(len(CATEGORIES))}]
            loaded = self.load(profile)
            original = dump_ciphertexts(loaded[1])
            results = json.loads(self.server.score(loaded, weights))
            x = np.rint(profile * FIXED_SCALE).astype(np.int64)
            for ad, result in zip(weights, results):
                w = np.rint(ad["scores"] * FIXED_SCALE).astype(np.int64)
                actual = self.client.decrypt_data(base64.b64decode(result["score"]))[0]
                self.assertEqual(actual, int(x @ w) / FIXED_SCALE ** 2)
            self.assertEqual(dump_ciphertexts(loaded[1]), original)

    def test_results_are_rerandomized(self):
        loaded = self.load(np.zeros(len(CATEGORIES)))
        first = self.server.score(loaded, ads[:1])
        second = self.server.score(loaded, ads[:1])
        self.assertNotEqual(first, second)

    def test_invalid_inputs(self):
        for profile in ([0], [float("nan")] * len(CATEGORIES), [2] * len(CATEGORIES)):
            with self.assertRaises(ValueError):
                self.client.encrypt_data(profile)
        good = self.client.encrypt_data(np.zeros(len(CATEGORIES)))
        for context in (b"", b"not a public key", b'{"n":"2"}'):
            with self.assertRaises(ValueError):
                self.server.load_profile(context, good)
        wrong_schema = self.phe.setup(self.phe.SchemaType.ZPaillier, 1024)
        with self.assertRaises(ValueError):
            self.server.load_profile(wrong_schema.public_key().serialize(), good)
        wrong_ciphertexts = dump_ciphertexts(
            wrong_schema.encryptor().encrypt_raw(0) for _ in CATEGORIES
        )
        with self.assertRaises(ValueError):
            self.server.load_profile(self.client.public_context(), wrong_ciphertexts)
        malformed = json.dumps(["bm90IGEgY2lwaGVydGV4dA=="] * len(CATEGORIES)).encode()
        for bad in (b"[]", b'["0"]', b'[""]', b'{}', b"[1]", malformed):
            with self.assertRaises(ValueError):
                self.server.load_profile(self.client.public_context(), bad)
        with self.assertRaises(ValueError):
            self.server.score(self.load(np.zeros(len(CATEGORIES))), [
                {"name": "invalid", "scores": [0]}
            ])
        with self.assertRaises(ValueError):
            self.client.decrypt_data(b'["0"]')
        with self.assertRaises(ValueError):
            OUClientBackend({"key_size": 512})

    def test_rejects_out_of_range_score(self):
        ciphertext = self.client.encryptor.encrypt_raw(MAX_ENCODED_SCORE + 1)
        with self.assertRaises(ValueError):
            self.client.decrypt_data(dump_ciphertexts([ciphertext]))
        ciphertext = self.client.encryptor.encrypt_raw(1 << 32)
        with self.assertRaises(RuntimeError):
            self.client.decrypt_data(dump_ciphertexts([ciphertext]))

    def test_benchmark_http_path(self):
        from unittest.mock import patch
        from scripts import time_client

        with HTTPServer(("127.0.0.1", 0), AdCiphertextHandler) as http:
            http.encryption_backend = self.server
            http.encryption_backends = {"OU": self.server}
            worker = threading.Thread(target=http.serve_forever, daemon=True)
            worker.start()
            try:
                with patch.dict(time_client.BACKENDS, {"OU": lambda: self.client}):
                    row = time_client.run_client(
                        f"http://127.0.0.1:{http.server_port}",
                        ["sports", "music"], 10, "OU"
                    )
                self.assertEqual(row["scheme"], "OU")
                self.assertEqual(row["encoding_scale"], FIXED_SCALE)
                parameters = json.loads(row["parameters"])
                self.assertEqual(parameters["implementation"], "HEU")
                self.assertEqual(parameters["heu_version"], "0.6.0b0")
                self.assertIn(parameters["bigint_lib"], ("gmp", "openssl", "tommath"))
                self.assertIn(row["top_ad"], {ad["name"] for ad in ads})
                self.assertGreater(row["server_score_seconds"], 0)
            finally:
                http.shutdown()
                worker.join()


if __name__ == "__main__":
    unittest.main()
