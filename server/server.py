from http.server import HTTPServer

from server.BFVServerBackend import BFVServerBackend
from server.CKKSServerBackend import CKKSBackend
from server.OUServerBackend import OUServerBackend
from server.PaillierServerBackend import PaillierServerBackend
from server.PlaintextServerBackend import PlaintextServerBackend
from server.ad_ciphertext_handler import AdCiphertextHandler

PORT = 9000


def main():
    with HTTPServer(("", PORT), AdCiphertextHandler) as server:
        server.encryption_backends = {
            "CKKS": CKKSBackend(),
            "BFV": BFVServerBackend(),
            "Paillier": PaillierServerBackend(),
            "OU": OUServerBackend(),
            "Plaintext": PlaintextServerBackend(),
        }
        # Requests without a scheme retain the original BFV default.
        server.encryption_backend = server.encryption_backends["BFV"]
        print(f"serving at http://localhost:{PORT}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
