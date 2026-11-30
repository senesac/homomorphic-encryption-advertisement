from http.server import HTTPServer

from server.ad_ciphertext_handler import AdCiphertextHandler
from server.encryption.BFVServer import BFVServerBackend
from server.encryption.CKKSServer import CKKSBackend
from server.encryption.ElGamalServer import ElGamalServerBackend
from server.encryption.PlaintextServer import PlaintextServer

PORT = 9000


def main():
    with HTTPServer(("", PORT), AdCiphertextHandler) as server:
        server.encryption_backends = {
            "CKKS": CKKSBackend(),
            "BFV": BFVServerBackend(),
            "ElGamal": ElGamalServerBackend(),
            "Plaintext": PlaintextServer(),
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
