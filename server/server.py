from http.server import HTTPServer

from server.ad_ciphertext_handler import AdCiphertextHandler
from server.encryption.BFVServer import BFVServer
from server.encryption.CKKSServer import CKKS
from server.encryption.ElGamalServer import ElGamalServer
from server.encryption.KyberServer import KyberServer
from server.encryption.OUServer import OUServer
from server.encryption.PaillierServer import PaillierServer
from server.encryption.PlaintextServer import PlaintextServer
from server.encryption.RegevServer import RegevServer

PORT = 9000


def main():
    with HTTPServer(("", PORT), AdCiphertextHandler) as server:
        server.encryption_backends = {
            "CKKS": CKKS(),
            "BFV": BFVServer(),
            "Plaintext": PlaintextServer(),
            "Paillier": PaillierServer(),
            "ElGamal": ElGamalServer(),
            "OU": OUServer(),
            "Regev": RegevServer(),
            "Kyber": KyberServer(),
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
