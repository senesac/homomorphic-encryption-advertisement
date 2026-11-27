from http.server import HTTPServer

from CKKSServerBackend import CKKSBackend
from ad_ciphertext_handler import AdCiphertextHandler

PORT = 9000

server = HTTPServer(('', PORT), AdCiphertextHandler)
server.encryption_backend = CKKSBackend()
print(f"serving at http://localhost:{PORT}")

while True:
    try:
        server.handle_request()
    except:
        server.server_close()
        break