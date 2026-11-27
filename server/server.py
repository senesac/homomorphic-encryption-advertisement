from http.server import HTTPServer

from BFVServerBackend import BFVServerBackend
from ad_ciphertext_handler import AdCiphertextHandler

PORT = 9000

server = HTTPServer(('', PORT), AdCiphertextHandler)
server.encryption_backend = BFVServerBackend()
print(f"serving at http://localhost:{PORT}")

while True:
    try:
        server.handle_request()
    except:
        server.server_close()
        break