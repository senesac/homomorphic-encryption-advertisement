import base64
import binascii
import json
from http.server import BaseHTTPRequestHandler
from time import perf_counter

from server import ad_scores


class AdCiphertextHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        # validate request
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.send_error(411, "Content-Length is required")
            return

        try:
            length = int(length_header)
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return

        if length <= 0:
            self.send_error(400, "Invalid contents")
            return

        body = self.rfile.read(length)

        if len(body) != length:
            self.send_error(400, "Incomplete message")
            return

        # Validate the JSON envelope before loading encryption data.
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("Expected a JSON object")

            context = payload["context"]
            ciphertext = payload["ciphertext"]
            if not isinstance(context, str) or not isinstance(ciphertext, str):
                raise ValueError("Expected Base64 strings")

            public_context_bytes = base64.b64decode(context, validate=True)
            encrypted_profile_bytes = base64.b64decode(ciphertext, validate=True)
            if not encrypted_profile_bytes:
                raise ValueError("Empty encryption data")
        except (ValueError, KeyError, TypeError, binascii.Error):
            self.send_error(400, "Invalid JSON or Base64 encryption data")
            return

        backend = self.server.encryption_backend
        if "scheme" in payload:
            scheme = payload["scheme"]
            backends = self.server.encryption_backends
            if not isinstance(scheme, str) or scheme not in backends:
                self.send_error(400, "Unsupported encryption scheme")
                return
            backend = backends[scheme]
        if backend.scheme != "Plaintext" and not public_context_bytes:
            self.send_error(400, "Encryption context is required")
            return
        load_start = perf_counter()
        try:
            encrypted_profile = backend.load_profile(
                public_context_bytes, encrypted_profile_bytes
            )
        except (ValueError, TypeError, RuntimeError):
            self.send_error(400, "Invalid encryption context or ciphertext")
            return
        load_seconds = perf_counter() - load_start
        score_start = perf_counter()
        res = backend.score(encrypted_profile, ad_scores.ads)
        score_seconds = perf_counter() - score_start

        # send final encrypted vector
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(res)))
        self.send_header("X-Load-Seconds", str(load_seconds))
        self.send_header("X-Score-Seconds", str(score_seconds))
        self.end_headers()
        self.wfile.write(res)
