from abc import abstractmethod, ABC

class ServerEncryptionBackend(ABC):
    def __init__(self, scheme):
        self.scheme = scheme

    def describe(self):
        return f"Using {self.scheme}"

    @abstractmethod
    def load_profile(self, context_bytes, ciphertext_bytes):
        """Deserializes client data and loads into an object"""
        raise NotImplementedError()

    @abstractmethod
    def score(self, encrypted_profile, weights):
        """Scores the encrypted profile with the plaintext weights and serializes them"""
        raise NotImplementedError()