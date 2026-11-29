from abc import abstractmethod, ABC

class ClientEncryptionBackend(ABC):
    def __init__(self, scheme):
        self.scheme = scheme

    def describe(self):
        return f"Using {self.scheme}"

    @abstractmethod
    def create_context(self):
        """Creates context and stores it in this instance"""
        raise NotImplementedError()

    @abstractmethod
    def public_context(self):
        """Gets the public context"""
        raise NotImplementedError()

    @abstractmethod
    def encrypt_data(self, data):
        """Encrypts and serializes data"""
        raise NotImplementedError()

    @abstractmethod
    def decrypt_data(self, data):
        """Deserializes and decrypts data"""
        raise NotImplementedError()