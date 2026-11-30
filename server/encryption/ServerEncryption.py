from abc import abstractmethod, ABC
from typing import OrderedDict

from ad_targeting.settings import PUBLIC_CONTEXT_CACHE_SIZE


class ServerEncryption(ABC):
    def __init__(self, scheme):
        self.scheme = scheme
        self._contexts = OrderedDict()

    def get_context(self, context_bytes, loader):
        """Gets a context and updates it in a lru cache"""
        if context_bytes in self._contexts:
            self._contexts.move_to_end(context_bytes)
            return self._contexts[context_bytes]

        context = loader(context_bytes)

        self._contexts[context_bytes] = context
        if len(self._contexts) > PUBLIC_CONTEXT_CACHE_SIZE:
            self._contexts.popitem(last=False)

        return context

    @abstractmethod
    def load_profile(self, context_bytes, ciphertext_bytes):
        """Deserializes client data and loads into an object"""
        raise NotImplementedError()

    @abstractmethod
    def score(self, encrypted_profile, weights):
        """Scores the encrypted profile with the plaintext weights and serializes them"""
        raise NotImplementedError()