"""
Fake users for testing and demos.
"""

import random
from .settings import CATEGORIES

def random_interests(random_source):
    """A user with 1 to 5 random interests."""
    how_many = random_source.randint(1, 5)
    return random_source.sample(CATEGORIES, how_many)

def new_random_source(seed=0):
    return random.Random(seed)
