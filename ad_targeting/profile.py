"""
A user's interest profile.

A user is just a list of interests, like ["sports", "music"]. The profile is a
vector with one entry per category: 1 if the user has that interest, 0 if not,
then scaled to length 1.

Because ads are also length 1, the server's dot product is the cosine
similarity a number between 0 and 1. Smaller number = CKKS is more precise

The profile is built on the user's device. Only the encrypted profile is sent
to the server.
"""

import numpy as np
from .settings import CATEGORIES

def make_unit_length(vector):
    length = np.linalg.norm(vector)
    if length == 0:
        return vector
    return vector / length


def build_profile(interests):
    """Turn a list of interests into a profile vector."""
    profile = np.zeros(len(CATEGORIES))
    for interest in interests:
        profile[CATEGORIES.index(interest)] = 1.0
    return make_unit_length(profile)
