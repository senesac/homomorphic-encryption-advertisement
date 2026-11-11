import numpy as np

# Score positions follow ad_targeting.settings.CATEGORIES.
# Weights range from 0 (unrelated) to 1 (primary interest).
ads = [
    {"name": "airline", "scores": np.array([0, 0, 1, 0.8, 0.1, 0.2, 0, 0, 0.2, 0.4, 0.1, 0.1, 0.2, 0, 0, 0, 0, 0, 0.2, 0.8])},
    {"name": "football", "scores": np.array([1, 0, 0.1, 0.8, 0.1, 0.2, 0, 0, 0.2, 0.4, 0.1, 0.3, 0.2, 0, 0.2, 0, 0, 0, 0.2, 0.8])},
    {"name": "smartphone", "scores": np.array([0, 1, 0, 0, 0, 0, 0.4, 0.3, 0.3, 0, 0, 0, 0, 0, 0, 0.2, 0, 0, 0.5, 0.3])},
    {"name": "meal_delivery", "scores": np.array([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0.3, 0.5, 0, 0, 0, 0, 0.3, 0, 0.2, 0.6])},
    {"name": "clothing_store", "scores": np.array([0, 0, 0, 0, 1, 0, 0, 0, 0, 0.2, 0, 0, 0.5, 0, 0, 0, 0, 0, 0.8, 0.6])},
    {"name": "budgeting_app", "scores": np.array([0, 0.4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0.3, 0.6, 0, 0, 0.2, 0.3])},
    {"name": "gaming_console", "scores": np.array([0, 0.7, 0, 0, 0, 0, 1, 0, 0.3, 0.8, 0, 0, 0, 0, 0, 0, 0, 0, 0.4, 0.2])},
    {"name": "music_streaming", "scores": np.array([0, 0.3, 0, 0, 0, 0, 0, 1, 0, 0.7, 0.2, 0, 0, 0, 0, 0, 0, 0, 0, 0.5])},
    {"name": "cinema_tickets", "scores": np.array([0, 0, 0, 0.2, 0, 0, 0, 0.2, 1, 0.8, 0, 0, 0, 0, 0, 0, 0, 0, 0.2, 0.4])},
    {"name": "theme_park", "scores": np.array([0, 0, 0.5, 0.3, 0, 0, 0, 0, 0.3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.6])},
    {"name": "gym_membership", "scores": np.array([0.7, 0, 0, 0.2, 0, 0, 0, 0, 0, 0, 1, 0.8, 0, 0, 0, 0, 0, 0, 0, 0.6])},
    {"name": "wellness_app", "scores": np.array([0, 0.3, 0, 0.3, 0, 0, 0, 0, 0, 0, 0.6, 1, 0, 0, 0.2, 0, 0, 0, 0, 0.7])},
    {"name": "skincare", "scores": np.array([0, 0, 0, 0, 0.4, 0, 0, 0, 0, 0, 0, 0.3, 1, 0, 0, 0, 0, 0, 0.6, 0.5])},
    {"name": "electric_car", "scores": np.array([0, 0.6, 0.4, 0, 0, 0.2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0.2, 0.5])},
    {"name": "online_courses", "scores": np.array([0, 0.5, 0, 0, 0, 0.2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0.6, 0, 0, 0, 0.2])},
    {"name": "business_software", "scores": np.array([0, 0.7, 0, 0, 0, 0.5, 0, 0, 0, 0, 0, 0, 0, 0, 0.3, 1, 0, 0, 0, 0])},
    {"name": "furniture_store", "scores": np.array([0, 0, 0, 0, 0.2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0.7, 0.7])},
    {"name": "pet_supplies", "scores": np.array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.2, 0, 0, 0, 0, 0.4, 1, 0.6, 0.5])},
    {"name": "online_marketplace", "scores": np.array([0, 0.3, 0, 0, 0.4, 0, 0, 0, 0, 0, 0, 0, 0.3, 0, 0, 0, 0.4, 0.2, 1, 0.5])},
    {"name": "lifestyle_magazine", "scores": np.array([0, 0, 0.3, 0.4, 0.5, 0, 0, 0, 0, 0.3, 0.3, 0.3, 0.4, 0, 0, 0, 0.5, 0, 0.3, 1])},
]
