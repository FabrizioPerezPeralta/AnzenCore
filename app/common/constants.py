"""Shared configuration constants across the application."""
import os

DEFAULT_ANZEN_EXTERNAL_URL = os.getenv(
    "ANZEN_EXTERNAL_URL", "https://anestatico.onrender.com/api/analysis/external/github"
)
