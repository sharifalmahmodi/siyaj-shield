"""Siyaj (سياج) — Arab brand-impersonation shield.

TAQLID algorithm and platform by Sharif Ahmed Mohammed Musaed
AL-MAHMODI, AI-assisted implementation (disclosed in README).
"""
from .brands import BRANDS
from .engine import Engine
from .taqlid import score_host, score_url, skeleton

__version__ = "0.5.0"
__all__ = ["BRANDS", "Engine", "score_host", "score_url", "skeleton", "__version__"]
