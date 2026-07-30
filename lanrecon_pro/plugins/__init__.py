"""Built-in LANRecon Pro scanner plugins.

Plugins are intentionally defensive: they identify exposed services and risk indicators,
but they do not exploit, brute force, or bypass authentication.
"""

from .registry import builtin_plugins

__all__ = ["builtin_plugins"]
