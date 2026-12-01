"""Shared package for the security_tools collection.

Defensive security automation utilities built on the Python standard
library only. Every tool is importable as ``security_tools.<module>``
and runnable as ``python -m security_tools.<module>``.
"""

__version__ = "1.0.0"
__all__ = [
    "file_hash",
    "ioc_extractor",
    "log_analyzer",
    "ip_reputation",
    "report_generator",
    "file_integrity",
]
