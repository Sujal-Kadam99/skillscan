"""skillscan — static risk scanner for AI agent skill bundles.

Zero runtime dependencies. Python 3.9+.
"""

from .rules import RULES, Category, Rule, Severity, get_rule, load_rules_file
from .scanner import Bundle, Finding, ScanResult, scan_paths

__version__ = "0.1.0"

__all__ = [
    "RULES",
    "Category",
    "Rule",
    "Severity",
    "get_rule",
    "load_rules_file",
    "Bundle",
    "Finding",
    "ScanResult",
    "scan_paths",
    "__version__",
]
