"""secretscan: find leaked secrets in files, staged changes and git history."""

from .models import Finding, Severity
from .scanner import Scanner, ScanOptions

__all__ = ["Finding", "Scanner", "ScanOptions", "Severity"]
__version__ = "0.1.0"
