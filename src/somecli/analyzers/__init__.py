"""Analyzers package for someCLI."""

from somecli.analyzers.hygiene import analyze_hygiene
from somecli.analyzers.structure import analyze_structure

__all__ = ["analyze_hygiene", "analyze_structure"]
