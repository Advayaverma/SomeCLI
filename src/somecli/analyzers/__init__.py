"""Analyzers package for someCLI."""

from somecli.analyzers.hygiene import analyze_hygiene
from somecli.analyzers.iac import analyze_iac
from somecli.analyzers.sast import analyze_sast
from somecli.analyzers.sca import analyze_sca
from somecli.analyzers.secrets import analyze_secrets
from somecli.analyzers.structure import analyze_structure

__all__ = [
    "analyze_hygiene",
    "analyze_iac",
    "analyze_sast",
    "analyze_sca",
    "analyze_secrets",
    "analyze_structure",
]
