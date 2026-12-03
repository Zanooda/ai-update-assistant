"""Hybrid CVE scanner package (OSV.dev + optional Trivy)."""

from app.scanners.base import NormalizedVulnerability, normalize_severity, score_to_severity
from app.scanners.orchestrator import HybridScanOrchestrator, deduplicate_findings
from app.scanners.osv import OSVScanner
from app.scanners.trivy import TrivyScanner, detect_trivy, parse_trivy_json

__all__ = [
    "HybridScanOrchestrator",
    "NormalizedVulnerability",
    "OSVScanner",
    "TrivyScanner",
    "deduplicate_findings",
    "detect_trivy",
    "normalize_severity",
    "parse_trivy_json",
    "score_to_severity",
]
