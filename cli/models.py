from dataclasses import dataclass, field, asdict
from datetime import datetime


@dataclass
class Vulnerability:
    cve_id: str
    severity: str
    package_name: str
    installed_version: str
    fixed_version: str
    description: str = ""
    url: str = ""


@dataclass
class ScanReport:
    target_path: str
    component_count: int = 0
    vulnerabilities: list = field(default_factory=list)
    summary: dict = field(default_factory=lambda: {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0
    })
    scanned_at: str = ""
    error: str | None = None

    def to_dict(self):
        return asdict(self)
