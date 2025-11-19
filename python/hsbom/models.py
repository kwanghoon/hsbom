"""Data models for security advisories and vulnerabilities."""

from dataclasses import dataclass, field
from typing import List, Optional, Dict
from datetime import datetime


@dataclass
class VersionRange:
    """Represents a version range for vulnerability."""
    introduced: Optional[str] = None
    fixed: Optional[str] = None
    
    def __repr__(self):
        if self.introduced and self.fixed:
            return f">= {self.introduced} && < {self.fixed}"
        elif self.introduced:
            return f">= {self.introduced}"
        elif self.fixed:
            return f"< {self.fixed}"
        return "all versions"


@dataclass
class Reference:
    """Reference to external resources."""
    type: str  # REPORT, FIX, ADVISORY, etc.
    url: str


@dataclass
class AffectedPackage:
    """Information about an affected package."""
    package: Optional[str] = None
    ghc_component: Optional[str] = None
    cvss: str = ""
    arch: List[str] = field(default_factory=list)
    os: List[str] = field(default_factory=list)
    declarations: Dict[str, str] = field(default_factory=dict)
    versions: List[VersionRange] = field(default_factory=list)
    
    @property
    def name(self) -> str:
        """Get the package or component name."""
        if self.package:
            return self.package
        elif self.ghc_component:
            return f"ghc:{self.ghc_component}"
        return "unknown"


@dataclass
class Advisory:
    """Security advisory information."""
    id: str
    date: Optional[datetime] = None
    cwe: List[int] = field(default_factory=list)
    capec: List[int] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    aliases: List[str] = field(default_factory=list)
    related: List[str] = field(default_factory=list)
    affected: List[AffectedPackage] = field(default_factory=list)
    references: List[Reference] = field(default_factory=list)
    summary: str = ""
    details: str = ""
    
    def get_packages(self) -> List[str]:
        """Get list of affected package names."""
        return [pkg.name for pkg in self.affected]
    
    def get_cvss_score(self) -> Optional[float]:
        """Extract CVSS base score from first affected package."""
        if not self.affected or not self.affected[0].cvss:
            return None
        # Parse CVSS string like "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        # This is simplified - full CVSS parsing would be more complex
        cvss = self.affected[0].cvss
        if "CVSS:3" in cvss:
            # High severity metrics typically mean 7.0+
            if cvss.count(":H") >= 2:
                return 9.0
            elif cvss.count(":H") >= 1:
                return 7.0
            else:
                return 5.0
        return None


@dataclass
class Dependency:
    """Project dependency information."""
    name: str
    version: Optional[str] = None
    version_constraint: Optional[str] = None
    
    def __hash__(self):
        return hash(self.name)
