"""Tests for vulnerability checker."""

import pytest
from hsbom.models import Advisory, AffectedPackage, VersionRange, Dependency
from hsbom.checker import VulnerabilityChecker
from hsbom.database import SBOMDatabase


def test_vulnerability_checker_exact_match():
    """Test checking exact version match."""
    # Create mock database
    db = SBOMDatabase()
    
    advisory = Advisory(
        id="HSEC-2023-0001",
        affected=[
            AffectedPackage(
                package="vulnerable-pkg",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                versions=[
                    VersionRange(introduced="1.0.0", fixed="1.2.0")
                ]
            )
        ]
    )
    
    db.add_advisory(advisory)
    
    checker = VulnerabilityChecker(db)
    
    # Vulnerable version
    deps = [Dependency(name="vulnerable-pkg", version="1.1.0")]
    matches = checker.check_dependencies(deps)
    assert len(matches) == 1
    assert matches[0].advisory.id == "HSEC-2023-0001"
    
    # Fixed version
    deps = [Dependency(name="vulnerable-pkg", version="1.2.0")]
    matches = checker.check_dependencies(deps)
    assert len(matches) == 0
    
    # Not introduced yet
    deps = [Dependency(name="vulnerable-pkg", version="0.9.0")]
    matches = checker.check_dependencies(deps)
    assert len(matches) == 0


def test_vulnerability_checker_no_version():
    """Test checking dependency without version info."""
    db = SBOMDatabase()
    
    advisory = Advisory(
        id="HSEC-2023-0002",
        affected=[
            AffectedPackage(
                package="some-pkg",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                versions=[
                    VersionRange(introduced="1.0.0")
                ]
            )
        ]
    )
    
    db.add_advisory(advisory)
    
    checker = VulnerabilityChecker(db)
    
    # No version specified - should be flagged as potentially vulnerable
    deps = [Dependency(name="some-pkg")]
    matches = checker.check_dependencies(deps)
    assert len(matches) == 1
