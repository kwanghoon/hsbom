"""Vulnerability checker and matcher."""

from typing import List, Dict, Optional
from packaging import version as pkg_version
from packaging.specifiers import SpecifierSet, InvalidSpecifier

from .models import Advisory, Dependency, VersionRange, AffectedPackage


class VulnerabilityMatch:
    """Represents a match between a dependency and a vulnerability."""
    
    def __init__(self, dependency: Dependency, advisory: Advisory, 
                 affected_package: AffectedPackage):
        self.dependency = dependency
        self.advisory = advisory
        self.affected_package = affected_package
    
    def __repr__(self):
        return f"VulnerabilityMatch({self.dependency.name}, {self.advisory.id})"


class VulnerabilityChecker:
    """Checks dependencies against vulnerability database."""
    
    def __init__(self, database):
        """Initialize checker with a database.
        
        Args:
            database: SBOMDatabase instance
        """
        self.database = database
    
    def check_dependencies(self, dependencies: List[Dependency]) -> List[VulnerabilityMatch]:
        """Check list of dependencies for vulnerabilities.
        
        Args:
            dependencies: List of dependencies to check
            
        Returns:
            List of vulnerability matches (deduplicated by advisory ID per dependency)
        """
        matches = []
        seen = set()  # Track (dep_name, advisory_id) to avoid duplicates
        
        for dep in dependencies:
            advisories = self.database.get_advisories_for_package(dep.name)
            
            for advisory in advisories:
                # Skip if we've already matched this advisory for this dependency
                key = (dep.name, advisory.id)
                if key in seen:
                    continue
                
                # Check each affected package entry
                for affected_pkg in advisory.affected:
                    if affected_pkg.name == dep.name:
                        if self._is_vulnerable(dep, affected_pkg):
                            matches.append(VulnerabilityMatch(dep, advisory, affected_pkg))
                            seen.add(key)
                            break  # Only add one match per advisory
        
        return matches
    
    def _is_vulnerable(self, dependency: Dependency, 
                      affected_package: AffectedPackage) -> bool:
        """Check if a dependency is vulnerable based on affected package info.
        
        Args:
            dependency: Dependency to check
            affected_package: Affected package information
            
        Returns:
            True if vulnerable, False otherwise
        """
        # If no version specified, assume potentially vulnerable
        if not dependency.version and not dependency.version_constraint:
            return True
        
        # Check against version ranges
        for ver_range in affected_package.versions:
            if self._version_in_range(dependency, ver_range):
                return True
        
        return False
    
    def _version_in_range(self, dependency: Dependency, 
                         ver_range: VersionRange) -> bool:
        """Check if dependency version is in the vulnerable range.
        
        Args:
            dependency: Dependency with version info
            ver_range: Version range to check against
            
        Returns:
            True if in range, False otherwise
        """
        # If we have an exact version
        if dependency.version:
            try:
                dep_ver = pkg_version.parse(dependency.version)
                
                if ver_range.introduced:
                    intro_ver = pkg_version.parse(ver_range.introduced)
                    if dep_ver < intro_ver:
                        return False
                
                if ver_range.fixed:
                    fixed_ver = pkg_version.parse(ver_range.fixed)
                    if dep_ver >= fixed_ver:
                        return False
                
                return True
            except Exception:
                # If version parsing fails, assume vulnerable
                return True
        
        # If we have a version constraint, check overlap with vulnerable range
        if dependency.version_constraint:
            # This is complex - for now, assume potentially vulnerable
            # A full implementation would parse Cabal version constraints
            return True
        
        return True


def generate_report(matches: List[VulnerabilityMatch], 
                   output_format: str = 'text') -> str:
    """Generate a vulnerability report.
    
    Args:
        matches: List of vulnerability matches
        output_format: 'text' or 'json'
        
    Returns:
        Report as string
    """
    if output_format == 'json':
        return _generate_json_report(matches)
    else:
        return _generate_text_report(matches)


def _generate_text_report(matches: List[VulnerabilityMatch]) -> str:
    """Generate text format report."""
    if not matches:
        return "✓ No vulnerabilities found!\n"
    
    lines = []
    lines.append("=" * 70)
    lines.append(f"VULNERABILITY REPORT - Found {len(matches)} issue(s)")
    lines.append("=" * 70)
    lines.append("")
    
    # Group by package
    by_package: Dict[str, List[VulnerabilityMatch]] = {}
    for match in matches:
        pkg_name = match.dependency.name
        if pkg_name not in by_package:
            by_package[pkg_name] = []
        by_package[pkg_name].append(match)
    
    for pkg_name, pkg_matches in sorted(by_package.items()):
        lines.append(f"Package: {pkg_name}")
        
        for match in pkg_matches:
            lines.append(f"  ⚠️  {match.advisory.id}")
            
            # Show version info
            if match.dependency.version:
                lines.append(f"      Installed version: {match.dependency.version}")
            elif match.dependency.version_constraint:
                lines.append(f"      Version constraint: {match.dependency.version_constraint}")
            
            # Show vulnerable ranges
            for ver_range in match.affected_package.versions:
                lines.append(f"      Vulnerable range: {ver_range}")
            
            # Show CVSS score
            score = match.advisory.get_cvss_score()
            if score:
                severity = "CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM"
                lines.append(f"      Severity: {severity} (CVSS: {score})")
            
            # Show CVE/aliases
            if match.advisory.aliases:
                lines.append(f"      Aliases: {', '.join(match.advisory.aliases)}")
            
            # Show summary
            if match.advisory.summary:
                summary = match.advisory.summary[:100]
                lines.append(f"      Summary: {summary}...")
            
            # Show references
            if match.advisory.references:
                lines.append(f"      References:")
                for ref in match.advisory.references[:3]:
                    lines.append(f"        - {ref.url}")
            
            lines.append("")
    
    lines.append("=" * 70)
    return "\n".join(lines)


def _generate_json_report(matches: List[VulnerabilityMatch]) -> str:
    """Generate JSON format report."""
    import json
    
    report = {
        "summary": {
            "total_vulnerabilities": len(matches),
            "affected_packages": len(set(m.dependency.name for m in matches))
        },
        "vulnerabilities": []
    }
    
    for match in matches:
        vuln = {
            "package": match.dependency.name,
            "advisory_id": match.advisory.id,
            "installed_version": match.dependency.version,
            "version_constraint": match.dependency.version_constraint,
            "vulnerable_ranges": [
                {
                    "introduced": vr.introduced,
                    "fixed": vr.fixed
                }
                for vr in match.affected_package.versions
            ],
            "cvss_score": match.advisory.get_cvss_score(),
            "cvss_vector": match.affected_package.cvss,
            "aliases": match.advisory.aliases,
            "summary": match.advisory.summary,
            "references": [{"type": r.type, "url": r.url} for r in match.advisory.references]
        }
        report["vulnerabilities"].append(vuln)
    
    return json.dumps(report, indent=2)
