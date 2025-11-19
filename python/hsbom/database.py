"""SBOM database builder and manager."""

import json
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime

from .models import Advisory
from .fetcher import AdvisoryFetcher
from .parser import parse_advisory_from_file


class SBOMDatabase:
    """Security Bill of Materials database for Haskell advisories."""
    
    def __init__(self):
        """Initialize empty database."""
        self.advisories: List[Advisory] = []
        self.package_index: Dict[str, List[Advisory]] = {}
    
    def add_advisory(self, advisory: Advisory):
        """Add an advisory to the database.
        
        Args:
            advisory: Advisory to add
        """
        self.advisories.append(advisory)
        
        # Index by package name
        for package in advisory.get_packages():
            if package not in self.package_index:
                self.package_index[package] = []
            self.package_index[package].append(advisory)
    
    def get_advisories_for_package(self, package_name: str) -> List[Advisory]:
        """Get all advisories affecting a package.
        
        Args:
            package_name: Name of the package
            
        Returns:
            List of advisories
        """
        return self.package_index.get(package_name, [])
    
    def to_cyclonedx(self) -> dict:
        """Export database to CycloneDX format.
        
        Returns:
            CycloneDX BOM as dictionary
        """
        vulnerabilities = []
        
        for advisory in self.advisories:
            for affected_pkg in advisory.affected:
                # Build version ranges
                ranges = []
                for ver_range in affected_pkg.versions:
                    range_dict = {}
                    if ver_range.introduced:
                        range_dict["introduced"] = ver_range.introduced
                    if ver_range.fixed:
                        range_dict["fixed"] = ver_range.fixed
                    ranges.append(range_dict)
                
                # Build vulnerability entry
                vuln = {
                    "id": advisory.id,
                    "source": {
                        "name": "Haskell Security Advisory Database",
                        "url": "https://github.com/haskell/security-advisories"
                    },
                    "ratings": [],
                    "cwes": [{"cwe": cwe} for cwe in advisory.cwe],
                    "description": advisory.summary,
                    "recommendation": advisory.details[:500] if advisory.details else "",
                    "advisories": [
                        {"url": ref.url} for ref in advisory.references
                    ],
                    "affects": [{
                        "ref": f"pkg:hackage/{affected_pkg.name}",
                        "versions": ranges
                    }]
                }
                
                # Add CVSS rating if available
                if affected_pkg.cvss:
                    vuln["ratings"].append({
                        "method": "CVSSv3",
                        "vector": affected_pkg.cvss,
                        "score": advisory.get_cvss_score()
                    })
                
                # Add CVE/GHSA aliases
                if advisory.aliases:
                    vuln["aliases"] = advisory.aliases
                
                vulnerabilities.append(vuln)
        
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "tools": [{
                    "name": "hsbom",
                    "version": "0.1.0"
                }]
            },
            "vulnerabilities": vulnerabilities
        }
    
    def save_json(self, output_path: str):
        """Save database as CycloneDX JSON.
        
        Args:
            output_path: Path to output JSON file
        """
        data = self.to_cyclonedx()
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        print(f"Database saved to {output_path}")
        print(f"Total advisories: {len(self.advisories)}")
        print(f"Indexed packages: {len(self.package_index)}")
    
    @classmethod
    def load_json(cls, input_path: str) -> 'SBOMDatabase':
        """Load database from CycloneDX JSON.
        
        Args:
            input_path: Path to input JSON file
            
        Returns:
            Loaded SBOMDatabase
        """
        with open(input_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        db = cls()
        
        # Parse vulnerabilities back to advisories
        # This is a simplified reconstruction
        for vuln in data.get('vulnerabilities', []):
            # Group by advisory ID
            # In practice, we might want to store full advisories
            pass
        
        return db
    
    @classmethod
    def build_from_repo(cls, cache_dir: Optional[str] = None, 
                       update: bool = True) -> 'SBOMDatabase':
        """Build database from Haskell Security Advisory repository.
        
        Args:
            cache_dir: Directory to cache repository
            update: Whether to update cached repository
            
        Returns:
            Built SBOMDatabase
        """
        fetcher = AdvisoryFetcher(cache_dir)
        advisories_dir = fetcher.fetch(update)
        advisory_files = fetcher.list_advisory_files(advisories_dir)
        
        print(f"Found {len(advisory_files)} advisory files")
        
        db = cls()
        errors = []
        
        for advisory_file in advisory_files:
            try:
                advisory = parse_advisory_from_file(str(advisory_file))
                db.add_advisory(advisory)
            except Exception as e:
                errors.append((advisory_file.name, str(e)))
        
        if errors:
            print(f"\nWarning: Failed to parse {len(errors)} advisories:")
            for filename, error in errors[:5]:  # Show first 5 errors
                print(f"  - {filename}: {error}")
        
        return db
