"""Hackage and Stackage package downloader."""

import tempfile
import requests
from pathlib import Path
from typing import Optional, List
import tarfile
import io

from .models import Dependency


HACKAGE_API_URL = "https://hackage.haskell.org"
STACKAGE_API_URL = "https://www.stackage.org"


class PackageDownloader:
    """Download packages from Hackage or Stackage."""
    
    def __init__(self, cache_dir: Optional[str] = None):
        """Initialize downloader.
        
        Args:
            cache_dir: Directory to cache downloaded packages
        """
        if cache_dir:
            self.cache_dir = Path(cache_dir)
        else:
            self.cache_dir = Path(tempfile.gettempdir()) / "hsbom-packages"
        
        self.cache_dir.mkdir(parents=True, exist_ok=True)
    
    def download_hackage_package(self, package_name: str, version: Optional[str] = None) -> Path:
        """Download a package from Hackage.
        
        Args:
            package_name: Name of the package
            version: Version to download (if None, downloads latest)
            
        Returns:
            Path to the downloaded .cabal file
        """
        # Get package info
        if version is None:
            version = self._get_latest_hackage_version(package_name)
        
        print(f"Downloading {package_name}-{version} from Hackage...")
        
        # Check cache first
        cache_path = self.cache_dir / "hackage" / package_name / version
        cabal_file = cache_path / f"{package_name}.cabal"
        
        if cabal_file.exists():
            print(f"Using cached version: {cabal_file}")
            return cabal_file
        
        # Download tarball
        url = f"{HACKAGE_API_URL}/package/{package_name}-{version}/{package_name}-{version}.tar.gz"
        response = requests.get(url)
        
        if response.status_code != 200:
            raise ValueError(f"Failed to download package from Hackage: {url}")
        
        # Extract .cabal file from tarball
        cache_path.mkdir(parents=True, exist_ok=True)
        
        with tarfile.open(fileobj=io.BytesIO(response.content), mode='r:gz') as tar:
            # Find the .cabal file
            for member in tar.getmembers():
                if member.name.endswith('.cabal'):
                    # Extract to cache
                    tar.extract(member, path=cache_path)
                    
                    # Move to expected location
                    extracted_path = cache_path / member.name
                    extracted_path.rename(cabal_file)
                    break
        
        if not cabal_file.exists():
            raise ValueError(f"No .cabal file found in package tarball")
        
        print(f"Downloaded to: {cabal_file}")
        return cabal_file
    
    def get_stackage_resolver_packages(self, resolver: str = "lts") -> List[Dependency]:
        """Get list of packages in a Stackage resolver.
        
        Args:
            resolver: Stackage resolver (e.g., "lts", "lts-22.0", "nightly")
            
        Returns:
            List of dependencies with versions from the resolver
        """
        print(f"Fetching packages from Stackage resolver: {resolver}...")
        
        # Get resolver snapshot
        if resolver == "lts":
            # Get latest LTS
            url = f"{STACKAGE_API_URL}/lts"
        elif resolver == "nightly":
            url = f"{STACKAGE_API_URL}/nightly"
        else:
            url = f"{STACKAGE_API_URL}/{resolver}"
        
        # Fetch the resolver page to get package list
        response = requests.get(url)
        
        if response.status_code != 200:
            raise ValueError(f"Failed to fetch Stackage resolver: {resolver}")
        
        # Parse package list from JSON API
        api_url = f"{STACKAGE_API_URL}/{resolver}/packages.json"
        response = requests.get(api_url)
        
        if response.status_code != 200:
            # Fallback: try to get from docs API
            api_url = f"https://www.stackage.org/{resolver}/docs"
            response = requests.get(api_url)
            
            if response.status_code != 200:
                raise ValueError(f"Failed to fetch package list from Stackage")
        
        # For now, return empty list - full implementation would parse the JSON
        # This would require understanding Stackage's API format
        print(f"Warning: Stackage resolver parsing not fully implemented")
        return []
    
    def download_stackage_package(self, package_name: str, resolver: str = "lts") -> Path:
        """Download a package from Stackage resolver.
        
        Args:
            package_name: Name of the package
            resolver: Stackage resolver to use
            
        Returns:
            Path to the downloaded .cabal file
        """
        # Get version from resolver
        packages = self.get_stackage_resolver_packages(resolver)
        
        # Find the package version
        version = None
        for pkg in packages:
            if pkg.name == package_name and pkg.version:
                version = pkg.version
                break
        
        if version is None:
            print(f"Package {package_name} not found in resolver {resolver}, downloading latest from Hackage...")
            return self.download_hackage_package(package_name)
        
        # Download from Hackage with the specific version
        return self.download_hackage_package(package_name, version)
    
    def _get_latest_hackage_version(self, package_name: str) -> str:
        """Get the latest version of a package from Hackage.
        
        Args:
            package_name: Name of the package
            
        Returns:
            Version string
        """
        url = f"{HACKAGE_API_URL}/package/{package_name}/preferred"
        response = requests.get(url)
        
        if response.status_code == 200:
            # Parse preferred version from response
            # Format: "preferred-versions: package-name==VERSION"
            content = response.text
            if "preferred-versions:" in content:
                for line in content.split('\n'):
                    if package_name in line and '==' in line:
                        version = line.split('==')[1].strip()
                        return version
        
        # Fallback: try to get from package page
        url = f"{HACKAGE_API_URL}/package/{package_name}"
        response = requests.get(url)
        
        if response.status_code != 200:
            raise ValueError(f"Package {package_name} not found on Hackage")
        
        # Simple parsing - look for version in URL or content
        # In production, would use proper HTML parsing
        import re
        versions = re.findall(rf'{package_name}-(\d+\.\d+\.\d+(?:\.\d+)?)', response.text)
        
        if not versions:
            raise ValueError(f"Could not determine latest version for {package_name}")
        
        # Return the first (usually latest) version found
        return versions[0]
