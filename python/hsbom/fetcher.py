"""Fetcher for downloading Haskell Security Advisories."""

import os
import tempfile
import shutil
from pathlib import Path
from typing import List, Optional
from git import Repo


ADVISORY_REPO_URL = "https://github.com/haskell/security-advisories.git"


class AdvisoryFetcher:
    """Fetches security advisories from the Haskell Security Advisory Database."""
    
    def __init__(self, cache_dir: Optional[str] = None):
        """Initialize the fetcher.
        
        Args:
            cache_dir: Directory to cache the cloned repository.
                      If None, uses a temporary directory.
        """
        if cache_dir:
            self.cache_dir = Path(cache_dir)
        else:
            self.cache_dir = Path(tempfile.gettempdir()) / "hsbom-advisories"
        
        self.repo_path = self.cache_dir / "security-advisories"
    
    def fetch(self, update: bool = True) -> Path:
        """Fetch or update the advisory repository.
        
        Args:
            update: If True, pull latest changes if repo already exists
            
        Returns:
            Path to the advisories directory
        """
        if self.repo_path.exists():
            if update:
                print(f"Updating advisory repository at {self.repo_path}...")
                repo = Repo(self.repo_path)
                repo.remotes.origin.pull()
            else:
                print(f"Using cached repository at {self.repo_path}")
        else:
            print(f"Cloning advisory repository to {self.repo_path}...")
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            Repo.clone_from(ADVISORY_REPO_URL, self.repo_path)
        
        return self.repo_path / "advisories"
    
    def list_advisory_files(self, advisories_dir: Optional[Path] = None) -> List[Path]:
        """List all advisory markdown files.
        
        Args:
            advisories_dir: Directory containing advisories. If None, uses fetched repo.
            
        Returns:
            List of paths to advisory files
        """
        if advisories_dir is None:
            advisories_dir = self.fetch(update=False)
        
        if not advisories_dir.exists():
            print(f"Warning: Advisories directory does not exist: {advisories_dir}")
            return []
        
        advisory_files = []
        
        # Recursively search for HSEC-*.md files
        for advisory_file in advisories_dir.rglob("HSEC-*.md"):
            if advisory_file.is_file():
                # Verify the file is readable and not empty
                try:
                    if advisory_file.stat().st_size > 0:
                        advisory_files.append(advisory_file)
                except (OSError, IOError):
                    # Skip files that can't be accessed
                    continue
        
        return sorted(advisory_files)
    
    def cleanup(self):
        """Remove cached repository."""
        if self.repo_path.exists():
            shutil.rmtree(self.repo_path)
