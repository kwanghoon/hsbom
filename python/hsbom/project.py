"""Parser for Haskell project files (Cabal, Stack)."""

import re
from pathlib import Path
from typing import List, Set

from .models import Dependency


class CabalParser:
    """Parser for Cabal project files."""
    
    @staticmethod
    def parse_file(file_path: str) -> List[Dependency]:
        """Parse dependencies from a .cabal file.
        
        Args:
            file_path: Path to .cabal file
            
        Returns:
            List of dependencies
        """
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        return CabalParser.parse_content(content)
    
    @staticmethod
    def parse_content(content: str) -> List[Dependency]:
        """Parse dependencies from cabal file content.
        
        Args:
            content: Content of .cabal file
            
        Returns:
            List of dependencies
        """
        dependencies: Set[Dependency] = set()
        
        # Find build-depends sections
        # Pattern: build-depends: base >=4.14 && <5, text, containers >= 0.6
        in_build_depends = False
        current_deps = []
        
        for line in content.split('\n'):
            line = line.strip()
            
            # Start of build-depends
            if line.startswith('build-depends:'):
                in_build_depends = True
                deps_line = line[len('build-depends:'):].strip()
                if deps_line:
                    current_deps.append(deps_line)
            elif in_build_depends:
                # Continue if line is indented or comma-separated
                if line and (line[0].isspace() or ',' in line):
                    current_deps.append(line)
                else:
                    # Process accumulated dependencies
                    CabalParser._parse_dependency_line(' '.join(current_deps), dependencies)
                    current_deps = []
                    in_build_depends = False
        
        # Process remaining
        if current_deps:
            CabalParser._parse_dependency_line(' '.join(current_deps), dependencies)
        
        return list(dependencies)
    
    @staticmethod
    def _parse_dependency_line(line: str, dependencies: Set[Dependency]):
        """Parse a line containing dependency declarations.
        
        Args:
            line: Line with dependencies (comma-separated)
            dependencies: Set to add parsed dependencies to
        """
        # Split by comma
        for dep_spec in line.split(','):
            dep_spec = dep_spec.strip()
            if not dep_spec:
                continue
            
            # Parse: package-name >=1.0 && <2.0
            # Or: package-name ^>=1.2.3
            match = re.match(r'^([a-zA-Z0-9\-]+)\s*(.*)?$', dep_spec)
            if match:
                name = match.group(1)
                constraint = match.group(2).strip() if match.group(2) else None
                
                # Skip base libraries that are not in Hackage
                if name in ['base', 'ghc-prim', 'integer-gmp', 'template-haskell']:
                    continue
                
                dependencies.add(Dependency(
                    name=name,
                    version_constraint=constraint if constraint else None
                ))


class StackParser:
    """Parser for Stack project files."""
    
    @staticmethod
    def parse_file(file_path: str) -> List[Dependency]:
        """Parse dependencies from stack.yaml and associated cabal files.
        
        Args:
            file_path: Path to stack.yaml file
            
        Returns:
            List of dependencies
        """
        # Stack.yaml typically references cabal files
        # For simplicity, we'll parse extra-deps and then look for .cabal files
        
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        dependencies: Set[Dependency] = set()
        
        # Parse extra-deps
        # Format:
        # extra-deps:
        # - acme-missiles-0.3
        # - package-1.2.3.4
        
        in_extra_deps = False
        for line in content.split('\n'):
            line = line.strip()
            
            if line.startswith('extra-deps:'):
                in_extra_deps = True
                continue
            
            if in_extra_deps:
                if line.startswith('-'):
                    # Parse package-version
                    dep_str = line[1:].strip()
                    match = re.match(r'^([a-zA-Z0-9\-]+)-([0-9\.]+)$', dep_str)
                    if match:
                        name = match.group(1)
                        version = match.group(2)
                        dependencies.add(Dependency(name=name, version=version))
                elif line and not line.startswith(' '):
                    in_extra_deps = False
        
        # Also parse cabal files in the same directory
        stack_path = Path(file_path)
        project_dir = stack_path.parent
        
        for cabal_file in project_dir.glob('*.cabal'):
            cabal_deps = CabalParser.parse_file(str(cabal_file))
            dependencies.update(cabal_deps)
        
        return list(dependencies)


def parse_project(path: str) -> List[Dependency]:
    """Auto-detect and parse Haskell project.
    
    Args:
        path: Path to .cabal file, stack.yaml, or project directory
        
    Returns:
        List of dependencies
    """
    path_obj = Path(path)
    
    if path_obj.is_file():
        if path_obj.suffix == '.cabal':
            return CabalParser.parse_file(str(path_obj))
        elif path_obj.name == 'stack.yaml':
            return StackParser.parse_file(str(path_obj))
        else:
            raise ValueError(f"Unknown project file type: {path_obj.name}")
    
    elif path_obj.is_dir():
        # Look for stack.yaml first, then .cabal
        stack_file = path_obj / 'stack.yaml'
        if stack_file.exists():
            return StackParser.parse_file(str(stack_file))
        
        cabal_files = list(path_obj.glob('*.cabal'))
        if cabal_files:
            return CabalParser.parse_file(str(cabal_files[0]))
        
        raise ValueError(f"No Cabal or Stack project found in {path_obj}")
    
    else:
        raise ValueError(f"Path does not exist: {path}")
