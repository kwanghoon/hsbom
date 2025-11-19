"""Parser for Haskell Security Advisory files."""

import re
import sys
from typing import Optional
from datetime import datetime

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from .models import Advisory, AffectedPackage, VersionRange, Reference


def parse_advisory_file(content: str) -> Advisory:
    """Parse a security advisory markdown file with TOML front matter.
    
    Args:
        content: Full content of the advisory file
        
    Returns:
        Parsed Advisory object
    """
    # Split TOML front matter and markdown content
    # Format: ```toml\n...\n```\n\nMarkdown content
    toml_match = re.search(r'```toml\s*\n(.*?)\n```', content, re.DOTALL)
    
    if not toml_match:
        # Debug: show first 200 chars if parsing fails
        preview = content[:200].replace('\n', '\\n')
        raise ValueError(f"No TOML front matter found in advisory. Content starts with: {preview}")
    
    toml_content = toml_match.group(1)
    markdown_content = content[toml_match.end():].strip()
    
    # Parse TOML
    data = tomllib.loads(toml_content)
    
    advisory_data = data.get('advisory', {})
    
    # Parse date if present
    date = None
    if 'date' in advisory_data:
        date_str = advisory_data['date']
        if isinstance(date_str, str):
            try:
                date = datetime.fromisoformat(date_str)
            except ValueError:
                # Try other date formats
                try:
                    date = datetime.strptime(date_str, "%Y-%m-%d")
                except ValueError:
                    pass
    
    # Parse affected packages
    affected = []
    for affected_data in data.get('affected', []):
        versions = []
        for ver_data in affected_data.get('versions', []):
            versions.append(VersionRange(
                introduced=ver_data.get('introduced'),
                fixed=ver_data.get('fixed')
            ))
        
        affected.append(AffectedPackage(
            package=affected_data.get('package'),
            ghc_component=affected_data.get('ghc-component'),
            cvss=affected_data.get('cvss', ''),
            arch=affected_data.get('arch', []),
            os=affected_data.get('os', []),
            declarations=affected_data.get('declarations', {}),
            versions=versions
        ))
    
    # Parse references
    references = []
    for ref_data in data.get('references', []):
        references.append(Reference(
            type=ref_data.get('type', 'WEB'),
            url=ref_data.get('url', '')
        ))
    
    # Extract summary (first paragraph of markdown)
    lines = markdown_content.split('\n')
    summary_lines = []
    for line in lines:
        line = line.strip()
        if not line:
            if summary_lines:
                break
        elif not line.startswith('#'):
            summary_lines.append(line)
    
    summary = ' '.join(summary_lines)[:200]
    
    return Advisory(
        id=advisory_data.get('id', 'HSEC-0000-0000'),
        date=date,
        cwe=advisory_data.get('cwe', []),
        capec=advisory_data.get('capec', []),
        keywords=advisory_data.get('keywords', []),
        aliases=advisory_data.get('aliases', []),
        related=advisory_data.get('related', []),
        affected=affected,
        references=references,
        summary=summary,
        details=markdown_content
    )


def parse_advisory_from_file(file_path: str) -> Advisory:
    """Parse advisory from a file path.
    
    Args:
        file_path: Path to the advisory markdown file
        
    Returns:
        Parsed Advisory object
    """
    from pathlib import Path
    
    path = Path(file_path)
    
    # Check if file exists and is not empty
    if not path.exists():
        raise ValueError(f"File not found: {path}")
    
    if path.stat().st_size == 0:
        raise ValueError(f"File is empty: {path}")
    
    # Read the file content first
    with open(path, 'r', encoding='utf-8') as f:
        content = f.read().strip()
    
    # Check if content is empty after stripping
    if not content:
        raise ValueError(f"File has no content: {path}")
    
    # Check if this is a Git symlink (text file containing relative path)
    # Git on Windows stores symlinks as text files with the target path
    if (content.startswith('../') or content.startswith('..\\')) and '\n' not in content:
        # This looks like a symlink - resolve the target
        target_path = (path.parent / content).resolve()
        
        if target_path.exists() and target_path.is_file():
            # Read the actual target file
            with open(target_path, 'r', encoding='utf-8') as f:
                content = f.read()
        else:
            raise ValueError(f"Symlink target not found: {content} -> {target_path}")
    
    return parse_advisory_file(content)
