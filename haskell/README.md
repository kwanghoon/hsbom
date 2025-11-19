# HSBOM - Haskell Security Bill of Materials

Haskell implementation of the Security Bill of Materials (SBOM) vulnerability checker for Haskell projects.

## Overview

HSBOM checks Haskell projects for known security vulnerabilities by comparing dependencies against the [Haskell Security Advisory Database](https://github.com/haskell/security-advisories/).

**Key Features:**
- 🔍 Vulnerability scanning for Cabal and Stack projects
- 📦 Direct package checking from Hackage/Stackage
- 🔄 Automated advisory database synchronization
- 📊 Multiple output formats (text, JSON)
- 🎯 Zero false positives with official advisory data
- 🪟 Windows symlink support for Git repositories

## Installation

### Build from Source

```bash
cd haskell
cabal build
cabal install
```

## Quick Start

### 1. Build Advisory Database

Download and build the vulnerability database from GitHub:

```bash
cabal run hsbom-exe -- build-db --output advisories.json
```

Options:
- `--output FILE`: Output JSON file (default: advisories.json)
- `--cache-dir DIR`: Directory to cache the cloned repository
- `--no-update`: Skip updating cached repository

### 2. Check Local Project

Check a Cabal or Stack project for vulnerabilities:

```bash
# Check current directory
cabal run hsbom-exe -- check --database advisories.json

# Check specific project
cabal run hsbom-exe -- check --project path/to/project.cabal --database advisories.json

# JSON output
cabal run hsbom-exe -- check --format json --output report.json
```

### 3. Check Hackage Package

Check a package directly from Hackage without downloading the project:

```bash
# Check latest version
cabal run hsbom-exe -- check-package aeson --database advisories.json

# Check specific version
cabal run hsbom-exe -- check-package aeson --version 2.0.0.0

# Check from Stackage resolver
cabal run hsbom-exe -- check-package aeson --resolver lts-22.0
```

### 4. List Vulnerable Packages

List all packages with known vulnerabilities:

```bash
cabal run hsbom-exe -- list-packages
```

## Commands

### `build-db`

Build the advisory database from the Haskell Security Advisory Database.

```bash
cabal run hsbom-exe -- build-db [OPTIONS]
```

**Options:**
- `--output, -o FILE`: Output JSON file (default: advisories.json)
- `--cache-dir DIR`: Cache directory for repository
- `--no-update`: Don't update cached repository

### `check`

Check a local Haskell project for vulnerabilities.

```bash
cabal run hsbom-exe -- check [OPTIONS]
```

**Options:**
- `--project, -p PATH`: Path to project directory or .cabal file (default: current directory)
- `--database, -d FILE`: Path to advisory database JSON (default: advisories.json)
- `--format, -f FORMAT`: Output format: text or json (default: text)
- `--output, -o FILE`: Write report to file

### `check-package`

Check a Hackage or Stackage package for vulnerabilities.

```bash
cabal run hsbom-exe -- check-package PACKAGE [OPTIONS]
```

**Options:**
- `--version, -v VERSION`: Specific version to check
- `--resolver, -r RESOLVER`: Stackage resolver (e.g., lts-22.0)
- `--database, -d FILE`: Path to advisory database JSON (default: advisories.json)
- `--format, -f FORMAT`: Output format: text or json (default: text)
- `--output, -o FILE`: Write report to file

### `list-packages`

List all packages with known vulnerabilities.

```bash
cabal run hsbom-exe -- list-packages
```

## Project Structure

```
haskell/
├── app/
│   └── Main.hs                  # CLI entry point
├── src/
│   └── HSBOM/
│       ├── Types.hs             # Core data types
│       ├── Parser.hs            # TOML/Cabal/Stack parsers
│       ├── Fetcher.hs           # Git repository fetcher
│       ├── Database.hs          # SBOM database operations
│       ├── Checker.hs           # Vulnerability matching engine
│       ├── Report.hs            # Report generation
│       └── Downloader.hs        # Hackage/Stackage downloader
├── test/
│   └── Spec.hs                  # Test suite
└── hsbom.cabal                  # Package configuration
```

## Key Features

### Windows Symlink Support

Automatically handles Windows Git symlinks (stored as text files) in the security-advisories repository.

### Deduplication

Prevents duplicate vulnerability reports for the same advisory.

### Version Range Matching

Sophisticated version range checking to determine if installed versions are vulnerable.

### CycloneDX SBOM Export

Generates CycloneDX 1.5 format SBOM with vulnerability data.

## Output Examples

### Text Format

```
======================================================================
VULNERABILITY REPORT - Found 2 issue(s)
======================================================================

Package: aeson
  ⚠️  HSEC-2024-0003
      Installed version: 2.0.0.0
      Vulnerable range: >= 2.0.0.0 && < 2.0.3.0
      Summary: DOS vulnerabity from attacker controlled input...
      Aliases: CVE-2024-27285
      References:
        - https://github.com/haskell/aeson/security/advisories/GHSA-xxxx

======================================================================
```

### JSON Format

```json
{
  "summary": {
    "total_vulnerabilities": 2,
    "affected_packages": 1
  },
  "vulnerabilities": [
    {
      "package": "aeson",
      "advisory_id": "HSEC-2024-0003",
      "installed_version": "2.0.0.0",
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
      "aliases": ["CVE-2024-27285"],
      "summary": "DOS vulnerability..."
    }
  ]
}
```

## Dependencies

- **aeson**: JSON encoding/decoding
- **toml-reader**: TOML parsing for advisories
- **http-conduit**: HTTP client for Hackage API
- **tar**: Tarball extraction
- **zlib**: Compression support
- **optparse-applicative**: CLI argument parsing
- **versions**: Haskell version comparison

## Comparison with Python Version

This Haskell implementation provides the same functionality as the Python version:

✅ Advisory database building
✅ Local project checking
✅ Hackage/Stackage package checking
✅ Windows symlink support
✅ Deduplication logic
✅ Multiple output formats
✅ CycloneDX SBOM export

## Contributing

Contributions are welcome! Please ensure:
- Code follows Haskell style guidelines
- All tests pass: `cabal test`
- Documentation is updated

## License

BSD-3-Clause

## Links

- [Haskell Security Advisory Database](https://github.com/haskell/security-advisories/)
- [CycloneDX SBOM Standard](https://cyclonedx.org/)
- [Python Implementation](../README.md)
