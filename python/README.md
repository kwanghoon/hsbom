# HSBOM Python Implementation

Python implementation of Haskell Security Bill of Materials checker.

## Installation

```bash
cd python
pip install -e .
```

## Usage

### 1. Build Advisory Database

```bash
python -m hsbom build-db --output advisories.json
# or if installed:
hsbom build-db --output advisories.json
```

Options:
- `--output, -o FILE`: Output JSON file (default: advisories.json)
- `--cache-dir DIR`: Directory to cache cloned repository
- `--no-update`: Don't update cached repository

### 2. Check Local Project

```bash
# Check current directory
python -m hsbom check

# Check specific project
python -m hsbom check --project path/to/project.cabal

# JSON output
python -m hsbom check --format json --output report.json
```

### 3. Check Hackage Package

```bash
# Check latest version
python -m hsbom check-package aeson

# Check specific version
python -m hsbom check-package aeson --version 2.0.0.0

# Check from Stackage resolver
python -m hsbom check-package aeson --stackage lts-22.0
```

### 4. List Vulnerable Packages

```bash
python -m hsbom list-packages
```

## Commands

- `build-db`: Build advisory database from GitHub
- `check`: Check local Cabal/Stack project
- `check-package`: Check Hackage/Stackage package
- `list-packages`: List all packages with known vulnerabilities

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Features

✅ Advisory database building  
✅ Local project checking  
✅ Hackage/Stackage package checking  
✅ Multiple output formats (text, JSON)  
✅ CycloneDX SBOM export  
✅ Version range matching  
✅ Deduplication logic
