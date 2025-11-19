"""Command-line interface for HSBOM."""

import sys
import argparse
from pathlib import Path

from .database import SBOMDatabase
from .project import parse_project
from .checker import VulnerabilityChecker, generate_report
from .downloader import PackageDownloader


def cmd_build_db(args):
    """Build advisory database from GitHub repository."""
    print("Building Haskell Security Advisory database...")
    print(f"Cache directory: {args.cache_dir if args.cache_dir else 'system temp'}")
    print(f"Update mode: {'enabled' if args.update else 'disabled'}")
    print()
    
    db = SBOMDatabase.build_from_repo(
        cache_dir=args.cache_dir,
        update=args.update
    )
    
    db.save_json(args.output)
    print(f"\n✓ Database successfully created: {args.output}")


def cmd_check(args):
    """Check project for vulnerabilities."""
    # Load database
    print(f"Loading vulnerability database from {args.database}...")
    
    if not Path(args.database).exists():
        print(f"Error: Database file not found: {args.database}")
        print("Please run 'hsbom build-db' first to create the database.")
        return 1
    
    # For now, we need to rebuild from repo since load_json is not fully implemented
    # In production, this would properly deserialize
    print("Loading database...")
    db = SBOMDatabase.build_from_repo(update=False)
    
    # Parse project
    project_path = args.project or '.'
    print(f"Analyzing project at: {project_path}")
    
    try:
        dependencies = parse_project(project_path)
        print(f"Found {len(dependencies)} dependencies")
        print()
    except Exception as e:
        print(f"Error parsing project: {e}")
        return 1
    
    # Check for vulnerabilities
    print("Checking for vulnerabilities...")
    checker = VulnerabilityChecker(db)
    matches = checker.check_dependencies(dependencies)
    
    # Generate report
    report = generate_report(matches, output_format=args.format)
    
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"\nReport saved to: {args.output}")
    else:
        print()
        print(report)
    
    # Exit with error code if vulnerabilities found
    return 1 if matches else 0


def cmd_list_packages(args):
    """List all packages in database."""
    print("Loading database...")
    db = SBOMDatabase.build_from_repo(update=False)
    
    packages = sorted(db.package_index.keys())
    print(f"\nTotal packages with advisories: {len(packages)}\n")
    
    for pkg in packages:
        advisories = db.package_index[pkg]
        print(f"  {pkg:30} ({len(advisories)} advisory/advisories)")


def cmd_check_package(args):
    """Check a Hackage or Stackage package for vulnerabilities."""
    # Load database
    print(f"Loading vulnerability database...")
    db = SBOMDatabase.build_from_repo(update=False)
    
    # Download package
    downloader = PackageDownloader(cache_dir=args.cache_dir)
    
    try:
        if args.stackage:
            print(f"Downloading {args.package} from Stackage resolver: {args.stackage}")
            cabal_file = downloader.download_stackage_package(args.package, args.stackage)
        else:
            print(f"Downloading {args.package} from Hackage...")
            cabal_file = downloader.download_hackage_package(args.package, args.version)
        
        # Parse dependencies
        print(f"Parsing package dependencies...")
        dependencies = parse_project(str(cabal_file))
        print(f"Found {len(dependencies)} dependencies\n")
        
        # Check for vulnerabilities
        print("Checking for vulnerabilities...")
        checker = VulnerabilityChecker(db)
        matches = checker.check_dependencies(dependencies)
        
        # Generate report
        report = generate_report(matches, output_format=args.format)
        
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"\nReport saved to: {args.output}")
        else:
            print()
            print(report)
        
        return 1 if matches else 0
        
    except Exception as e:
        print(f"Error: {e}")
        return 1


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog='hsbom',
        description='Haskell Security Bill of Materials - Vulnerability checker'
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # build-db command
    parser_build = subparsers.add_parser(
        'build-db',
        help='Build advisory database from GitHub repository'
    )
    parser_build.add_argument(
        '--output', '-o',
        default='advisories.json',
        help='Output JSON file (default: advisories.json)'
    )
    parser_build.add_argument(
        '--cache-dir',
        help='Directory to cache cloned repository'
    )
    parser_build.add_argument(
        '--no-update',
        dest='update',
        action='store_false',
        help='Do not update cached repository'
    )
    
    # check command
    parser_check = subparsers.add_parser(
        'check',
        help='Check project for vulnerabilities'
    )
    parser_check.add_argument(
        '--project', '-p',
        help='Path to project directory or .cabal/.yaml file (default: current directory)'
    )
    parser_check.add_argument(
        '--database', '-d',
        default='advisories.json',
        help='Path to advisory database JSON (default: advisories.json)'
    )
    parser_check.add_argument(
        '--format', '-f',
        choices=['text', 'json'],
        default='text',
        help='Output format (default: text)'
    )
    parser_check.add_argument(
        '--output', '-o',
        help='Write report to file instead of stdout'
    )
    
    # list-packages command
    parser_list = subparsers.add_parser(
        'list-packages',
        help='List all packages with known vulnerabilities'
    )
    
    # check-package command
    parser_pkg = subparsers.add_parser(
        'check-package',
        help='Check a Hackage or Stackage package for vulnerabilities'
    )
    parser_pkg.add_argument(
        'package',
        help='Package name to check'
    )
    parser_pkg.add_argument(
        '--version', '-v',
        help='Specific version to check (Hackage only, defaults to latest)'
    )
    parser_pkg.add_argument(
        '--stackage', '-s',
        help='Stackage resolver (e.g., lts, lts-22.0, nightly)'
    )
    parser_pkg.add_argument(
        '--cache-dir',
        help='Directory to cache downloaded packages'
    )
    parser_pkg.add_argument(
        '--format', '-f',
        choices=['text', 'json'],
        default='text',
        help='Output format (default: text)'
    )
    parser_pkg.add_argument(
        '--output', '-o',
        help='Write report to file instead of stdout'
    )
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    if args.command == 'build-db':
        return cmd_build_db(args)
    elif args.command == 'check':
        return cmd_check(args)
    elif args.command == 'list-packages':
        return cmd_list_packages(args)
    elif args.command == 'check-package':
        return cmd_check_package(args)
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
