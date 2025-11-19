"""Tests for project parsers."""

import pytest
from hsbom.project import CabalParser


def test_cabal_parser_basic():
    """Test parsing basic Cabal file."""
    content = """
name: test-project
version: 1.0.0

library
  build-depends:
      base >=4.14 && <5
    , text
    , containers >= 0.6
    , aeson ^>= 2.0
"""
    
    deps = CabalParser.parse_content(content)
    
    # base should be filtered out
    dep_names = [d.name for d in deps]
    assert "base" not in dep_names
    assert "text" in dep_names
    assert "containers" in dep_names
    assert "aeson" in dep_names


def test_cabal_parser_multiple_sections():
    """Test parsing Cabal file with multiple components."""
    content = """
name: test-project

library
  build-depends:
      base
    , text

executable test-exe
  build-depends:
      base
    , bytestring
    , test-project
"""
    
    deps = CabalParser.parse_content(content)
    dep_names = [d.name for d in deps]
    
    assert "text" in dep_names
    assert "bytestring" in dep_names


def test_cabal_parser_comma_separated():
    """Test parsing comma-separated dependencies on one line."""
    content = """
library
  build-depends: base, text, containers, aeson
"""
    
    deps = CabalParser.parse_content(content)
    dep_names = [d.name for d in deps]
    
    assert "text" in dep_names
    assert "containers" in dep_names
    assert "aeson" in dep_names
