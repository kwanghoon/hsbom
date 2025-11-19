"""Tests for advisory parser."""

import pytest
from hsbom.parser import parse_advisory_file
from hsbom.models import Advisory


def test_parse_advisory_basic():
    """Test parsing a basic advisory."""
    content = """```toml
[advisory]
id = "HSEC-2023-0001"
keywords = ["test", "example"]
aliases = ["CVE-2023-1234"]

[[affected]]
package = "test-package"
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

[[affected.versions]]
introduced = "1.0.0"
fixed = "1.1.0"

[[references]]
type = "FIX"
url = "https://github.com/example/test-package/pull/123"
```

This is a test advisory for demonstration purposes.
"""
    
    advisory = parse_advisory_file(content)
    
    assert advisory.id == "HSEC-2023-0001"
    assert "test" in advisory.keywords
    assert "CVE-2023-1234" in advisory.aliases
    assert len(advisory.affected) == 1
    assert advisory.affected[0].package == "test-package"
    assert len(advisory.affected[0].versions) == 1
    assert advisory.affected[0].versions[0].introduced == "1.0.0"
    assert advisory.affected[0].versions[0].fixed == "1.1.0"


def test_parse_multiple_affected():
    """Test parsing advisory with multiple affected packages."""
    content = """```toml
[advisory]
id = "HSEC-2023-0002"

[[affected]]
package = "package-a"
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

[[affected.versions]]
introduced = "1.0.0"

[[affected]]
package = "package-b"
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"

[[affected.versions]]
fixed = "2.0.0"
```

Test advisory.
"""
    
    advisory = parse_advisory_file(content)
    
    assert len(advisory.affected) == 2
    assert advisory.affected[0].package == "package-a"
    assert advisory.affected[1].package == "package-b"
