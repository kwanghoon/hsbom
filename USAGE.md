# HSBOM - Haskell Security Bill of Materials

Haskell Security Advisory Database 기반 보안 취약점 검사 도구

## 개요

HSBOM은 Haskell 프로젝트의 의존성을 분석하여 알려진 보안 취약점을 검사하는 도구입니다. [Haskell Security Advisory Database](https://github.com/haskell/security-advisories/)의 데이터를 SBOM(Software Bill of Materials) 형식으로 변환하고, Cabal 또는 Stack 프로젝트의 의존성과 비교하여 취약점을 보고합니다.

## 주요 기능

- **Advisory 데이터베이스 구축**: GitHub에서 최신 보안 권고사항을 가져와 CycloneDX 형식으로 저장
- **의존성 분석**: Cabal (.cabal) 및 Stack (stack.yaml) 프로젝트 파일 파싱
- **취약점 매칭**: 프로젝트의 의존성을 알려진 취약점과 비교
- **상세 리포트**: 발견된 취약점에 대한 텍스트 또는 JSON 형식 리포트 생성

## 구현

프로젝트는 Python과 Haskell 두 가지 언어로 구현되어 있습니다:

- **Python 구현** (`python/`): 빠른 프로토타이핑 및 스크립트 사용에 적합
- **Haskell 구현** (`haskell/`): 타입 안정성과 성능이 중요한 환경에 적합

## Python 버전 사용법

### 설치

```bash
cd python
pip install -e .
```

### Advisory 데이터베이스 구축

```bash
# 기본 사용 (advisories.json 생성)
hsbom build-db

# 캐시 디렉토리 지정
hsbom build-db --cache-dir ~/.hsbom-cache --output my-advisories.json
```

### 프로젝트 검사

```bash
# 현재 디렉토리의 프로젝트 검사
hsbom check

# 특정 프로젝트 검사
hsbom check --project /path/to/project.cabal

# JSON 형식으로 출력
hsbom check --format json --output report.json
```

### Hackage/Stackage 패키지 검사

```bash
# Hackage에서 최신 버전 검사
hsbom check-package aeson

# 특정 버전 검사
hsbom check-package pandoc --version 2.18

# Stackage resolver에서 검사
hsbom check-package warp --stackage lts-22.0

# JSON 형식으로 출력
hsbom check-package lens --format json --output report.json
```

### 취약점이 있는 패키지 목록 보기

```bash
hsbom list-packages
```

## Haskell 버전 사용법

### 빌드

```bash
cd haskell
cabal build
```

### 사용

```bash
# Advisory 데이터베이스 구축
cabal run hsbom-exe -- build-db --output advisories.json

# 프로젝트 검사
cabal run hsbom-exe -- check --project ../examples/example-project.cabal

# 패키지 목록
cabal run hsbom-exe -- list-packages
```

### 테스트

```bash
cabal test
```

## 예제

`examples/` 디렉토리에는 알려진 취약점을 포함한 예제 프로젝트가 있습니다:

```bash
# Python으로 예제 검사
hsbom check --project examples/example-project.cabal

# Haskell로 예제 검사
cd haskell
cabal run hsbom-exe -- check --project ../examples/example-project.cabal
```

## 리포트 예시

```
======================================================================
VULNERABILITY REPORT - Found 4 issue(s)
======================================================================

Package: aeson
  ⚠️  HSEC-2023-0001
      Version constraint: >= 1.0 && < 2.2
      Vulnerable range: >= 1.0.0 && < 2.0.3.0
      Severity: HIGH (CVSS: 7.0)
      Aliases: CVE-2021-XXXXX
      Summary: Hash flooding vulnerability in aeson...
      References:
        - https://github.com/haskell/aeson/pull/123

Package: pandoc
  ⚠️  HSEC-2023-0014
      Version constraint: >= 2.0 && < 3.0
      Vulnerable range: >= 2.0 && < 2.19.2
      Severity: CRITICAL (CVSS: 9.0)
      Summary: Arbitrary file write is possible when using PDF output...
      References:
        - https://github.com/jgm/pandoc/security/advisories/GHSA-...

======================================================================
```

## SBOM 포맷

데이터베이스는 [CycloneDX](https://cyclonedx.org/) 1.5 사양을 따르는 JSON 형식으로 저장됩니다:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "timestamp": "2025-11-19T00:00:00Z",
    "tools": [{"name": "hsbom", "version": "0.1.0"}]
  },
  "vulnerabilities": [
    {
      "id": "HSEC-2023-0001",
      "source": {
        "name": "Haskell Security Advisory Database",
        "url": "https://github.com/haskell/security-advisories"
      },
      "ratings": [
        {
          "method": "CVSSv3",
          "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
          "score": 9.0
        }
      ],
      "affects": [
        {
          "ref": "pkg:hackage/aeson",
          "versions": [
            {"introduced": "1.0.0", "fixed": "2.0.3.0"}
          ]
        }
      ]
    }
  ]
}
```

## Advisory 형식

Haskell Security Advisory Database의 advisory는 TOML front matter와 Markdown으로 구성됩니다:

```markdown
```toml
[advisory]
id = "HSEC-2023-0001"
cwe = [820]
keywords = ["json", "dos"]
aliases = ["CVE-2021-XXXXX"]

[[affected]]
package = "aeson"
cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

[[affected.versions]]
introduced = "1.0.0"
fixed = "2.0.3.0"

[[references]]
type = "FIX"
url = "https://github.com/haskell/aeson/pull/123"
```

# Advisory 설명

Hash flooding 공격으로 인한 서비스 거부 취약점...
```

## 개발

### Python 개발 환경

```bash
cd python
pip install -e ".[dev]"
pytest
black hsbom/
mypy hsbom/
```

### Haskell 개발 환경

```bash
cd haskell
cabal build
cabal test
cabal haddock  # 문서 생성
```

## 제한사항 및 향후 계획

### 현재 제한사항

- 버전 비교가 단순 문자열 비교로 구현됨 (Cabal의 복잡한 버전 제약 완전히 미지원)
- Stack 프로젝트는 extra-deps만 파싱 (resolver의 패키지 버전 미포함)
- TOML 파싱이 단순화됨 (일부 복잡한 advisory 파싱 실패 가능)

### 향후 개선 계획

- [ ] Cabal 버전 제약 완전 지원 (PVP 준수)
- [ ] Stack resolver 패키지 버전 해석
- [ ] 캐시된 데이터베이스 재사용 (재빌드 불필요)
- [ ] CI/CD 통합 (GitHub Actions, GitLab CI)
- [ ] IDE 플러그인 (VS Code, Emacs, Vim)
- [ ] 웹 대시보드
- [ ] Nix flake 지원

## 라이선스

- Python 코드: MIT License
- Haskell 코드: BSD-3-Clause
- Advisory 데이터: Public Domain (Haskell Security Advisory Database)

## 기여

이슈와 PR을 환영합니다!

## 관련 프로젝트

- [Haskell Security Advisory Database](https://github.com/haskell/security-advisories/)
- [RustSec](https://rustsec.org/) - Rust 보안 권고 데이터베이스
- [CycloneDX](https://cyclonedx.org/) - SBOM 표준

## 감사의 글

이 프로젝트는 [Haskell Security Response Team](https://github.com/haskell/security-advisories/)의 작업에 기반합니다.
