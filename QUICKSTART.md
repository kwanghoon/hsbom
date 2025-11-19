# Quick Start Guide

## Python 버전 빠른 시작

### 1. 설치

```powershell
cd python
pip install -e .
```

### 2. Advisory 데이터베이스 구축

```powershell
hsbom build-db
```

이 명령은:
- Haskell Security Advisory 저장소를 클론합니다
- 모든 advisory를 파싱합니다
- `advisories.json` 파일로 저장합니다

### 3. 예제 프로젝트 검사

```powershell
hsbom check --project ..\examples\example-project.cabal
```

예상 출력:
```
Loading vulnerability database...
Found 156 advisory files
Analyzing project at: ..\examples\example-project.cabal
Found 5 dependencies

Checking for vulnerabilities...

======================================================================
VULNERABILITY REPORT - Found 4 issue(s)
======================================================================

Package: aeson
  ⚠️  HSEC-2023-0001
      Version constraint: >= 1.0 && < 2.2
      Vulnerable range: >= 1.0.0 && < 2.0.3.0
      ...
```

### 4. Hackage 패키지 직접 검사

```powershell
# 최신 버전 검사
hsbom check-package aeson

# 특정 버전 검사
hsbom check-package pandoc --version 2.18

# Stackage resolver에서 검사
hsbom check-package warp --stackage lts-22.0
```

### 5. JSON 리포트 생성

```powershell
hsbom check --project ..\examples\example-project.cabal --format json --output report.json
```

## Haskell 버전 빠른 시작

### 1. 빌드

```powershell
cd haskell
cabal build
```

### 2. 사용

```powershell
# Advisory 데이터베이스 구축
cabal run hsbom-exe -- build-db --output advisories.json

# 프로젝트 검사
cabal run hsbom-exe -- check --project ..\examples\example-project.cabal

# 패키지 목록
cabal run hsbom-exe -- list-packages
```

### 3. 테스트

```powershell
cabal test
```

## 자신의 프로젝트 검사하기

### Cabal 프로젝트

```powershell
hsbom check --project path\to\your\project.cabal
```

### Stack 프로젝트

```powershell
hsbom check --project path\to\your\stack.yaml
```

### 프로젝트 디렉토리

```powershell
hsbom check --project path\to\your\project\
```

디렉토리를 지정하면 자동으로 `.cabal` 또는 `stack.yaml` 파일을 찾습니다.

### Hackage/Stackage 패키지 검사

```powershell
# Hackage에서 최신 버전 검사
hsbom check-package lens

# 특정 버전 검사
hsbom check-package aeson --version 1.5.6.0

# Stackage resolver에서 검사
hsbom check-package warp --stackage lts-22.0

# JSON 리포트 생성
hsbom check-package http-client --format json --output report.json
```

## 일반적인 사용 사례

### CI/CD 파이프라인에 통합

```yaml
# GitHub Actions 예제
- name: Check vulnerabilities
  run: |
    pip install hsbom
    hsbom build-db
    hsbom check --project . --format json --output vulns.json
    
- name: Fail on vulnerabilities
  run: |
    if [ -s vulns.json ]; then exit 1; fi
```

### 정기적인 검사

```powershell
# 주기적으로 실행할 스크립트
hsbom build-db --update
Get-ChildItem -Recurse -Filter "*.cabal" | ForEach-Object {
    Write-Host "Checking: $($_.FullName)"
    hsbom check --project $_.FullName
}
```

### 특정 패키지 조회

```powershell
# 특정 패키지에 대한 advisory 검색
hsbom list-packages | Select-String "aeson"
```

## 문제 해결

### "No module named 'hsbom'" 오류

```powershell
cd python
pip install -e .
```

### Git 명령을 찾을 수 없음

Git이 설치되어 있고 PATH에 포함되어 있는지 확인하세요:
```powershell
git --version
```

### 느린 데이터베이스 구축

첫 실행 시 저장소를 클론하므로 시간이 걸릴 수 있습니다. 
다음 실행부터는 캐시된 저장소를 사용합니다:

```powershell
# 캐시 위치 지정
hsbom build-db --cache-dir C:\hsbom-cache
```

## 다음 단계

- [USAGE.md](USAGE.md)에서 전체 문서 보기
- `examples/` 디렉토리의 예제 탐색
- Python 코드를 읽고 이해하기: `python/hsbom/`
- Haskell 코드 탐색: `haskell/src/HSBOM/`
