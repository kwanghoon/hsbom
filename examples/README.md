# Example Haskell Projects for HSBOM Testing

이 디렉토리에는 HSBOM 도구를 테스트하기 위한 예제 Haskell 프로젝트가 포함되어 있습니다.

## example-project.cabal

알려진 취약점이 있는 패키지들을 포함한 예제 Cabal 프로젝트:

- `aeson`: HSEC-2023-0001 (Hash flooding vulnerability)
- `pandoc`: HSEC-2023-0014 (Arbitrary file write)
- `xml-conduit`: HSEC-2023-0004 (Unbounded entity expansion)
- `process`: HSEC-2024-0003 (Command injection on Windows)

## 사용 방법

```bash
# 프로젝트 검사
hsbom check --project examples/example-project.cabal

# 또는 디렉토리 지정
hsbom check --project examples/
```
