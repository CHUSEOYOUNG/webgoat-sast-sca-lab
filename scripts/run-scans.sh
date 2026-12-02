#!/usr/bin/env bash
# WebGoat 로컬 클론 루트에서 실행
# 결과 JSON에는 로컬 절대경로가 들어가니, 레포에 올리기 전에 경로를 지우거나 요약만 올려 주세요.
set -euo pipefail

OUT="${OUT:-./scan-results}"
mkdir -p "$OUT"

# SAST: 운영 Java 코드만
semgrep scan \
  --config p/java \
  --config p/owasp-top-ten \
  --json --output "$OUT/semgrep.json" \
  src/main/java

# SCA
trivy fs --format json --output "$OUT/trivy.json" .

# SBOM (CycloneDX) — 실제로 쓴 도구에 맞게 바꿔 주세요
trivy fs --format cyclonedx --output "$OUT/sbom.cdx.json" .
