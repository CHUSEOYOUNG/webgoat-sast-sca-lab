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

# SCA: MEDIUM 이상
trivy fs --scanners vuln \
  --severity MEDIUM,HIGH,CRITICAL \
  --format json --output "$OUT/trivy.json" .

# 직접/전이 의존성 확인
./mvnw dependency:tree -DoutputFile="$OUT/deptree.txt"
grep -cE '^[+\\]- ' "$OUT/deptree.txt"   # 최상위(직접) 항목 수

# SBOM (CycloneDX)
./mvnw org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
