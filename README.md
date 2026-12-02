# WebGoat SAST/SCA 분석 실습

OWASP WebGoat를 대상으로 정적분석(SAST)과 오픈소스 구성요소 분석(SCA)을 돌리고,
도구가 낸 경고를 **실제 위험인지 직접 판정**한 기록이에요.

탐지 건수를 늘어놓기보다 "이 경고가 진짜인지, 어떻게 확인했는지, 고친 뒤 무엇으로 검증했는지"를 남기는 데 집중했어요.

> WebGoat는 보안 교육용으로 일부러 취약하게 만든 애플리케이션이에요.
> 이 레포의 재현은 모두 로컬에 띄운 WebGoat에서만 했고, 다른 시스템에 쓰면 안 돼요.

## 환경

| 항목 | 내용 |
|---|---|
| 대상 | OWASP WebGoat v2026.5 (로컬 실행) |
| SAST | Semgrep CE 1.182.0 — `p/java`, `p/owasp-top-ten` 룰셋, `src/main/java` 대상 |
| SCA | Trivy (`--severity MEDIUM,HIGH,CRITICAL`) |
| SBOM | CycloneDX Maven 플러그인, `mvn dependency:tree` |
| OS | macOS (Apple Silicon) |

## 결과 요약

| 구분 | 도구 결과 | 판정 |
|---|---|---|
| SAST | 규칙 165개 · Java 파일 322개 → 경고 56건 (코드 위치 기준 48곳) | 수동 판정 → SQL Injection 1건 재현·수정 |
| SCA | 54건 (Critical 4 · High 32 · Medium 18) | XStream 1.4.5 (CVE-2013-7285) 도달성 확인 → 조치 후 18건 (남은 Critical 3건은 Tomcat) |
| SBOM | 직접 선언 47개 / SBOM 193개 | 54건 중 12건은 직접 선언하지 않은 패키지 4개에서 나옴 |

경고 56건은 "취약점 56개"가 아니에요. 같은 코드에 룰 여러 개가 겹친 경우가 있어서 위치 기준으로 묶으면 48곳이고,
그중 실제로 공격이 되는지는 하나씩 봐야 알 수 있어요.

## 핵심 발견

### 1. ORDER BY 절 SQL Injection — [자세히](docs/02-sqli-order-by.md)
- `Servers.java`에서 정렬 컬럼 파라미터가 `"... order by " + column`으로 SQL 문자열에 바로 붙어요.
- `PreparedStatement`를 쓰지만 바인딩은 값에만 적용되고, 컬럼명·정렬 구문은 바인딩할 수 없어서 막히지 않아요.
- `CASE WHEN` 조건에 따라 정렬 순서가 바뀌는 것으로 입력이 SQL로 실행되는 걸 확인했고,
  같은 방식으로 숨겨진 서버 IP의 앞 두 자리(`10`)까지만 추론했어요.
- 정렬 컬럼을 허용목록으로 제한한 뒤 **공격 요청 400 차단 / 정상 요청 200 유지 / 재스캔 56→55건**으로 검증했고,
  허용 컬럼 6종 정렬과 공격식 6종(각 3회)을 수정 전후로 비교해 회귀까지 확인했어요.

### 2. XStream 역직렬화 (CVE-2013-7285) — [자세히](docs/03-sca-xstream.md)
- SCA가 직접 의존성인 XStream 1.4.5를 Critical(CVSS 9.8)로 잡았어요.
- "라이브러리가 들어 있다"에서 멈추지 않고, 외부 입력이 실제로 `xstream.fromXML()`까지 가는지 코드로 따라갔어요.
- 요청 파라미터 → `fromXML(payload)` → 역직렬화된 객체의 메서드 호출까지 경로가 이어져서 **도달 가능**으로 판정했어요.
- 1.4.5 / 1.4.21 업그레이드만 / 1.4.21 + 정상 타입 허용, 세 상태를 같은 입력으로 비교했어요.
  업그레이드로 비허용 타입이 거부되고, 정상 타입을 허용해야 기능이 유지되는 걸 확인했어요.
- 재스캔에서 XStream 관련 36건이 모두 사라졌어요.
- 원격 코드 실행 자체는 재현하지 않았어요.

## 문서

| 문서 | 내용 |
|---|---|
| [01-sast-triage.md](docs/01-sast-triage.md) | SAST 경고를 정탐/오탐/추가 확인으로 나눈 기준 |
| [02-sqli-order-by.md](docs/02-sqli-order-by.md) | ORDER BY SQL Injection 원인 → 재현 → 수정 → 재검증 |
| [03-sca-xstream.md](docs/03-sca-xstream.md) | XStream 취약 버전의 코드 도달성 판단 |
| [04-sbom.md](docs/04-sbom.md) | SBOM 구성요소 수가 기준마다 달랐던 이유 |
| [scripts/run-scans.sh](scripts/run-scans.sh) | 스캔 실행 명령 |

## 남은 것

- 조치 후에도 Trivy 결과는 **18건**이 남아 있고, 그중 Critical 3건은 Tomcat이에요. 이 레포는 대표 사례 조치까지만 다뤄서 "전체 취약점 조치 완료"는 아니에요.
- 재스캔은 2026-10-24 기준 Trivy DB로 했어요. 지금 다시 돌리면 건수가 달라질 수 있어요.
- 원격 코드 실행 재현, 전체 회귀 테스트는 하지 않았어요.

## 배운 것

- 도구 경고는 출발점이에요. 같은 룰에 걸려도 실제 위험은 코드마다 달라요.
- "경고가 사라졌다"만으로 안전하다고 하지 않고, 공격 차단과 정상 동작을 같이 확인해야 수정이 끝나요.
- SCA는 버전 목록 비교에서 끝나면 안 되고, 그 라이브러리의 위험한 기능을 실제로 쓰는지까지 봐야 우선순위를 정할 수 있어요.

## 관련 레포

- [advisory-response-lab](https://github.com/CHUSEOYOUNG/advisory-response-lab) — 보안 권고가 내려왔을 때의 조치 과정을 공개 정보로 재현한 기록
