# ORDER BY 절 SQL Injection

## 1. 발견

Semgrep `tainted-sql-string` 경고
`src/main/java/org/owasp/webgoat/lessons/sqlinjection/mitigation/Servers.java:51`

서버 목록을 정렬해서 보여 주는 기능이에요. 정렬 기준 컬럼을 요청 파라미터로 받아요.

## 2. 원인

```
@RequestParam column  →  "... order by " + column  →  prepareStatement(...)
     (Source)               (문자열 결합)                  (Sink)
```

`PreparedStatement`를 쓰는데 왜 경고가 났는지가 핵심이었어요.

- `?` 바인딩은 **값**에만 쓸 수 있어요. 컬럼명이나 `ORDER BY` 뒤 구문은 바인딩할 수 없어요.
- 이 코드는 입력을 SQL 문장에 먼저 붙이고 나서 `prepareStatement()`에 넘기기 때문에, 이미 조작된 SQL이 그대로 준비돼요.
- 그래서 컬럼명 자리에 SQL 표현식을 넣으면 쿼리 구조를 바꿀 수 있다고 판단했어요.

MyBatis로 치면 `#{}`가 아니라 `${}`로 정렬 컬럼을 넣는 것과 같은 상황이에요.

## 3. 재현

코드 모양만으로 확정하지 않고 로컬 WebGoat에서 직접 확인했어요.

**가설**: 입력이 SQL로 실행된다면, 조건식의 참/거짓에 따라 정렬 기준이 바뀌고 응답 순서도 달라질 것이다.

| column 값 | 결과 순서 (id) |
|---|---|
| `(CASE WHEN 1=1 THEN hostname ELSE ip END)` | 3 → 1 → 4 → 2 |
| `(CASE WHEN 1=2 THEN hostname ELSE ip END)` | 2 → 3 → 1 → 4 |

조건만 바꿨는데 순서가 달라졌으니 입력이 SQL 표현식으로 실행되고 있다는 뜻이에요.

이어서 서브쿼리와 `SUBSTRING()`으로 레슨 목표 데이터(`webgoat-prd` 서버의 IP)의 특정 자리를 조건에 걸어,
정렬 결과 비교만으로 앞 두 글자가 `1`, `0`이라는 걸 추론했어요.
값 전체를 뽑아내는 데까지는 확장하지 않았어요.

<!-- TODO: 정상 요청 / 공격 요청 응답 캡처를 results/ 에 넣고 링크 -->

## 4. 수정

정렬 컬럼을 허용목록으로 제한하고, 목록에 없는 값은 HTTP 400으로 거부했어요.

허용 컬럼: `id`, `hostname`, `ip`, `mac`, `status`, `description`

```java
// 수정 방향 예시 — 실제 적용한 코드로 교체
private static final Set<String> SORTABLE = Set.of("id", "hostname", "ip", "mac", "status", "description");

if (!SORTABLE.contains(column)) {
    return ResponseEntity.badRequest().build();
}
```

<!-- TODO: 실제 수정 diff 를 patches/ 에 넣기 -->

사용자 값이 SQL 문법으로 아예 들어가지 않게 하려면, 허용된 키를 고정된 SQL 조각에 매핑하는 방식이 더 안전해요.

## 5. 재검증

경고가 사라진 것만 보고 끝내지 않았어요.

| 확인 항목 | 결과 |
|---|---|
| 기존 공격 요청 | HTTP 400으로 차단 |
| 정상 정렬 요청 | HTTP 200, 기능 정상 |
| 같은 룰셋으로 재스캔 | 56건 → 55건, 해당 경고 사라짐 |
