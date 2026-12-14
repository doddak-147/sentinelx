# Phase 1 데이터 계약

JSON Schema Draft 2020-12를 사용한다. 각 스키마는 Phase 1에서 확인한 기본 형태다. 다음 단계에서 타입이나 필드를 추가할 때는 수집기·규칙·증거 검증에 미치는 영향을 기록하고, 기존 자료에는 해당 버전의 스키마를 적용한다.

| 계약 | 포함 범위 |
| --- | --- |
| [이벤트](events/envelope.v1.schema.json) | 출처·관측 품질, process start/exit, file create/modify, network connect, registry change, source health |
| [규칙](rules/rule.v1.schema.json) | 단일 사건과 순서 규칙, `eq/in/exists/all/any/not`, 필드·연산 제한 |
| [R09 규칙 예시](rules/lab-sequence.v1.json) | 같은 장치·부팅·프로세스에서 120초 내에 일어난 합성 사건 순서 |
| [증거 manifest](evidence/manifest.v1.schema.json) | 단일 stream 범위, 파일 digest 목록, 수신 확인서 참조, 소유자·정책·규칙 식별 |

스키마 외에 런타임 조건도 검증해야 한다. 이벤트 ID는 `agent_id/stream_id/agent_seq`와 일치해야 하고, 순번은 1부터 시작하는 uint64의 십진 문자열이다. timestamp는 UTC와 소수점 일곱 자리로 고정하고 실제 달력 날짜를 확인한다. 규칙 파서는 평가 전에 필드 타입, 대상 이벤트에 그 필드가 있는지, AST 128노드·깊이 12를 검사한다. 증거 목록은 SHA-256 오름차순으로 정렬하고 digest를 한 번씩만 허용한다. 파일 경로는 manifest 입력에서 읽지 않고 digest의 허용 형식을 검증한 뒤 그 값으로 결정한다.

합성 fixture는 실제 수집 자료로 제출할 수 없다. 서명에 쓰는 JSON은 UTF-8, 중복 속성 없음, 안전한 범위의 정수만 허용한다. 큰 카운터는 문자열을 사용한다. 정규화는 RFC 8785를 따른다. Manifest의 SHA-256 식별자와 서명 입력은 다르다. 식별자는 JCS bytes의 digest이며, 서명은 ASCII `SX/MANIFEST/v1`과 0x00, JCS bytes를 차례로 붙인 입력에 ECDSA P-256/SHA-256을 적용한다. 분리 서명의 실제 바이트는 IEEE P1363의 64바이트 `r || s`다. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)

Phase 1에서 검증한 범위는 스키마의 통과·거부 예시와 테스트 벡터다. 실제 탐지 평가, 사슬 검증, 패키지 해제, X.509 신뢰와 폐기 판정은 후속 구현 항목이다. [Phase 1 검증 기록](../docs/validation/phase-1.md)
