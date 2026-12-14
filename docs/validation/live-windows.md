# 확장 규칙 실시간 검증

관련 요구사항은 SX-05·SX-06·SX-11·SX-12·SX-16이다. 입력은 실습용 합성 이벤트이며 mTLS, 파일 저장 JetStream, 동기 커밋 PostgreSQL을 거친다. 탐지 규칙은 [횟수](../../contracts/rules/lab-extended/count.rule.json), [고유값](../../contracts/rules/lab-extended/distinct.rule.json), [조상](../../contracts/rules/lab-extended/ancestor.rule.json) 예제를 사용한다. 파이프라인 빌드와 로컬 PostgreSQL/NATS 준비는 [로컬 통합 절차](local-pipeline.md)를 따른다.

## 실행과 조회

예제 폴더를 실습 경로에 복사해서 `$pack`으로 지정한다. `trustedRuleKey`가 가리키는 P-256 비압축 SEC1 공개키와 같은 키 쌍의 개인키로 묶음을 서명한다. 검증 키 경로는 수신 설정에 지정한다. 서명 생성 절차와 신뢰 설정은 [규칙 서명 검증](fleet-recovery.md#규칙-서명과-비교)을 참조한다.

```powershell
dotnet $receiver rule-sign $pack $privatePem
dotnet $receiver live $settings $workerDsn $pack
dotnet $receiver live-results $settings $workerDsn $pack
dotnet $receiver live-results $settings $workerDsn $pack $nextCursor
python tests/integration/check_live_windows.py $dotnet $agent $receiver $nats $postgresBin
```

`live-results`는 등록 체크포인트, 확정된 이벤트 시각, 최근 처리 구간의 규칙 상태와 최대 50개의 출력 항목을 반환한다. 조회를 이어가려면 `next_cursor`를 전달한다. 출력 순번을 사용하므로 나중에 확정된 통계가 이전 등록 순번의 이벤트를 근거로 삼는 경우에도 조회에서 누락되지 않는다. 서명된 다른 규칙 묶음은 별도 체크포인트를 생성한다. `fleet`의 `liveRule`로도 같은 묶음을 지정할 수 있다.

## 상태와 범위

- 등록 순서에서 순번이 끊겼으면 분석을 중단한다. 시간 창 내부에서는 이벤트 시각과 등록 순번으로 정렬하며 100ns 단위를 보존한다.
- 시간 경계는 최대 수용 이벤트 시각에서 2초를 뺀 지점까지 전진한다. 더 등록할 항목이 없고 마지막 등록에서 2초가 지나면 나머지를 확정한다. 경계에 포함되는 이벤트가 늦게 도착하면 `past-watermark`, 등록 시각보다 5분 넘게 미래인 이벤트는 `future-event-time`으로 기록한다. 출력된 탐지는 유지하며 전체 등록 기록으로 오프라인 재분석할 수 있다.
- 집계는 규칙에 정의된 이벤트 시간 창을 사용한다. 조상은 현재 이벤트의 120초 이전까지의 확인된 수명과 부모 관계를 따라가며 규칙당 최대 8단계다. 관계가 불확실하면 해당 관계를 근거로 탐지하지 않는다.
- 보관 참조는 등록별 묶음당 8,192건, 배치당 새 입력은 최대 512건, 재평가에 읽는 원본은 최대 16MiB다. 필요한 문맥이 지워졌거나 규칙 평가 예산을 초과하면 해당 시간 구간을 `window-budget-exceeded`로 기록한다. 원본은 PostgreSQL에 남는다.
- 단일 Sysmon R09 규칙은 기존 전용 워커와 `live-history`를 사용한다. 확장 규칙 결과는 현재 `live-results`에서 조회한다.

## 검증 결과

등록 순서가 뒤바뀐 부모 이벤트가 지연 허용 범위 안에 도착했을 때 조상 탐지 근거가 순번 3과 2로 구성됐다. 동일 PID가 반복된 입력의 횟수 및 고유값 근거를 각각 확인했다. 늦은 종료 이벤트와 미래 시각은 검토 두 건으로 분리됐으며, 다음 정상 사건에서 집계 탐지 두 건이 이어졌다. DB 상태 갱신 실패 시 체크포인트와 검토 출력이 롤백됐다. 재시작 후 결과의 중복 여부와 조회 위치를 검증했고, 잘린 서명은 분석과 조회에서 모두 거부됐다.
