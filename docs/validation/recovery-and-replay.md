# 장기 운전, 수집 복구, 탐지 재분석

2026-12-08 KST · SX-02, SX-06, SX-12, SX-16 · T02, T06, T12, T16 · TM-04, TM-05, TM-06

## 부팅 상태 정리

다른 부팅의 관측 시각이 기존 부팅의 마지막 이벤트보다 규칙 창과 30초 지연 허용 시간의 합을 초과해 앞서면, 기존 부팅의 상관분석 버퍼를 정리한다. 정리된 부팅 ID는 PostgreSQL에 별도로 저장한다. 해당 ID의 새 이벤트가 들어오면 `retired-boot`로 기록하며, 원본 이벤트와 이미 확정된 탐지는 유지한다. 버퍼와 정리 ID는 분석 체크포인트와 함께 커밋한다.

합성 시험에서 기존 부팅에 이어 66개 부팅의 R09를 계속 탐지했다. 이후 워커를 재시작하고 오래된 부팅 이벤트를 넣자 별도 재검토 사유를 저장했다. 여러 부팅이 한 분석 창에 몰려 최대 활성 상태 수를 초과하면 `boot-limit`이 유지된다.

## 북마크 유실 후 수집 재개

공백으로 상태가 바뀐 마지막 전송 순번을 확인하고 승인된 장치에서 명령을 실행한다. 한 SQLite 트랜잭션에서 공백 순번, 이전 채널 세대, 이전 원본 레코드 ID와 새 세대를 기록하고 커서를 초기화한다. 다음 채널 조회는 보존되어 있는 첫 일치 레코드부터 시작한다. 전송 순번, 스트림 ID 및 해시 체인은 이어진다. 합성 파일 모드는 시험을 위해 기존 커서보다 뒤의 원본 레코드부터 이어 읽는다.

```powershell
dotnet $cli sysmon-recover $spool $confirmedGapSequence
dotnet $cli sysmon-channel $spool $policy
```

이미 처리된 공백 순번이나 현재 공백과 다른 순번은 거부한다. SQLite 수신기와 PostgreSQL 등록 워커는 직전 `bookmark-lost` 상태와 이전 세대를 검증한다. 종전 세대의 후속 이벤트는 SQLite에서 충돌 응답을 받고, PostgreSQL에서는 `source-epoch-mismatch`로 검역된다. 합성 검증에서 15건의 서명된 체인과 세대 전환을 확인했다. 실제 Sysmon 채널의 삭제·롤오버 후 재개는 승인된 Windows VM 실측 대기다. [Sysmon 검증](sysmon.md)

## JetStream 포화 복구

전용 임시 실습 설정에서 `jetStreamRetainUntilTrim: true`와 `jetStreamMaxMessages: 4`를 사용했다. 이 프로필에서는 자동 만료 없이 보존하며, 등록 워커가 첫 커밋 전에 PostgreSQL을 현재 브로커 스트림의 생성 시각에 연결한다. 유지보수 명령은 소비자의 ACK 위치 이내에서 PostgreSQL이 등록·검역·중복 확인을 완료한 연속 구간만 확인한다. 한 번에 최대 5,000개 순번을 검토한다. [JetStream 소비 위치](https://docs.nats.io/learn/monitoring/jetstream-health) · [시퀀스 경계 정리 API](https://nats-io.github.io/nats.net/api/NATS.Client.JetStream.Models.StreamPurgeRequest.html)

```powershell
dotnet $receiver broker-trim $settings $dsn
dotnet $receiver broker-trim $settings $dsn --apply
```

첫 명령이 정리 가능한 경계를 출력하면 두 번째 명령으로 실습 브로커에 적용할 수 있다. 설치된 운영 서버의 설정을 바꾸기 위한 명령은 아니다. 시험에서는 네 건이 차면 다섯 번째가 HTTP 503을 받았다. 커밋 후 ACK 전에는 정리 대상이 0건이었다. 네 건의 ACK를 확인하고 정리한 뒤 다섯 번째를 재전송하여 PostgreSQL에 다섯 건과 마지막 해시를 대조했다. ACK가 있어도 DB에 처리 증거가 없는 순번 앞에서 정리를 중단하는 경우도 확인했다.

이미 연결된 수신기에서 빈 브로커에 재연결하는 시험도 실행했다. 수동 정리 프로필은 비교할 기존 스트림 세대를 보존하고 새 세대의 자동 생성을 거부했다. [브로커 재연결 검증](phase-3-ingest.md#2026-12-08-수신기와-워커의-브로커-재연결-검증)

## R09 이력과 범위 재분석

```powershell
dotnet $receiver live-history $settings $dsn $r09Rule $findingId
dotnet $receiver live-history $settings $dsn $r09Rule $findingId $afterSeq
dotnet $receiver live-replay $settings $dsn $r09Rule $firstSeq $lastSeq
```

이력 조회는 현재 근거와 변경 직전·직후 상태, 변경을 유발한 순번을 최대 200개씩 반환한다. 재분석은 실시간 체크포인트가 도달한 등록 순번을 양 끝 포함 최대 10,000개 읽는다. 같은 부팅 ID·ProcessGuid·PID의 범위 내 시각에서 규칙 창만큼 앞뒤로 확장하여, 시작 순번보다 먼저 등록된 Sysmon 실행·종료·파일·연결 근거를 인덱스로 조회한다. 이 문맥은 최대 10,000건이며 요청 데이터와 합한 크기가 24 MiB를 초과하면 범위를 줄이도록 오류를 반환한다.

근거의 등록 순번 중 최댓값이 요청 범위에 든 오프라인 탐지를 반환한다. 실시간 쪽은 최초 트리거 또는 근거 변경 순번이 범위에 들어온 탐지를 선택하고, 요청 끝 순번 당시의 근거를 이력에서 복원한다. 변경이 여러 건이면 `latest_revision_in_range`에 범위 안의 마지막 변경 순번과 사유를 표시한다. `context_event_count`는 평가에 추가된 등록 건수다. 두 비교 기준에 차이가 생기면 결과에 표시한다. 탐지와 체크포인트 조회는 읽기 전용이다.

회귀 시험은 13~16번 재분석에서 범위 앞의 12번 시작 이벤트를 찾아 근거 `12 → 13 → 15`가 실시간 탐지와 같음을 확인했다. 8번만 요청했을 때 앞서 등록된 파일·연결을 찾아 `8 → 7 → 6`의 근거 순서를 복원했다. 120초 경계의 시작 이벤트와 기존 DB의 인덱스 마이그레이션을 검증했으며, 평가 문맥에만 포함된 과거 탐지는 결과에서 제외했다. 체크포인트가 커버하지 않은 범위와 존재하지 않는 탐지 ID는 거절했다. [R09 변경 이력](live-r09.md)

15~16번을 조회했을 때 최초 트리거 14번의 탐지를 찾아 근거 `12 → 13 → 15`를 비교하고, 16번 프로세스 종료를 변경 사유로 반환했다. 15번까지만 조회한 결과에는 이후의 변경이 반영되지 않았고, 16번만 조회하면 실시간 근거 변경을 표시했다.

2026-12-09 KST에 `coverage`를 추가했다. 평가에 쓰인 등록 순번 구간의 직전 수집 상태와 요청 끝까지의 상태 이력을 조회한다. 구간에 수집 공백·접근 거부·기타 가용성 오류가 있으면 `partial`을 표시한다. 그 구간에서 관측에 의존하는 미탐지 판정은 `insufficient-coverage`로 반환하고, 이미 근거가 갖춰진 탐지는 함께 보여준다. 상태가 없으면 `unknown`이며, 이력이 한도를 초과하면 잘림을 표시한다.

합성 Sysmon 파이프라인에서 순번 14만 요청했을 때 직전 13번의 `bookmark-lost`를 복원했다. 15번의 읽기 성공과 직전 `operator-resume`를 같은 보고서에서 확인했고 그 범위의 관측 공백을 유지했다. 12번 시점에는 이후의 공백이 반영되지 않았다.
