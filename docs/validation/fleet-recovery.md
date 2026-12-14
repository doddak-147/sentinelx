# 다중 에이전트와 단절 복구 검증

2026-12-13 KST · Windows 10, 합성 이벤트, loopback mTLS, JetStream 파일 저장과 PostgreSQL 동기 커밋. 관련 요구사항은 SX-01/02/03/05/06/11/12/16, 위협은 TM-02/04/05/06/08/09/10/20이다.

## 재현

저장소 루트에서 [로컬 빌드와 의존성](local-pipeline.md)을 먼저 준비한다. 아래 경로 변수는 [등록 검증 절차](phase-3-ingest.md#재현)와 같다. 시험은 임시 인증서, DB, 브로커와 암호화 큐를 자체 생성한다.

```powershell
python tests/integration/check_commit_receipts.py $dotnet $agent $receiver $nats $postgresBin
python tests/integration/check_live_correlation.py $dotnet $agent $receiver $nats $postgresBin
python tests/integration/check_outage_recovery.py $dotnet $agent $receiver $nats $postgresBin
python tests/integration/check_outage_recovery.py $dotnet $agent $receiver $nats $postgresBin --full
python tests/integration/check_fleet.py $dotnet $agent $receiver $nats $postgresBin
python tests/integration/check_process_graph.py $dotnet $agent $receiver $nats $postgresBin
```

## 전송 재개와 큐

통합 실행기 `tools/verify_local.py`에 `--full-outage`를 추가하거나 수동 GitHub Actions 실행에서 `full_outage`를 선택하면 축소 시험 대신 10분 단절 시험을 실행한다. 아래 측정값은 로컬 실행 결과다. 두 경로 모두 VM 관측용 프로그램을 빌드하며 Sysmon 설치와 ETW 세션 시작은 수행하지 않는다.

`init DB 2147483648`은 새 큐의 대기 암호문 예산을 2 GiB로 정한다. 인자를 생략하면 기존 실습 기본값인 32 MiB를 사용한다. `storage DB`는 SQLite DB·WAL 크기, 남은 디스크, 미확인 건수·암호문 바이트를 반환한다. 암호문 예산의 70%와 90%에서 주의와 높은 사용량을 표시한다. 남은 공간이 1 GiB 미만이면 새 이벤트를 저장하기 전에 중단한다. 원본 북마크는 저장과 함께 전진한다. 커밋된 암호문은 해제하고, 최근 1,024건의 확인 메타데이터를 유지한다. SQLite 파일의 빈 페이지를 재사용하므로 논리적 대기량과 물리 파일 크기를 각각 확인한다.

```powershell
dotnet $agent storage $spool
dotnet $agent drain-lab $spool $endpoint $rootCa $clientCert $clientKey 900
```

`drain-lab`은 한 연결을 재사용해 대기열이 비거나 지정한 초 단위 기한이 끝날 때까지 전송한다. 전송 응답에 미확인 건이 있거나 HTTP 408·429·503을 받으면 제출한 배치의 커밋 상태를 조회한다. ID와 해시가 일치하는 등록 확인을 받은 건만 해제한다. 연결 실패·타임아웃·미확인 상태와 일시적인 SQLite 쓰기 잠금은 지수 백오프와 무작위 지연으로 재시도한다. 지연 상한은 5초이며 서버가 더 긴 Retry-After 초를 반환하면 그 값을 우선한다. 검역·충돌은 암호문을 남기고 중단한다. 단발 전송과 조회는 기존 `send-lab`과 `--commits-only`로 재현한다.

축소 시험은 1,200건 단절 후 200건을 추가한다. 전체 시험은 수신기를 10분간 중지한 상태에서 100 EPS로 60,000건을 저장하고, 수신기를 시작해 3,000건을 추가한다. 단절 구간의 각 해시, 등록 순번·고유 ID·마지막 체인 헤드, 미확인 바이트와 검역 수를 대조한다. 브로커 정리는 DB 처리 증거와 소비 ACK가 모두 있는 구간에만 수행한다.

첫 전체 시험에서 새 이벤트 쓰기와 수신 확인이 경합해 SQLite 잠금 오류가 발생했다. 기존 큐를 여는 경로는 읽기 트랜잭션으로 전환하고 확인 행 인덱스, 잠금 대기와 재시도를 추가했다.

### 2026-12-13 전체 복구 실측

수정 후 `--full`을 처음부터 다시 실행했다. 수신기·브로커 시작 직전부터 대기열이 소진될 때까지를 복구 시간으로 측정했다. 이후 PostgreSQL의 등록 데이터와 SQLite에서 단절 종료 시 읽어 둔 해시를 순번별로 대조했다.

| 측정 항목 | 관측값 |
| --- | ---: |
| 수신기 단절 시간 | 601.46초 |
| 단절 중 저장한 이벤트 | 60,000건 |
| 단절 종료 시 미확인 암호문 | 76,118,905바이트 |
| 같은 시점의 SQLite DB / WAL | 129,634,304 / 4,556,752바이트 |
| 복구 중 신규 수집 | 3,000건 |
| 전송기 재시도 | 103회 |
| 복구 시간 | 260.17초 |
| 최종 등록 / 고유 이벤트 ID | 63,000 / 63,000건 |
| 단절 구간 해시 일치 | 60,000 / 60,000건 |
| 브로커 순번 불일치 / 검역 | 0 / 0건 |
| 최종 미확인 암호문 | 0바이트 |

양쪽의 최종 체인 헤드도 일치했다. 이번 합성 입력은 [P04](../../TEST_PLAN.md)의 2 GiB 예산과 복구 기한 600초를 충족했다. 2 GiB 전체를 채우는 시험과 P04의 10,000 EPS 순간 부하 시험은 별도로 남아 있다. [R09 지연 실험](live-r09.md)은 독립적인 실행이다.

## 충돌과 대기 기한

본문 제출에서 이미 커밋된 ID의 해시가 다르면 원본은 보존하고 `ingress_conflicts`에 이벤트 ID, 양쪽 해시와 관측 시각을 기록한다. 같은 제출 ID·해시는 중복 저장하지 않는다. 감사 트랜잭션 실패 시 HTTP 503을 반환한다. 커밋 조회만 한 경우는 본문 제출 증거에 포함하지 않는다. 워커에 직접 도달한 충돌은 기존 `quarantine`에서 확인한다.

선행 순번이 빠져 대기에 들어간 시점부터 1초의 취소 기한을 공유한다. 발행 잠금 재획득·브로커 확인·PostgreSQL 재조회에도 적용한다. 요청 전체에는 5초의 별도 상한이 있다. 회귀 시험은 3초간 상태 테이블을 잠그고 잠금이 풀리기 전에 503이 돌아오는지 검사한다. 취소 처리와 응답 전송에는 추가 시간이 들 수 있다.

## 다중 에이전트와 하트비트

`fleet` 입력은 최대 32개의 등록을 담은 JSON 배열이다. 예시는 경로를 실행 디렉터리에서 해석한다. 등록마다 다른 에이전트 ID, 인증서 지문, 스트림 ID, 고정 loopback 포트와 PostgreSQL DB를 사용한다. `settings` 안의 `commitStatusDsn`과 `workerDsn`은 같은 DB를 가리킨다. `liveRule`은 Sysmon 실시간 분석을 선택할 때 지정한다.

```json
[
  {"settings":"lab-a/receiver.json","workerDsn":"lab-a/worker.key","liveRule":"contracts/rules/sysmon-lab-sequence.v1.json"},
  {"settings":"lab-b/receiver.json","workerDsn":"lab-b/worker.key","liveRule":"contracts/rules/sysmon-lab-sequence.v1.json"}
]
```

```powershell
dotnet $receiver fleet $manifest
# 각 에이전트 터미널에서 해당 등록으로 실행
dotnet $agent heartbeat-lab $spool $endpoint $rootCa $clientCert $clientKey --watch
```

`heartbeat-lab`은 단발 또는 10초 간격으로 전송한다. 수신기는 같은 mTLS 등록과 폐기 정책을 확인하고 최대 2 KiB의 정해진 필드만 받는다. `fleet-health` JSON은 5초 간격이다. 시작 직후나 재시작 직후의 하트비트는 `unknown`, 마지막 수신 후 30초가 지나면 `stale`로 표시한다. 에이전트가 보고한 수집 성공 시각·상태·북마크 공백 횟수·큐 사용량과 서버에서 확인한 인증서 만료 시각을 구분한다. 북마크 공백 횟수는 관측한 단절 건수다. 개별 유실 이벤트 수는 알 수 없다.

`registered_eps`는 직전 표본부터 커밋한 고유 이벤트 수를 경과 시간으로 나눈 값이다. `broker_unacknowledged`는 스트림 마지막 순번과 연속 ACK 위치의 차이다. `analysis_lag`는 등록 위치와 분석 위치의 차이다. 마지막 등록 및 분석 배치 수행 시간은 ms로 표시한다. 확인할 수 없는 값은 null이다. 상태는 프로세스 메모리에 보관한다.

| 상태 필드 | 순번과 시각 |
| --- | --- |
| `publication_confirmed` | 이 수신 프로세스가 확인한 가장 큰 브로커 발행 순번, 해당 에이전트 순번, 브로커 세대, 전진 시각 `advanced_at` |
| `database_commit` | PostgreSQL에서 조회한 에이전트 커밋 순번과 관측 시각. 같은 순번의 커밋 완료를 현재 워커가 관측했으면 `advanced_at`을 함께 표시 |
| `consumer_ack` | 브로커 세대와 소비자 생성 시각, 조회한 연속 ACK의 브로커 순번, 조회 시각. 같은 세대·소비자에서 순번이 올라간 첫 표본을 `advance_observed_at`에 표시 |

발행 재전송에서 같은 순번을 확인해도 전진 시각은 그대로 유지한다. 재시작 직후나 세대가 바뀐 첫 표본에는 이전 전진 시각을 추정하지 않는다. 브로커의 ACK 순번은 검역이나 중복 소비 확인을 포함할 수 있다. 서로 다른 세대의 브로커 순번이나 ACK 순번과 에이전트 순번을 빼서 적체를 계산하지 않는다. 통합 시험에서는 발행·DB 커밋이 600일 때 검역 메시지를 처리한 소비 ACK가 같은 브로커 세대의 순번 601인지 관찰했다.

`reused_validations`와 `full_validations`는 프로세스 시작 이후 각 등록 워커의 검증 재사용 횟수와 전체 검증 횟수다. 브로커 재전달도 표본에 포함된다. [검증 재사용과 부하 실측](fleet-performance.md)

상태 수집기는 PostgreSQL과 JetStream 조회를 동시에 시작하고 각 조회에 4초 제한을 둔다. `database_probe`와 `broker_probe`에는 결과 상태와 해당 조회가 끝난 시각이 들어간다. DB 잠금으로 조회가 만료된 시험에서 DB 커밋 위치는 알 수 없었고, 같은 표본의 브로커 ACK는 601이었다. 잠금을 해제한 뒤 다음 DB 상태가 복구됐다. [상태 회귀](../../tests/integration/check_fleet.py)

두 등록이 하나의 NATS 서버를 공유한 시험에서 A는 3건 후 포화로 503을 반환했다. B는 연결 두 개의 순서가 바뀐 요청을 포함해 600건을 등록했다. 각 스트림의 순번 역전은 0건이었고 R09 탐지는 각각 1건과 200건이었다. 중복 등록, 다른 등록의 이벤트와 하트비트, 잘못된 JSON을 거부했다. 32개 동시 등록의 성능과 전체 브로커 장애 격리는 별도 검증 대상이다.

### 발행 응답 유실 후 수신기·브로커·워커 재시작

미커밋 한도를 4로 둔 등록에 8건을 제출했다. 2번 발행 응답 유실을 주입한 뒤 브로커에 원본 4건, DB 등록 0건, 소비 ACK 0건을 확인했다. 같은 저장소로 브로커와 수신기를 재시작하고 동일 배치를 다시 제출하자 429가 반환됐으며 브로커에는 4건이 유지됐다. 이어서 등록 워커가 4건을 커밋하고 첫 메시지만 ACK한 뒤 종료하도록 했다. 동일 배치를 다시 제출하면 처음 4건은 기존 커밋으로 확인하고 뒤 4건을 발행했다. 워커 재시작 뒤 한 브로커 세대에서 최종 8건의 원본 바이트와 헤드, 소비 ACK 순번 8을 확인했다. 중복 ID·검역·순번 불일치는 각각 0건이었다.

```powershell
python tests/integration/check_receipt_restart.py $dotnet $agent $receiver $nats $postgresBin
```

### 연결 유지 중 브로커 스트림 교체

발행 전과 응답을 확정하기 전에 동일한 연결에서 스트림 생성 시각을 다시 확인한다. 스트림 이름이 같아도 세대가 바뀌면 수신기가 503을 반환하며 발행 확인 위치를 올리지 않는다. 워커도 가져온 메시지를 PostgreSQL에 등록하기 전에 스트림 세대를 확인한다.

합성 실습에서 6번 이벤트의 브로커 저장을 확인하고 수신기의 응답 처리를 잠시 지연시켰다. 그 사이 브로커 프로세스와 수신기를 유지한 채 테스트용 스트림만 같은 이름으로 교체했다. 진행 중인 요청과 반복 재전송은 503을 반환했고 새 스트림의 저장 건수는 0이었다. DB는 기존 5번 헤드를 유지했고 미커밋 6번 레코드는 에이전트 큐에 원본 그대로 남았다. [통합 회귀](../../tests/integration/check_broker_trim.py)

### 수신기 재시작과 소비자 교체

보존 프로필의 수신기는 시작과 재연결 때 PostgreSQL의 브로커 생성 시각을 읽는다. 새 DB에는 초기 스트림을 준비하고 워커가 바인딩을 커밋할 때까지 발행을 보류한다. 기존 바인딩이 있고 원래 브로커를 사용할 수 없으면 신규 발행을 보류하고 커밋 조회를 유지한다. 빈 브로커에서 수신기를 다시 띄운 시험에서 신규 요청은 503, 이전 5번 영수증은 기존 커밋, 미커밋 6번은 에이전트 큐 보존으로 확인했다. [재시작 회귀](../../tests/integration/check_broker_trim.py)

새 보존 등록에 `jetStreamEpoch`을 지정하면 32자리 소문자 GUID가 물리 스트림과 발행 subject에 들어간다. 소비자의 내구 이름에는 스트림의 생성 시각이 들어간다. 같은 스트림의 소비자를 다시 만들더라도, 워커는 DB 커밋 뒤 ACK를 보내기 전에 세대와 소비자 생성 시각을 확인한다. 합성 시험에서 기존 워커가 9번을 커밋한 뒤 소비자를 바꾸자 새 소비자의 ACK 위치가 0에 머물렀고, 새 워커가 재생한 뒤 9에 도달했다. [소비자 교체 시험](../../tests/integration/check_receipt_restart.py)

물리 세대 식별자는 보존 등록마다 새 값으로 발급하고 재사용을 금지한다. 정리는 DB의 해당 세대에서 증명된 연속 범위를, 같은 세대의 subject에만 적용한다. 이전 설정은 수집·재전송·정리 계획 조회를 지원한다. 실제 정리에는 물리 세대가 포함된 새 보존 등록이 필요하다. 기존 스트림이나 DB 바인딩을 자동으로 변경하는 마이그레이션은 실행하지 않는다. [JetStream 스트림과 소비자](https://docs.nats.io/concepts/jetstream)

## 규칙 서명과 비교

합성 입력용 예제 묶음은 [횟수](../../contracts/rules/lab-extended/count.rule.json), [서로 다른 PID 수](../../contracts/rules/lab-extended/distinct.rule.json), [조상 프로세스](../../contracts/rules/lab-extended/ancestor.rule.json) 세 규칙이다. 위의 `check_process_graph.py`는 이 파일을 임시 폴더에 복사하고 실습 키를 생성해 서명한 뒤, 횟수 임계값을 3에서 4로 올려 다시 서명한 버전과 비교한다.

```powershell
dotnet $receiver rule-sign $rules $privatePem
dotnet $receiver rule-verify $rules $publicSec1
dotnet $receiver rule-compare $settings $dsn $oldRules $newRules
```

폴더에서는 `*.rule.json`을 ID순으로 정렬하고 각 규칙의 정의를 포함한 배열을 JCS로 정규화한다. 서명 입력은 ASCII `SX/RULE-PACK/v1`과 NUL 한 바이트 뒤에 붙인 32바이트 SHA-256이다. 서명은 ECDSA P-256·SHA-256과 64바이트 P1363 형식을 사용한다. 서명 파일은 폴더의 `pack.sig` 또는 단일 파일 경로에 `.sig`를 붙인 새 파일이다. 별도 신뢰 경로의 65바이트 비압축 SEC1 공개키를 설정의 `trustedRuleKey`로 지정하면 분석·증거 내보내기·실시간 분석과 이력 조회에서 검증한다. 키 설정을 생략한 실습 경로는 기존 서명 없는 규칙을 지원한다.

`rule-compare`는 공개키 고정을 요구한다. 한 번 읽은 DB 스냅샷에서 두 묶음을 평가하고 규칙 ID와 순서가 있는 근거 순번으로 추가·제거·유지 결과를 구한다. 평가 예산을 초과하면 비교를 중단한다. 아래 확장 연산은 이벤트 시간 재생과 [확장 실시간 분석](live-windows.md)에서 사용한다.

```json
{
  "count":{"type":"process.start","where":{"op":"exists","field":"process.pid"}},
  "at_least":3,"distinct_by":"process.pid","group_by":["agent_id","boot_id"],"within_seconds":12
}
```

`match`에서 `distinct_by`를 생략하면 각 이벤트를 센다. 1~600초의 양쪽 경계를 포함하는 창 안에서 최근 2~32개의 근거를 반환한다. 그룹 상한은 2,048개, 보관 근거 상한은 8,192개다. 동일 값은 최근 사건으로 교체한다. 조건을 만족하는 각 후속 사건에 대해 새 근거 집합을 만든다.

```json
{
  "event":{"type":"file.create","where":{"op":"exists","field":"payload.scope"}},
  "ancestor":{"op":"eq","field":"process.pid","value":100},"max_depth":2
}
```

조상은 같은 부팅과 수명에서 생성 시각이나 소스 GUID로 확인한 연결만 최대 8단계까지 따른다. 화면용 그래프의 노드 제한을 적용하기 전의 관계를 사용한다. 225건의 그래프 입력에서 독립 계산한 횟수·고유값 근거와 일치했고, 늦게 등록된 부모 4번과 파일 2번을 연결했다. JSON 공백과 키 순서를 바꾼 서명 검증은 통과했다. 다른 공개키와 잘린 서명은 거부했다. 서명 후 임계값만 변경하면 검증, 분석, 버전 비교가 모두 중단됐다.
