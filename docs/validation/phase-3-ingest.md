# Phase 3 JetStream과 PostgreSQL 등록 워커

Windows 10 Education x64 빌드 19045에서 .NET SDK 10.0.404, NATS Server 2.15.3, PostgreSQL 17.12를 사용한다. 애플리케이션은 NATS.Net 3.4.1과 Npgsql 10.0.4를 lockfile로 고정한다. PostgreSQL Windows 배포 바이너리는 EDB의 공식 SHA-256과 대조했다. [NATS 릴리스](https://github.com/nats-io/nats-server/releases/tag/v2.15.3) · [EDB 배포 체크섬](https://get.enterprisedb.com/postgresql/postgresql-17.12-3-windows-x64-binaries.zip.sha256)

## 확인 경계

```mermaid
flowchart LR
    A["Windows 재생 큐"] -->|"mTLS 전송"| R["실습 수신기"]
    R -->|"event ID + 본문 SHA-256"| J["JetStream 파일 스트림"]
    J -->|"PubAck"| R
    R -->|"배치 확인"| A
    J -->|"durable pull"| W["등록 워커"]
    W -->|"이벤트·순번·격리 결과 커밋"| P["PostgreSQL"]
    W -->|"커밋 후 소비 확인"| J
```

1. 수신기는 등록한 장치와 합성 이벤트 계약을 확인하고 브로커에 발행한다. 메시지 키에 이벤트 ID와 canonical 본문의 SHA-256을 함께 쓰므로, 브로커는 동일한 본문의 재전송을 제거하면서 변경된 본문은 별도 입력으로 보존한다.
2. 수신기는 PostgreSQL에 이미 커밋된 ID·본문 해시를 확인하고, 아직 등록되지 않은 이벤트만 JetStream에 보낸다. PubAck가 도착하면 `broker-accepted` 또는 `broker-duplicate`를 반환한다. 에이전트는 해당 이벤트의 암호화 본문을 보관한다. 전송에 실패한 배치는 같은 본문으로 재시도한다. 실습 브로커는 `sync_interval: always`로 시작한다. [NATS 디스크 동기화](https://docs.nats.io/learn/clustering/replication-and-r3)
3. 워커는 영속 pull consumer와 명시적 ACK를 사용한다. PostgreSQL에서 등록된 stream 상태 행을 잠근 뒤 이전 해시와 다음 순번을 확인하고, 새 이벤트와 stream 위치를 같은 트랜잭션에 저장한다. `synchronous_commit=on`으로 커밋한 후 브로커의 소비 확인 응답까지 기다린다. [NATS .NET 소비 확인](https://nats-io.github.io/nats.net/documentation/jetstream/consume.html)
4. DB에 이미 있는 ID와 digest가 일치하면 다시 저장하지 않고 소비를 확인한다. 같은 ID와 다른 digest나 잘못된 해시, 계약에 맞지 않는 입력은 브로커 세대·순번·digest·사유를 격리 테이블에 커밋한 뒤 확인한다. 구문 오류 입력의 원문은 격리 테이블에 담지 않는다. 선행 사건이 빠진 순번은 일시적으로 확인을 보류하고 지연 재전달을 요청한다.
5. 에이전트는 후속 요청에서 ID·해시가 일치하는 `committed-duplicate` 응답을 받아 해당 본문을 해제한다. 배치 응답에 브로커 저장 확인, 검역 또는 충돌이 함께 들어오면 해당 이벤트는 큐에 보존한다. SQLite 수신 경로는 SQLite 커밋 뒤 `committed`를 반환한다.
6. `POST /agent/v1/events:commits`는 이벤트 본문 없이 등록된 에이전트의 ID·SHA-256 쌍을 최대 500개 조회한다. 전송과 같은 mTLS·폐기 검사를 적용한다. 조회는 JetStream 발행을 거치지 않으며 등록이 확인되지 않은 건에는 `not-committed`를 반환한다.

## 실습 범위

한 workspace의 실습 스트림 하나가 대상이다. 기본 JetStream은 최대 64 MiB, 15,000개, 24시간과 신규 쓰기 거부 한도를 사용한다. 전용 PostgreSQL은 등록과 검역을 맡는다. 브로커와 PostgreSQL은 임시 loopback 서비스이며 시험마다 전용 DB와 비관리자 역할을 만든다. 브로커 데이터가 비어 있는 저장소로 교체되는 장애를 검증했다. 운영 서빙과 물리 장치의 전원 차단은 별도 실험 범위다.

## 2026-12-07 검증 결과

| 상황 | 확인한 결과 |
| --- | --- |
| 브로커 중단 중 전송 | PubAck가 오지 않아 에이전트가 대기 중인 합성 레코드 4건을 모두 보존했다. |
| PubAck 직후 브로커 강제 종료 | PostgreSQL 저장 건수는 0인 상태에서 JetStream이 재시작 후 파일에 저장된 레코드 4건을 모두 복구했다. |
| PostgreSQL 트랜잭션 실패 | 테스트 trigger가 상태 갱신을 거부하자 이미 삽입한 이벤트도 롤백됐다. DB 순번과 브로커의 연속 소비 확인 위치는 모두 0이었다. |
| DB 커밋 직후 소비 확인 누락 | 첫 이벤트가 DB에 저장된 상태에서 소비 확인을 생략했다. 재시작한 워커가 같은 사건을 중복으로 처리한 뒤 고유 이벤트 4건과 소비 확인 위치 4를 확인했다. |
| PubAck 후 브로커 저장소 교체 | 최초 전송에서 4건이 로컬에 남았다. 첫 이벤트의 DB 커밋 확인만 받아 큐에서 1건을 해제했다. 이전 DB 스키마에 저장된 이 행을 보존한 채 세대 정보를 추가했고, 빈 저장소로 브로커를 시작한 뒤 남은 3건을 같은 바이트로 재전송했다. 최종 등록 4건의 원문을 대조했다. |
| 이벤트 ID 충돌과 형식 오류 | 같은 ID에 다른 본문을 발행하면 새 브로커 메시지로 저장됐고 워커가 원래 행을 보존하며 충돌 1건을 격리했다. 같은 충돌 입력의 재전송은 JetStream 중복 응답으로 확인했다. 형식 오류 1건도 격리한 뒤 소비 확인했다. |
| 선행 레코드 지연 | 6번을 5번보다 먼저 발행하자 워커가 확인을 보류했다. 5번이 들어온 뒤 6번이 재전달됐고 DB 순번이 6으로 진행됐다. |

NATS.Net 3.4.1의 `EnsureSuccess()`는 정상적인 중복 PubAck에도 예외를 던진다. 수신기는 브로커 오류, 기대 stream 이름과 저장 순번을 별도로 검증하고 중복 여부를 에이전트에 반환한다. .NET 잠금 복원과 빌드, 기존 SQLite 수신 모드의 mTLS 회귀 검증도 통과했다. [NATS.Net 3.4.1 구현](https://raw.githubusercontent.com/nats-io/nats.net/v3.4.1/src/NATS.Client.JetStream/NatsJSExtensions.cs)

## 2026-12-08 포화 중 커밋 조회 검증

JetStream을 네 건으로 제한하고 에이전트에서 다섯 건을 보냈다. 신규 발행은 HTTP 503이었지만, 자동 커밋 조회가 PostgreSQL에 등록된 네 건을 확인해 큐에서 비웠다. 미등록 한 건의 암호화 본문은 남았다. 브로커 중단 상태에서 수신기를 다시 시작해 마지막 커밋을 조회했고, 브로커 복귀 뒤 발행도 재개했다. 중복 조회 키와 등록 범위 밖의 이벤트 ID를 거부했다. SQLite와 PostgreSQL로 조회 결과를 대조하고, 폐기된 인증서는 열린 TLS 연결에서도 조회를 거부했다.

전송이 HTTP 408·429·503으로 거절되면 `send-lab`이 커밋 조회를 한 번 시도한다. 조회가 성공하면 확인된 본문을 해제하고 `confirmed`, `not_committed`, `quarantined`, `conflicts` 중 해당 수치를 출력한다. 원래 전송 실패의 종료 코드는 유지하므로 미등록 이벤트 재전송이 필요하다는 사실을 자동화에서 확인할 수 있다. 조회만 실행하려면 아래 명령을 사용한다.

```powershell
dotnet $agent send-lab $spool $endpoint $rootCa $clientCert $clientKey --commits-only
```

## 2026-12-08 수신기와 워커의 브로커 재연결 검증

수신기는 연결이 끊어지거나 발행 확인에 실패하면 이전 스트림 확인을 무효화한다. 다음 발행 전에 현재 브로커의 스트림 이름, subject, 보존 설정을 확인한다. 기본 프로필은 스트림이 사라졌을 때 같은 설정으로 다시 만든다. 등록 워커는 연결이 바뀌면 소비자를 다시 찾아 현재 브로커 세대를 확인한다. 연결 변경이 감지된 상태에서는 이전 메시지의 소비 확인을 보류한다. 브로커 세대가 달라도 PostgreSQL의 중복 여부는 에이전트 이벤트 ID와 본문 해시를 기준으로 판단한다.

첫째 교체 시험에서는 수신기를 그대로 둔 채 빈 브로커에 미커밋 이벤트 세 건을 재전송했다. 저장소가 바뀐 뒤에도 기존 DB 이벤트 한 건을 포함해 네 건 모두 원래 본문으로 한 번씩 등록했다. 이어 수신기와 워커를 모두 켠 채 브로커를 한 번 더 교체했고, 다섯 번째 이벤트와 해시 체인이 이어지는 것을 확인했다. 수동 정리 프로필에서 이미 확인한 브로커가 교체됐을 때는 자동 생성이 거부됐다.

## 2026-12-09 제한된 동시 발행과 등록 배치

수신기는 한 요청의 레코드를 순서대로 JetStream 발행 큐에 넣고, `jetStreamPublishWindow`가 정한 개별 PubAck 묶음을 해당 이벤트 ID·digest와 연결한다. 기본 창은 순서 제어를 사용하는 구성에서 4, 다른 JetStream 구성에서 8이다. 발행 확인이 빠지거나 브로커 연결이 바뀌면 요청을 실패 처리하고 다음 전송에서 스트림을 다시 검증한다. 에이전트는 커밋을 확인한 본문까지 해제한다. [발행 창 비교](live-r09.md#발행-창-비교), [NATS.Net 3.4.1 동시 발행 API](https://github.com/nats-io/nats.net/blob/v3.4.1/src/NATS.Client.JetStream/NatsJSContext.cs#L264)

`postgresRegistrationBatch`의 기본값은 16이다. 워커는 첫 메시지 뒤 이미 준비된 메시지를 가져와 한 트랜잭션에서 이벤트·검역·중복 기록과 연속 순번을 커밋한다. 배치의 각 레코드가 앞 레코드의 해시와 채널 세대를 확인한다. DB 커밋 후에만 소비 ACK를 보내고, 선행 레코드가 빠진 경우에는 지연 재전달을 요청한다. 두 설정의 범위는 1~32이며 1로 이전과 같은 단건 경계를 실험할 수 있다.

복구 시험은 두 번째 PubAck가 수신기에서 유실된 상황을 주입해 동일 저장소의 브로커를 재시작하고 재전송한다. 워커 시험은 마지막 상태 갱신에서 SQL 실패를 주입하고, 별도 실행에서 커밋 직전에 워커 프로세스를 종료한다. 커밋 뒤에는 첫 소비 ACK만 보낸 뒤 종료해 남은 세 건이 재전달되는지 확인한다. 고유 이벤트 수, 원래 순번과 헤드, 브로커의 연속 확인 위치를 대조한다. [부하 및 복구 재현](live-r09.md#재현)

### 다중 행 삽입

워커는 연속 순번과 이전 해시, 채널 세대 확인을 통과한 행을 모아 PostgreSQL 배열 매개변수와 단일 `INSERT … SELECT`로 보낸다. 같은 배치에 중복 입력이 섞이면 중복 조회 전에 검증한 행을 같은 트랜잭션 안에 삽입한다. 등록 결과와 최종 헤드는 트랜잭션 커밋 이후에만 소비 ACK로 이어진다. `postgresInsertRows`는 삽입당 행 수 상한이고 범위는 1~32다. 기본 등록 배치는 최대 16건이라 정상 입력은 한 삽입 명령으로 처리한다. [삽입 계측](live-r09.md#2026-12-09-커밋-알림과-다중-행-삽입)

### 스트림별 발행 순서

`commitStatusDsn`을 설정한 실습 수신기는 PostgreSQL 커밋 위치와 현재 연결의 PubAck로 연속 발행 위치를 계산한다. 동일 등록을 처리하는 수신기 프로세스 하나에서 여러 mTLS 요청이 공유한다. 선행 순번을 기다리는 동안 발행 잠금을 놓으며, 최대 여덟 배치를 1초까지 대기시킨다. 대기 상한에는 HTTP 429, 기한 내 선행 순번이 없으면 HTTP 503과 `Retry-After`를 반환한다.

한 요청에 순번 공백이 있으면 앞쪽의 연속 구간을 발행하고 남은 구간을 다시 평가한다. 발행 실패나 브로커 연결 변경 후 PostgreSQL의 최신 커밋 위치에서 이어 간다. 수신기 재시작 중 대기했던 원본은 에이전트 큐에서 다시 보낼 수 있다. `jetStreamOrderedIngress: false`는 동일한 커밋 조회를 쓰는 계측 대조군 설정이다. DSN이 없는 실습 구성은 브로커 확인 경로를 사용한다.

시험은 후속 요청을 먼저 보내고 수신기를 종료했다. 브로커에 남은 레코드는 0건이었다. 재시작 뒤 선행 요청을 받아 두 레코드를 순서대로 등록했다. 대기 요청 아홉 건, 내부에 공백이 있는 배치와 대기 시간 초과를 시험하고 브로커 순번·등록 헤드·R09 근거를 대조한다. [종단 간 계측](live-r09.md#2026-12-09-발행-순서와-종단-간-지연)

## 재현

저장소 루트 PowerShell에서 실행한다. NATS Server 2.15.3의 실행 파일과 PostgreSQL 17.12 Windows 압축 배포본의 `bin` 경로를 준비한다. 이번 Windows 환경의 PostgreSQL `initdb`는 배포 바이너리 경로에 한글이 있으면 UTF-8 초기화가 실패했다. PostgreSQL 배포본은 ASCII 경로에 풀어 실행했다.

```powershell
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$agentProject = 'src/windows/SentinelX.Agent.Cli/SentinelX.Agent.Cli.csproj'
$receiverProject = 'src/server/SentinelX.LabReceiver/SentinelX.LabReceiver.csproj'
dotnet restore $agentProject --locked-mode
dotnet restore $receiverProject --locked-mode
dotnet build $agentProject -c Release --no-restore
dotnet build $receiverProject -c Release --no-restore
py -3 -m venv .cache/central
.cache/central/Scripts/python.exe -m pip install -r tests/integration/requirements-jetstream.txt
$agent = 'src/windows/SentinelX.Agent.Cli/bin/Release/net10.0-windows/SentinelX.Agent.Cli.dll'
$receiver = 'src/server/SentinelX.LabReceiver/bin/Release/net10.0/SentinelX.LabReceiver.dll'
$nats = (Get-Command nats-server).Source
$postgresBin = 'C:/local-tools/pgsql/bin'
.cache/central/Scripts/python.exe tests/integration/check_jetstream_ingest.py (Get-Command dotnet).Source $agent $receiver $nats $postgresBin
.cache/central/Scripts/python.exe tests/integration/check_commit_receipts.py (Get-Command dotnet).Source $agent $receiver $nats $postgresBin
.cache/central/Scripts/python.exe tests/integration/check_broker_trim.py (Get-Command dotnet).Source $agent $receiver $nats $postgresBin
```

수신기 설정에서 `database`를 `null`로 두고 `jetStreamPort`를 실습 NATS 포트로 지정한다. `commitStatusDsn`에 PostgreSQL 수신기 DSN 파일 경로를 설정한다. 전용 계정에는 `sentinelx_lab` 사용 권한과 `stream_state`, `events`, `quarantine` 조회 권한, `ingress_conflicts`에 대한 INSERT 권한이 필요하다. 워커의 DB 초기화를 먼저 마친다. 이 경로를 생략하면 수신기는 브로커 저장 상태만 반환하며 에이전트 본문을 해제하지 않는다. 에이전트와 수신기를 함께 갱신한다.

별도 프로세스에서 `dotnet $receiver worker SETTINGS.json DSN_FILE`을 실행한다. 테스트가 사용하는 `--commit-one-without-ack`는 첫 DB 트랜잭션을 커밋하고 소비 확인을 생략한다. 빈 브로커로 시작할 때 이전 세대와 같은 순번을 받아도 에이전트 순번·이벤트 ID는 동일하게 유지한다. 자동 만료를 끈 정리 프로필은 기존 브로커 세대에 묶이며, 새 저장소를 사용할 때 별도 운영 복구가 필요하다. [브로커 정리 프로필](recovery-and-replay.md#jetstream-포화-복구)
