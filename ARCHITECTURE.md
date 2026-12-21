# SentinelX 아키텍처

기준일: 2026-12-07 KST · 버전: 0.1 · 상태: **설계 초안, 구현 전**

제품 범위는 [PRODUCT_SPEC.md](PRODUCT_SPEC.md), 공격자와 잔여 위험은 [THREAT_MODEL.md](THREAT_MODEL.md), 실제 검증 조건은 [TEST_PLAN.md](TEST_PLAN.md)를 따른다. 아래 버전·자원·주기는 설계 기본값이며 실측 결과가 아니다.

## 1. 설계 결정과 기술 선택

| ADR | 결정 | 근거·대안·재검토 조건 |
| --- | --- | --- |
| A01 | Windows 에이전트와 중앙 API/worker는 C#/.NET 10 LTS | Windows 서비스·Event Log·X.509·ASP.NET Core를 한 언어로 다룸. .NET 10 지원 기간은 공식 자료 확인. 최신 지원 patch를 Phase 1에서 고정. C++ 전체 구현은 수명/메모리 비용, Go는 Windows 연동 중복을 이유로 미선택 |
| A02 | Rust는 Linux 에이전트/eBPF와 독립 증거 verifier에 사용 | OS별 시스템 프로그래밍 및 암호 상호운용 검증에 목적이 있음. Windows collector를 Rust로 다시 구현하거나 초기 C ABI/FFI로 나누지 않음 |
| A03 | TraceEvent adapter + EventLogWatcher/WinEvt API | Microsoft-maintained TraceEvent를 우선 검토하고 필요한 경계에만 SafeHandle/PInvoke. 라이브러리 내부 동작도 설명하고 수명·손실 통계 직접 검증 |
| A04 | 모듈형 중앙 앱: API 프로세스 1개, worker 프로세스 1개 | Identity/Ingest/Detection/Case/Evidence/Response/PKI 모듈. 마이크로서비스·Kubernetes·service mesh 없이 경계 분리. CA signer와 대응 broker만 권한 때문에 분리 |
| A05 | NATS JetStream 파일 저장 + PostgreSQL 17 전용 인스턴스 | 디스크 큐·재생·독립 소비자·backpressure를 실제 검증. PostgreSQL은 트랜잭션·JSONB·분할 테이블·그래프 간선. Kafka/Elasticsearch/Neo4j는 초기 운영 비용상 미선택 |
| A06 | React/TypeScript + Vite 정적 콘솔 | 인증된 API의 근거·수집 상태 표시가 중심. SSR은 불필요. 그래프는 bounded subgraph를 그리는 라이브러리 검토, 보안 추론은 서버에서 수행 |
| A07 | JSON envelope v1, 제한된 DSL, RFC 8785 manifest | 초기 디버깅·독립 재생·서명 상호운용 우선. 대량 전송 압축은 batch 단위. Protobuf 전환은 CPU/대역폭 계측 후 별도 ADR |
| A08 | 에이전트가 HTTPS로 전송, NATS는 내부 전용 | 장치에 브로커 계정·subject 권한 배포 불필요. API에서 mTLS·장치 quota·입력검증. 인터넷에 4222/8222/5432 공개 금지 |
| A09 | mTLS는 전용 Nginx listener에서 종료, 내부 Unix socket으로 전달 | 기존 Nginx HTTPS 활용. 인증서 검증된 ingress와 앱 사이를 명시적 신뢰 경계로 취급. 앱 직접 접근 금지·헤더 덮어쓰기·socket ACL 필수 |
| A10 | 해시 그래프/증거 검증은 자체 설계, 암호 primitive는 라이브러리 | .NET Cryptography/CNG, Rust의 검증된 SHA-256/P-256/AEAD/X.509 라이브러리 평가. primitive나 TLS/X.509 파서의 직접 구현 금지 |
| A11 | 공개 데모는 정제된 replay 전용 별도 빌드/프로필 | CA·장치 수집·실제 대응 모듈은 공개 실행에서 제거. 로컬 5,000 EPS 검증과 서버 자원 한도를 분리 |

버전은 고정 파일·lockfile·컨테이너 digest로 기록한다. OS·패키지 지원성과 라이선스, CVE를 Phase 1에서 다시 확인한다. PostgreSQL 17은 기존 프로젝트와 도구 경험을 재사용하기 위한 기준이며 기존 DB 서버를 공유한다는 뜻은 아니다.

참고: [.NET 수명주기](https://learn.microsoft.com/lifecycle/products/microsoft-net-and-net-core), [TraceEvent 소스](https://github.com/microsoft/perfview/tree/main/src/TraceEvent), [PostgreSQL 17 분할 테이블](https://www.postgresql.org/docs/17/ddl-partitioning.html). 라이브러리 선택의 최종 승인 조건은 실제 OS 프로토타입과 보안 검증 통과다.

## 2. 구성과 신뢰 경계

```mermaid
flowchart LR
    subgraph Host[승인된 장치]
        OS[ETW / Event Log / Sysmon 또는 auditd / eBPF]
        C[최소 권한 수집 broker]
        A[정규화 · 로컬 큐 · 전송 worker]
        L[서명 checkpoint · 암호화 spool]
        B[실습 전용 대응 broker]
        OS --> C --> A --> L
        L --> A
    end
    A -->|HTTPS mTLS / outbound| I[전용 Nginx ingress]
    I -->|ACL 보호 Unix socket| API[ASP.NET Core API]
    API -->|publish / durable ACK| Q[NATS JetStream]
    Q --> W[파티션 worker · inbox · 정규화 · 탐지]
    W --> DB[(PostgreSQL)]
    DB --> O[outbox publisher]
    O --> Q
    W --> E[암호화 증거 저장소]
    UI[React 콘솔] -->|HTTPS 사용자 세션| API
    API --> DB
    CA[격리된 CA signer] -->|승인된 CSR / 발급 결과| API
    API -->|agent poll / 서명 ticket| A
    A -->|ACL IPC / 고정 타입만| B
    V[독립 Rust verifier] -->|읽기 전용 검증| E
```

에이전트 outbound만 허용하고 인터넷에서 PC의 수신 포트를 열지 않는다. 중앙에서 전달 가능한 것은 버전이 고정된 정책·규칙·인증서 갱신 결과·한정 대응 ticket이며 임의 프로그램이나 스크립트를 전송할 수 없다. 수집 broker와 대응 broker는 독립 실행 파일·계정/ACL·IPC endpoint를 사용한다.

브라우저, 에이전트, ingress, CA, queue, DB, 증거 저장소, 격리 VM은 다른 신뢰 영역이다. 내부 네트워크에 있다는 이유로 입력 검증·권한 확인을 생략하지 않는다. 서버 root와 호스트 관리자에 대한 한계는 THREAT_MODEL에 명시한다.

## 3. 이벤트 데이터 흐름과 계약

### 3.1 정상 경로

1. Collector가 허용 provider/channel에서 이벤트를 읽는다. 비동기 콜백에서는 필요한 바이트를 제한 크기로 복사하고 핸들을 해제한다. 해시 계산·네트워크·DB 작업을 콜백에서 하지 않는다.
2. adapter가 개인정보 필드를 제거하고 source metadata와 quality를 붙인다. 승인된 lab evidence 프로필에서만 별도 원본 바이트를 암호화 보관한다.
3. 로컬 단일 writer가 `agent_seq`를 부여하고 event record·원본 참조·다음 북마크를 하나의 SQLite 트랜잭션에 durable commit한다. 그 후에만 source 북마크를 전진시킨다. 별도 파일에 북마크를 먼저 쓰지 않는다.
4. 전송 worker가 동일 event ID와 바이트로 batch 재전송한다. API는 TLS identity·장치 등록 상태·서명 checkpoint·schema·quota를 확인한다.
5. API가 검증한 이벤트의 SHA-256을 계산하여 `Nats-Msg-Id=<event_id>:<payload_hash>`로 publish하고 PubAck를 받은 항목만 accepted로 답한다. batch 일부 실패는 항목별로 응답한다. PubAck 전 성공 응답 금지.
6. durable pull consumer가 이벤트를 받는다. DB 트랜잭션에서 inbox/registry·정규화 이벤트·그래프·탐지 상태·alert·outbox·checkpoint를 갱신하고 commit한 뒤 메시지를 ACK한다.
7. outbox publisher가 alert/감사/증거 작업을 publish하고 PubAck 후 전송 표시한다. 중복 전송은 소비자 고유 키로 흡수한다.
8. 에이전트는 브로커 저장 상태를 받은 뒤 로컬 본문을 보존한다. 수신기는 PostgreSQL의 이벤트 ID와 본문 해시를 대조해 커밋 확인을 반환한다. 조회 전용 경로에서도 같은 ID와 해시를 확인할 수 있어, 신규 발행이 포화로 거절돼도 커밋된 본문을 회수하고 순번과 해시 체인을 보존한다.

수집 전 OS 유실과 로컬 durable commit 이전 crash는 이 경로가 복구를 보장하지 않는다. ETW는 재구독으로 과거 사건이 복구되지 않으며 해당 구간을 blind spot으로 남긴다. Event Log도 채널 덮어쓰기가 발생하면 북마크만으로 복원할 수 없다.

### 3.2 Envelope v1

다음은 합성 데이터에 대한 계약 예시이며 실행 코드가 아니다.

```json
{
  "schema_version": 1,
  "event_id": "agent-uuid/stream-uuid/1042",
  "workspace_id": "ws-lab",
  "agent_id": "agent-uuid",
  "stream_id": "stream-uuid",
  "agent_seq": "1042",
  "boot_id": "boot-uuid",
  "event_time": "2026-12-07T01:00:00.1234567Z",
  "observed_at": "2026-12-07T01:00:00.1300000Z",
  "source": {
    "kind": "sysmon", "provider": "Microsoft-Windows-Sysmon",
    "channel": "Microsoft-Windows-Sysmon/Operational",
    "event_code": 1, "event_version": 5,
    "channel_epoch": "epoch-uuid", "record_id": "5001"
  },
  "type": "process.start",
  "process": {
    "entity_id": "proc-uuid", "pid": 4321,
    "created_at": "2026-12-07T01:00:00.1234567Z",
    "source_guid": "sysmon-process-guid",
    "image_basename": "SentinelX.Fixture.exe"
  },
  "quality": {"identity": "source-confirmed", "loss": "none-observed", "clock": "estimated"},
  "data_class": "synthetic",
  "collection_policy_version": "lab-v1",
  "payload": {"fixture_tag": "SX-S01"},
  "previous_hash": "hex-sha256",
  "record_hash": "hex-sha256"
}
```

- API는 workspace/agent를 인증서에서 결정하고 본문의 동일 필드를 비교한다. 다른 장치/영역으로 주입할 수 없다. `data_class`도 agent 등록 프로필에서 강제한다.
- 순번·원본 record ID 등 64비트 정수는 JSON decimal string, 시간은 UTC RFC 3339 고정 7자리, binary는 base64url, 해시는 소문자 hex. 부동소수점 수치와 중복 JSON key는 서명 대상에서 거부한다.
- `event_time`은 OS 보고 시각, `observed_at`은 에이전트 관측, `received_at`과 `ingested_at`은 서버가 추가하는 파생 필드다. OS 시계와 서버 시계 차이는 별도 기록한다.
- 허용된 타입별 payload schema를 사용한다. 알 수 없는 provider 버전은 bounded dead-letter로 보존하고 `unsupported-schema` 상태를 표시한다. 누락 필드를 0/빈 문자열로 채워 정상으로 만들지 않는다.
- 단일 이벤트 원문 상한 64 KiB, batch 최대 500건 또는 압축 전 1 MiB 중 먼저 도달한 값. 압축 body도 최대 1 MiB, 서버 해제 상한 1 MiB·비율 20배·처리 deadline 2초를 적용한다. ingress 전송 body limit와 앱 해제 limit를 모두 검증한다.
- 원본 record ID는 채널 clear/rotation 이후 재사용될 수 있다. channel epoch와 bookmark validity를 확인한다. 탐지한 reset은 새로운 epoch·gap 사건을 생성한다. reset을 확인할 수 없으면 source identity를 불확실하게 표시한다.
- stream은 agent 재시작·인증서 갱신·OS 재부팅에도 유지한다. 큐 DB가 유실되면 순번을 재사용하지 않고 관리자 재등록으로 새 stream을 열고 이전 chain 단절을 기록한다.

### 3.3 동일성과 provenance

같은 source callback의 재처리는 `(agent_id, source_kind, channel_epoch, source_record_id)`로 로컬 중복을 제거한다. ETW는 전역 지속 record ID가 없으므로 동일 payload/time 해시로 무조건 제거하지 않는다. callback에 부여한 seq가 spool에 기록된 이후의 전송 멱등성만 보장한다.

이 source 중복 제거는 채널 epoch와 record identity를 확인한 경우에만 적용한다. reset 여부가 불확실하면 새 source epoch와 불확실 상태를 부여해 실제 새 사건이 과거 ID와 충돌해 삭제되지 않게 한다. 필요 시 중복 후보를 남기는 편을 선택하고 확정적인 중복 제거로 표시하지 않는다.

Sysmon과 ETW가 같은 프로세스 생성을 관측한 것은 서로 다른 증거 이벤트다. event ID를 합치지 않고 process entity의 별칭으로 연결한다. 조건이 불충분하면 candidate edge를 남기며 확정된 parent/actor로 사용하지 않는다. 이벤트 텍스트가 같더라도 별개의 실제 실행은 유지한다.

## 4. Windows 네이티브 에이전트

### 4.1 프로세스 경계

| 구성 | 역할 | 권한/제한 |
| --- | --- | --- |
| `SentinelX.Agent.Cli` | 설정 검사, 로컬 상태, fixture replay, 명시적 등록 요청 | 일반 사용자로 동작 가능한 경로 제공, 보안 설정 자동 변경 없음 |
| `SentinelX.Agent.Service` | 정규화·프로세스 식별·큐·전송·정책 적용·heartbeat | 전용 virtual service account, 본인 데이터/키만 접근, 관리자 토큰으로 전체 실행하지 않음 |
| `SentinelX.Collector.Broker` | ETW session 제어, 허용 Event Log와 시스템 설정 읽기 | provider별 필요한 권한만. kernel session에 더 높은 권한이 필요하면 명시적 설치 옵션; 범용 파일/프로세스 RPC 없음 |
| `SentinelX.Response.Broker` | 고정 fixture 종료·파일 격리·복원 | 기본 미설치/비활성, lab VM만. 별도 IPC·로컬 arm, 일반 수집 broker에 응답 권한 없음 |
| SQLite spool | record·sequence·bookmark·delivery·checkpoint | WAL, single writer, synchronous FULL 기준; 자체 저장소 ACL·행별 AEAD. 키는 CNG/DPAPI로 보호 |

Named Pipe는 서비스 SID ACL, 원격 접속 거부, peer PID/token 확인, framing·message type·크기·timeout을 검증한다. collector가 반환할 수 있는 데이터와 broker가 수행할 수 있는 동작을 타입별 allowlist로 고정한다. collector IPC로 파일 경로 임의 읽기·임의 ETW provider enable·임의 레지스트리 쓰기를 요청할 수 없다.

고권한 ETW 옵션 없이 실행하면 Sysmon/Event Log 권한 내에서 동작하고 `coverage=degraded`를 표시한다. Event Log Readers 그룹으로 모든 Security 로그를 읽을 수 있다고 가정하지 않는다. 채널 ACL·감사 정책·서비스 토큰을 실제 VM에서 확인한다. Sysmon 설치는 에이전트에 포함하지 않고 사용자가 관리하는 사전 조건이다.

### 4.2 실행과 복구

시작 시 설정 서명·기한, 등록 상태, key ACL, spool 무결성, 디스크 여유, OS/provider 지원을 검사한다. 마지막 유효한 서명 정책은 최대 24시간의 관측 유예 동안만 유지하며 만료 후 민감 수집을 멈추고 heartbeat만 시도한다. 대응 ticket은 오프라인 캐시로 실행하지 않는다.

collector callback → bounded channel 8,192건 → spool writer → batch sender 구조다. channel 초과는 원인별 drop 계수·seq 범위 추정·시각을 자체 health ledger에 기록한다. 64 KiB 최대 이벤트를 전부 메모리에 적재하지 않도록 메모리 바이트 예산 32 MiB도 적용한다. 실제 채널 용량은 측정 후 조정한다.

spool 기본 상한 2 GiB, 세그먼트/DB page 회수 여유 포함 디스크 free 1 GiB 미만이면 `storage-critical`. 70%에서는 전송 batching과 수집 프로필을 조정하고, 90%에서는 정책에 명시된 저우선 선택 센서만 중단하며, 가득 차면 추가 수집을 멈추고 데이터 공백을 알린다. ACK 전 사건을 조용히 지우지 않는다. 별도 16 MiB health 예약 영역을 두되 이것도 실패하면 서버 heartbeat 부재로 장애를 알린다.

개인 PC 부팅 지연을 줄이기 위해 지연 시작과 제한된 scan을 사용한다. 설치/업데이트는 서명된 패키지를 로컬 관리자가 설치하고, Phase 1에는 중앙 원격 self-update 기능을 두지 않는다.

## 5. OS 이벤트 수집

### 5.1 Windows 수집 행렬

| 소스 | 초기 대상 | 구현·복구 | 제약과 검증 |
| --- | --- | --- | --- |
| ETW | Kernel process start/stop, image metadata; 세부 provider는 OS별 capability probe로 고정 | TraceEvent session controller/consumer, 세션 이름은 SentinelX 전용, 재시작 시 소유 세션만 정리 | 짧은 프로세스·buffer pressure·consumer 중단, EventsLost/RealTimeBuffersLost 등 통계 차분. 손실 이벤트 식별은 보장 못 함 |
| Sysmon Operational | 1 생성, 5 종료, 3 네트워크, 11 파일 생성, 12/13/14 레지스트리, 22 DNS, 4/16 상태·구성, 255 오류 | EventLogWatcher 또는 WinEvt subscription, provider+event version adapter, 채널 북마크 저장 | 3은 기본 비활성일 수 있음. 이미지 로드 7은 noise 때문에 기본 제외. 수집 설정 해시·실제 enabled 여부 확인 |
| Security | 4688/4689 프로세스, 4625 실패 로그온, 4719 감사정책, 1102 로그 clear | 별도 명시적 opt-in, 필요한 필드만 선택·계정 가명화 | 감사 정책·권한 필요. 4688 command line은 별도 정책이 필요하고 민감하므로 기본 미수집 |
| System | SCM 7045 서비스 설치, 7036 상태 등 선택 이벤트 | provider와 event code를 함께 검증 | OS/언어별 메시지 문자열 파싱 대신 이름 있는 필드 사용; 부재를 미발생으로 확정하지 않음 |
| PowerShell Operational | lab 한정 4104 메타데이터/허용 marker | 개인 PC 기본 비활성 | ScriptBlock 전체 업로드 금지. 수집되지 않는 인자는 규칙에서 unknown |
| 무결성 센서 | 승인 파일/레지스트리/서비스/설정 | watcher는 힌트, 주기 재검사로 보완 | 실시간 전체 디스크 감시/커널 minifilter/driver는 범위 밖 |

Sysmon이 ETW와 Event Log에 더해지는 별도의 OS event bus라고 설명하지 않는다. Sysmon이 생성한 이벤트를 Windows Event Log 채널에서 소비하는 구조다. Sysmon 구성은 읽기 전용 확인이 기본이며 자동 설치/교체하지 않는다.

현재 Sysmon CLI는 네이티브 Event Log 조회로 지정 채널 또는 EVTX를 읽고 큐와 읽기 위치를 원자적으로 커밋한다. 재개 시 동일 쿼리에서 북마크의 레코드 ID와 XML 해시를 확인한다. 그래프는 같은 부팅 범위에서 `ProcessGuid`와 PID의 일치를 확인하고, 생성 근거가 부족하거나 서로 충돌하면 미해결 관계를 반환한다. 이벤트 시간 분석과 증거는 등록된 데이터 분류를 전달한다. [어댑터 범위와 검증 결과](docs/validation/sysmon.md)

북마크 유실 뒤 운영자가 마지막 공백 순번을 지정하면 이전 세대와 원본 위치를 남긴 채 새 채널 세대를 연결한다. 전송 스트림과 해시 체인을 유지하며, 수신 저장소는 바로 앞의 공백 이벤트와 기존 채널 세대에 이어지는 전환만 등록한다. [복구 절차](docs/validation/recovery-and-replay.md)

Event Log subscription은 bookmark 다음 record부터 시작한다. 북마크 invalid, log cleared, query result stale를 별도 처리한다. 유효한 보존 구간부터 bounded backfill하고 손실 범위가 불명확하면 unknown을 남긴다. 앱 crash 이후 동일 record가 다시 와도 로컬 source key와 중앙 event ID로 중복 효과를 방지한다.

ETW 세션의 buffer count/size/flush는 초기 64 KiB·32~128 buffer·1초 flush 후보로 측정한다. 고정 정답으로 취급하지 않는다. 활성 세션 통계와 자체 callback queue drop을 구분하고 권한 부족으로 통계조차 읽지 못하면 unknown이다.

근거: [ETW 모델과 손실 통계](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing), [Sysmon 이벤트·구성](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Event Log 구독](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events), [북마크](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events).

### 5.2 Linux 확장

auditd adapter는 기존 audit daemon을 대체하지 않는다. 승인된 lab VM에서 auditd dispatcher plugin/지원 socket 출력을 사용하고, 기존 로그를 읽는 fallback은 inode·rotation·offset을 기록한다. audit netlink의 주 daemon 자리를 탈취하지 않는다. `SYSCALL/EXECVE/PATH/CWD/EOE`를 audit serial+node로 결합하며 2초 미완성 timeout 뒤 partial 상태를 남긴다. EXECVE 인자와 CWD는 기본 제거하고 승인된 lab marker만 허용한다.

Rust eBPF 센서는 BTF와 CO-RE 지원을 검증한 kernel에서 `sched_process_exec`, `sched_process_exit` 및 제한된 파일 관측 tracepoint를 읽는다. libbpf-rs + 작은 C BPF 프로그램을 우선 후보로 정하고 Phase 1 호환성 spike에서 고정한다. kernel verifier를 통과한 읽기 전용 관측만 수행하고 LSM 강제·패킷 변경·보안 우회는 하지 않는다. 필요한 CAP_BPF/CAP_PERFMON 및 경우에 따른 추가 권한은 kernel·정책별로 probe하며 무조건 root fallback하지 않는다.

ring buffer reservation 실패와 userspace backlog를 별도 계량하고, event loss가 있는 상태에서 전체 실행 순서를 보장한다고 주장하지 않는다. process identity는 boot ID+PID namespace inode+PID+start time, 파일은 mount namespace+device+inode+generation 가능한 필드를 사용한다. auditd/eBPF는 다른 provenance로 보존하고 단정적 dedup을 하지 않는다. container 전체 지원은 별도 지원표로 제한한다.

근거: [Linux audit userspace](https://github.com/linux-audit/audit-userspace), [Linux BPF ring buffer](https://www.kernel.org/doc/html/latest/bpf/ringbuf.html). 실제 지원 kernel/BTF/capability 조합은 Phase 7에서 시험한 버전만 명시한다.

## 6. 관계 그래프·무결성·정책

### 6.1 그래프 식별과 질의

노드는 endpoint, process, file, registry-object, service, network-endpoint다. 간선은 `spawned`, `created`, `modified`, `connected-to`, `resolved`, `changed-setting`이며 각각 근거 event ID, 시각, source, confidence를 가진다. 시간상 가까움만으로 `caused`를 부여하지 않는다. 사용자 실명은 노드로 만들지 않고 필요 시 scope별 pseudonymous SID만 연결한다.

프로세스 키는 `(agent, boot_id, source ProcessGuid)`를 우선하고 ETW는 `(boot_id, pid, creation timestamp/start key)`를 쓴다. service 시작 시 OS boot marker와 이전 상태를 비교하고 boot identity가 불확실하면 새 boot ID와 불확실 상태를 만든다. GetProcessTimes로 확인할 수 없는 종료 프로세스는 ETW/Sysmon 근거를 사용하되 취득 실패를 숨기지 않는다. PID만으로 서로 다른 사건을 연결하지 않는다.

parent는 source parent GUID나 부팅 ID·PID·시작 시각이 확인된 경우 직접 연결한다. parent PID만 있고 child 생성 시각에 부합하는 부모 생명주기가 유일하면 추론 관계를 반환한다. 30초 지연 대기 뒤 미해결 parent를 남기고, 후속 이벤트로 수정한 간선에는 근거를 연결한다. 센서 간 alias 결합은 boot/PID/생성 시각/이미지 근거가 모두 부합할 때만 한다. 애매하면 별개로 둔다.

PostgreSQL adjacency tables와 recursive CTE를 사용하고 depth ≤8, 노드 ≤200, 간선 ≤500, 질의 timeout 1초를 기본으로 한다. UI에서 잘린 그래프와 생략 수를 표시한다. arbitrary full graph 질의를 허용하지 않는다.

Phase 3 실습에서는 단일 합성 stream의 등록 이벤트를 읽기 전용 PostgreSQL 스냅샷에서 조회해 순번별 그래프를 계산한다. 프로세스와 파일 생성·네트워크 관측을 연결하고, 정확한 시작 근거가 있는 관계를 단일 수명 후보로 추론한 관계와 구분한다. 명확한 근거를 못 찾은 관계는 별도 사유로 반환한다. 다중 센서 통합과 adjacency 저장은 실제 수집 데이터와 함께 검증한다. [프로세스 그래프 검증](docs/validation/phase-3-graph.md)

### 6.2 무결성 검사

관리자가 승인한 lab 디렉터리, 특정 설정 파일, 서비스 설정, 레지스트리 키의 baseline을 서명·버전 관리한다. 최초 관측값을 자동으로 정상 baseline으로 승격하지 않는다. baseline 후보 → 검토 → 활성화 → 변경 이력의 경로를 둔다.

파일은 SHA-256, size, stable file ID, last-write, owner/ACL digest, 허용하면 Authenticode 상태를 기록한다. reparse point/symlink를 따르지 않고 handle의 최종 경로·volume/file ID를 확인한다. 해시 전후 메타데이터가 바뀌면 `unstable`로 최대 2회 재시도 후 unknown 처리한다. 동일 크기/mtime를 내용 동일 증거로 사용하지 않는다. 100 MiB 이상 파일은 예산/정책으로 제외 또는 별도 작업하고 제외 사실을 남긴다.

FileSystemWatcher/registry notification은 누락 가능한 힌트다. 15분 재검사와 1초 debounce를 기본으로 하고 bounded scan queue와 10 MiB/s 읽기 예산으로 개인 PC 부하를 제한한다. 삭제·접근 거부·장치 없음·미지원·변경 중을 구분한다. 파일 해시와 실제 행위자 연결은 actor event가 있을 때만 하며 snapshot diff만으로 원인 프로세스를 만들지 않는다.

### 6.3 보안 정책 평가

초기 읽기 전용 점검은 방화벽 프로필, 자동 업데이트 설정, Defender 등 보호 상태의 지원 API 결과, 디스크 암호화 상태, 고급 감사 설정, Sysmon 구성 적합성, 에이전트 인증서/키 ACL, 수집 신선도 8종이다. Defender 보호 여부는 등록된 다른 백신과 OS edition 때문에 unknown/not-applicable일 수 있다.

결과는 `pass/fail/unknown/not-applicable`, observed_at, valid_until, policy_version, evidence_event_ids, reason_code를 가진다. 권한 부족은 fail이 아니라 unknown이다. 15분마다 평가하고 30분 이상 오래된 결과는 stale 표시한다. 특정 규제의 인증·법률 준수를 보장한다고 표현하지 않으며 내부 기술 기준선 평가로 명시한다. 설정을 자동 변경하지 않는다.

## 7. 자체 규칙·상관분석 엔진

### 7.1 DSL과 평가

YAML 입력을 strict JSON AST로 변환한다. YAML tag/alias와 중복 key를 거부한다. 규칙에는 ID·semver·상태·severity·required_fields·required_sources·selection·condition·window·group_by·suppression·ATT&CK·false_positives·test_ids를 넣는다. custom DLL, JavaScript, PowerShell, SQL, 외부 네트워크 enrichment를 평가 경로에 넣지 않는다.

연산은 typed equals/in/prefix/suffix/contains/CIDR/range/exists/boolean, 제한된 regex, count/distinct-count, sequence, ancestor-match다. unknown 비교는 3값 논리로 처리하며 `not(unknown)`은 true가 아니다. regex는 .NET NonBacktracking 가능 패턴만 허용하고 길이 256자·입력 4 KiB·평가 예산을 적용한다. AST ≤128노드·깊이 ≤12, window ≤10분, sequence ≤5단계, group cardinality와 active partial match 상한을 검증한다.

필드/type 기반 index → 후보 규칙 → 조건 평가 → 근거 집합 → suppression/dedup → alert 순서다. rule budget 초과는 판정 없음이 아니라 engine-health 사건이며 해당 규칙을 격리한다. signed rule pack의 content hash를 고정하고 hot reload 시 schema lint·fixture·shadow replay를 통과한 버전만 atomic 전환한다. 활성 윈도의 중간에 규칙을 섞지 않고 기존 버전 state를 TTL까지 유지한다.

```yaml
id: SX-R09
version: 1.0.0
status: lab-validated-only
required_sources: [sysmon]
required_fields: [process.entity_id, event_time]
group_by: [agent_id, boot_id, process.entity_id]
sequence:
  - type: process.start
    where: {fixture_tag: SX-S01}
  - type: file.create
    where: {file.scope: approved-lab}
  - type: network.connect
    where: {network.scope: lab-sink}
within_seconds: 120
severity: medium
attack: []
```

이는 DSL 의도를 설명하는 합성 예시다. `fixture_tag`는 실습 진위 확인용이고 일반 탐지 조건으로 위장하지 않는다. 실제 R09는 executable origin/프로세스 동일성/승인된 sensor 필드로 조건을 정의하고 fixture tag를 판정 조건에서 제거한 positive/negative 쌍도 검증한다. 단순 파일+연결 조합을 특정 ATT&CK technique 완전 탐지라고 매핑하지 않는다.

### 7.2 R01~R12 규칙 계획

| ID | 조건/필수 데이터 | 해석·대조군·ATT&CK |
| --- | --- | --- |
| R01 | 비허용 baseline 파일 내용/ACL 변경 | 정책 위반; 승인된 새 baseline은 제외, ATT&CK 미매핑 |
| R02 | Run/RunOnce/Startup 경로 변경, Sysmon 12/13/14 또는 무결성 | T1547.001 관련 관측; 설치 프로그램도 정상 변경 가능 |
| R03 | 새 서비스 설치/실행 파일 경로 변경, SCM/설정 snapshot | 관련 T1543.003 후보; 승인된 설치·업데이트 대조 |
| R04 | 수집 감사 정책 변경/로그 clear, 4719/1102 | 관련 T1562.002 후보; 관리자 정비와 구분, 합성 clear 이벤트도 별도 표시 |
| R05 | 승인 파일의 실행 이미지 서명·해시 기준 불일치 | 신뢰 정책 위반; 서명 없음만으로 malware 판정 금지 |
| R06 | 정해진 실패 로그온 threshold, 가명화한 4625 필드 | T1110 관련 후보; 공격 성공/암호 추측 여부 확정 불가, 공유 NAT 주의 |
| R07 | 센서 중단/구성 축소/오래된 heartbeat | 가시성 저하 health alert; 원인을 공격으로 확정하지 않음 |
| R08 | 명시적으로 수집한 lab PowerShell 실행/인자 패턴 | T1059.001 관련 관측; 일반 PowerShell 실행 자체는 고심각도 금지 |
| R09 | 같은 process가 user-writable 기원 실행 → 파일 생성 → lab sink 연결, 120초 | 복합 행위 후보; 단일 technique 미매핑, 단계 누락/다른 process 음성 |
| R10 | 파일 생성 → 그 파일을 참조하는 autorun 변경, 120초 | T1547.001 관련 상관; path 해석과 actor provenance 필수 |
| R11 | 조상 프로세스가 만든 fixture 자식에서 서로 다른 파일 20개/10초 변경 | 대량 변경 행위 후보; 정상 빌드/백업 대조, T1486 성공 탐지로 주장 금지 |
| R12 | 실패 로그온 5회/60초 → 같은 가명 계정의 성공 1회/120초 | T1110 관련 후보; 성공은 별도 opt-in 4624 필요, 다른 계정/세션 음성 |

R02/R10의 Run key 실제 변경은 VM에서만 수행하고 테스트 종료 시 즉시 복원한다. R04 로그 clear와 R06/R12 인증 실패는 실제 PC에서 만들지 않고 합성 fixture를 기본으로 한다. ATT&CK ID·기술 버전·조회일·수집 필요조건·부분 지원을 rule pack에 고정하고 폐기된 ID를 CI에서 검출한다. [T1547.001](https://attack.mitre.org/techniques/T1547/001/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/)은 분류 근거이며 규칙 정확도의 보증이 아니다.

### 7.3 시간·순서·상태

같은 agent를 한 파티션 owner가 처리한다. source 시간과 서버 수신 시각을 모두 보존하고 live 모드는 event-time 최대값에서 30초를 뺀 watermark로 window를 확정한다. 60초 source idle 시 서버 진행 시각으로 idle 처리를 하되 해당 source를 inactive로 표시한다. 재접속 batch가 과거 사건이면 기존 live watermark를 되돌리지 않는다.

미래 5분 초과 timestamp, 갑작스러운 boot clock jump, source 간 skew는 quarantine/clock-uncertain으로 분리한다. unknown clock이 필요한 sequence는 고신뢰 판정하지 않는다. `agent_seq`는 수집 순서이며 실제 발생 순서가 아니다. 같은 event_time은 `(event_time, source_priority, event_id)`로 안정 정렬한다.

30초보다 늦은 데이터는 원본/이벤트 저장은 유지하고 `late`를 표시한다. live 결과를 조용히 수정하지 않고 별도 `analysis_run_id`의 bounded backfill/replay로 후보와 정정 이력을 만든다. 알림 ID는 `hash(workspace, rule_hash, analysis_mode, sorted_evidence_ids)`로 결정한다. replay 결과는 live 알림과 분리하며 비교 화면에서 판정 집합을 대조한다. 동일 입력과 고정된 watermark/clock policy로 재생해야 동일성이 성립한다.

R01~R12의 완성된 양성 조건은 필요한 근거가 도착하면 즉시 평가하고 alert를 발행한다. watermark는 상태 정리·지연 포함 범위·윈도 최종화를 정하며 모든 alert를 30초 대기시키는 장치가 아니다. 부재를 근거로 하는 규칙을 추가한다면 window 확정 전 경보를 내지 않고 별도 지연 SLO를 정한다. count/sequence의 같은 occurrence는 `(rule,agent,group,window-anchor)` suppression key로 한 alert에 묶고 추가 근거는 revision으로 보존한다. 첫 근거·변경 근거와 수신/처리 순서 trace도 저장한다. live 동작 재현은 이 원래 arrival trace를 포함하고, 전체 event-time 정렬 offline 분석은 별도 mode로 비교한다. 서로 다른 mode의 결과가 항상 같다고 주장하지 않는다.

partial match·집계·suppression state와 consumer checkpoint는 alert/inbox와 같은 DB 트랜잭션으로 저장한다. 프로세스 중단 시 cache를 폐기하고 DB checkpoint에서 복원한다. cache만 갱신한 뒤 ACK하지 않는다. 임계 상한은 agent별 10,000 active groups, rule당 1,000 partial matches, 최대 10분 TTL 후보이며 초과 시 eviction 수·영향 rule·시간을 health event에 남긴다. eviction을 미탐 0으로 계산하지 않는다.

로컬 R09 범위 재분석은 동일 부팅과 ProcessGuid·PID를 키로 하는 PostgreSQL 인덱스에서 선행 문맥을 조회한다. 인덱스 시각은 100 ns 자리까지 유지하는 고정 길이 UTC 문자열이다. 요청 범위의 개별 프로세스에 규칙 창을 적용하고, 종료 이벤트도 가져와 행위 귀속에 반영한다. 실시간 쪽은 범위 안의 최초 탐지와 근거 변경에서 비교 대상을 찾는다. 실시간 체크포인트가 커버한 요청 끝의 상태를 이력에서 복원한다. [범위 재분석 검증](docs/validation/recovery-and-replay.md#r09-이력과-범위-재분석)

범위 재분석은 수집 상태의 순번 인덱스를 사용해 평가 범위 직전 상태와 범위 내 변화를 조회한다. 공백 또는 접근 실패가 들어 있으면 일반적인 미탐지 판정을 관측 부족으로 바꾸고 보고서에 원인 순번을 남긴다. 조회 상한은 실시간 체크포인트가 커버한 요청 끝이다.

watermark는 파티션 전체가 아니라 `(agent, boot, source)`별로 관리한다. 여러 source가 필요한 규칙은 활성 필수 source watermark의 최솟값을 사용하고 idle/미지원 source는 결과의 coverage에 명시한다. 한 장치의 잘못된 시계가 같은 파티션의 다른 장치 window를 닫게 하지 않는다. 단일 이벤트 처리 비용이 병목이면 같은 파티션의 최대 500건·최대 50ms 단위로 DB 트랜잭션을 묶되 각 사건의 안정 정렬과 상태 전이를 유지한다. checkpoint·alert·outbox가 batch commit 경계 밖에서 먼저 확정되면 안 된다.

## 8. 메시지 큐·내구성·대용량 처리

Phase 3 실습 경로의 등록 워커는 단일 fixture stream을 PostgreSQL에 저장한다. 분석 파티션과 outbox는 이후 확장한다. [JetStream 수신 경로](docs/validation/phase-3-ingest.md) · [프로세스 그래프 검증](docs/validation/phase-3-graph.md)

현재 실시간 R09는 별도 워커가 등록된 Sysmon 스트림을 최대 128건씩 확인한다. 상태, 탐지, 근거 변경 이력, 재검토 사유와 체크포인트를 한 PostgreSQL 트랜잭션으로 저장한다. 흡수할 수 있는 순서 역전은 부팅별 최대 관측 시각에서 30초로 제한하고, 그 밖의 기록은 순번과 사유를 남긴다. 활성 버퍼는 최대 8,192건이다. 규칙 창과 지연 허용 시간이 모두 지난 부팅의 버퍼를 정리하고 해당 부팅 ID를 남긴다. 기존 근거가 종료 기록과 충돌하면 같은 탐지 ID에서 유효한 대체 근거를 채택하거나 재검토 상태로 바꾸고, 이전 근거와 변경 원인이 된 이벤트를 보존한다. [실시간 복원과 부하 검증](docs/validation/live-r09.md) · [복구 및 재분석](docs/validation/recovery-and-replay.md)

실습 확장 규칙 워커는 등록된 사건을 한 배치 최대 512건씩 읽고 등록별·규칙 묶음별 시간 경계를 유지한다. 최대 사건 시각보다 2초 이전까지 확정하며, 새 등록 없이 2초가 지나면 대기 중인 사건을 확정한다. 횟수와 고유값 집계는 규칙의 이벤트 시간 창을 사용하고, 조상 추적은 120초 안의 확인된 프로세스 수명과 간선만 사용한다. 이벤트 참조·탐지·검토·처리 위치를 한 동기 커밋으로 저장하며 `live-results`는 증가하는 출력 순번으로 조회한다. [확장 규칙 검증](docs/validation/live-windows.md)

등록 커밋은 같은 트랜잭션에 빈 PostgreSQL `NOTIFY`를 포함한다. R09 워커는 전용 `LISTEN` 세션을 연 뒤 등록 DB를 조회하고, 유휴 상태에서 알림이나 최대 200 ms의 조회 기한까지 기다린다. 연결이 끊기면 재구독하고 커밋된 체크포인트부터 조회한다. 알림 본문에는 이벤트, 순번, 장치 ID를 포함하지 않는다. [PostgreSQL LISTEN](https://www.postgresql.org/docs/17/sql-listen.html) · [PostgreSQL NOTIFY](https://www.postgresql.org/docs/17/sql-notify.html)

### 8.1 Stream과 소비자

내부 subject는 `sx.v1.events.<workspace>.<partition>`, `sx.v1.alerts.<workspace>`, `sx.v1.audit.<workspace>`, `sx.v1.evidence.<workspace>`다. partition은 안정 hash(agent_id) mod 16이며 매핑 버전을 기록한다. 초기에는 worker 하나가 16개를 맡고 scale-out 시 lease+fencing으로 파티션 소유권을 옮긴다. 한 파티션의 동시 갱신을 막는 DB advisory lock/lease generation을 commit마다 검증한다.

JetStream file storage·Limits retention·explicit ACK durable pull consumer를 사용한다. 일반 큐 설정은 MaxAge 24시간, 전용 local MaxBytes 32 GiB, MaxMsgSize 64 KiB, duplicate window 10분, MaxAckPending 2,000, batch pull 최대 500, AckWait 30초, MaxDeliver 5 후보로 고정·검증한다. 메시지당 압축은 하지 않고 API batch를 해제해 개별 publish한다.

MaxAge/Bytes가 소비 전 자료를 제거할 수 있으면 보장 범위가 깨진다. 따라서 `DiscardNew`로 byte 상한 초과 publish를 실패시키고 API는 accepted를 반환하지 않는다. age 만료 전 oldest-unprocessed age 1시간에서 경고·6시간에서 ingress throttle, 12시간에서 전체 수집 수락 중단과 복구 우선 모드로 전환한다. 24시간을 넘긴 queue 중단은 내구성 보장 밖이며 유실을 기록한다. 장기보존 큐나 복제본으로 포장하지 않는다.

내구성 기준 프로필은 NATS `sync_interval: always`와 PostgreSQL `synchronous_commit=on`을 요구한다. PubAck만으로 기본 설정의 즉시 fsync를 가정하면 안 된다. 버전별 설정 지원·전원 장애 실험·성능 비용을 확인하고, 완화된 fsync 프로필의 성능을 내구성 기준 성능으로 보고하지 않는다. [NATS의 quorum과 disk sync 구분](https://docs.nats.io/learn/clustering/replication-and-r3)을 기준으로 한다. 디스크 장치가 flush를 정직하게 이행한다는 전제와 물리적 디스크 파괴의 한계도 기록한다.

전송/소비는 at-least-once다. NATS duplicate window 밖 재전송, PubAck 응답 유실, DB commit 후 ACK 유실은 다시 도착할 수 있다. inbox의 event ID+payload hash 비교와 DB unique constraint로 효과를 멱등 처리한다. 같은 event ID에 다른 bytes가 오면 충돌 보안 사건으로 격리한다. NATS의 exactly-once 관련 기능을 PostgreSQL까지의 원자성 보증으로 확대하지 않는다.

실습 수신기와 등록 워커는 연결 변경을 확인한 뒤 현재 스트림 설정과 소비자를 검증한다. 기본 프로필은 빈 브로커에서 동일 설정의 스트림을 복구하며, 수동 정리 프로필은 확인한 세대 대신 새 세대에 자동 발행하지 않는다. [브로커 재연결 검증](docs/validation/phase-3-ingest.md#2026-12-08-수신기와-워커의-브로커-재연결-검증)

로컬 수신기는 한 요청의 발행 순서를 유지하며 여러 개별 PubAck를 동시에 기다린다. 순서 제어를 사용하는 구성은 기본 4개, 다른 JetStream 구성은 기본 8개다. 등록 워커는 기본 16건을 한 DB 트랜잭션에 넣고 연속 순번과 헤드를 한 번 갱신한다. DB 커밋 이후 각 최종 결과에 대응하는 메시지를 명시적으로 ACK한다. 응답이 유실되면 동일 이벤트 ID·digest로 재전송하거나, 이미 커밋됐다면 중복으로 소비 확인한다. [배치 구현과 장애 시험](docs/validation/phase-3-ingest.md#2026-12-09-제한된-동시-발행과-등록-배치)

합성 부하 시험에서만 `jetStreamPrefetch`로 DB 커밋이 끝난 배치의 ACK 교환과 다음 배치 인출을 겹칠 수 있다. 워커마다 미리 가져오는 배치는 하나이고, 전달량은 소비자의 `MaxAckPending`과 가져오기 상한의 적용을 받는다. 다음 배치는 직전 확인 작업이 끝난 뒤 스트림과 소비자의 생성 시각 및 연결 개정을 검증하고 등록한다. 연결 변경이나 종료 시 버퍼를 폐기하고 미커밋 메시지는 브로커 재전달로 복구한다. [선행 인출 실측](docs/validation/fleet-performance.md#개별-ack와-선행-인출-및-http-동시성-비교)

등록 검증은 시작 시 스트림 상태 행을 잠근 뒤 입력마다 순서대로 진행한다. 통과한 연속 행을 다중 행 삽입으로 처리한다. 같은 트랜잭션에서 다시 들어온 ID를 조회할 때는 앞에서 검증한 행을 먼저 반영한다. 등록 끝에 삽입할 행이 남으면 마지막 INSERT, 스트림 헤드 갱신, 활성화된 등록 알림을 한 Npgsql 배치로 전송하고 삽입·갱신 행 수를 확인한다. DB 커밋이 성공한 뒤 등록 알림과 소비 ACK가 각각 전달된다. 실패 시 이벤트, 격리, 중복 기록과 스트림 위치를 함께 롤백한다.

PostgreSQL 커밋 조회가 연결된 실습 수신기는 등록마다 연속 발행 위치를 공유한다. 수신기 시작 및 발행 장애 뒤 PostgreSQL 커밋 위치에서 재개하고, 같은 브로커 연결의 PubAck를 받아 연속 위치를 전진시킨다. 선행 순번을 기다리는 요청은 발행 잠금을 놓는다. 상한을 넘기면 재시도 상태를 보내며, 에이전트는 커밋 확인 전 원본을 유지한다. [발행 순서 검증](docs/validation/phase-3-ingest.md#스트림별-발행-순서)

로컬 `fleet`은 하나의 .NET 프로세스에서 등록별 Kestrel 포트, 인증서, 순서 제어, JetStream 스트림과 전용 PostgreSQL DB를 분리한다. 수신기·등록 워커·선택한 실시간 규칙 워커·상태 수집기는 등록마다 독립적으로 재시작한다. 동일 프로세스와 브로커, 물리 디스크는 장애를 공유한다. 처리 상태는 5초마다 JSON으로 출력한다. [운영 상태](docs/validation/fleet-recovery.md)

등록된 ID로 다른 본문이 수신되면 커밋 조회에서 확인한 원본과 제출 해시를 `ingress_conflicts`에 동기 커밋한 뒤 충돌 영수증을 반환한다. 등록 전 경합은 기존 워커 검역 경로에서 처리한다. 커밋 여부를 확인하는 조회 요청은 읽기 전용이다.

실습 설정에서 발행 창과 PostgreSQL 등록 배치의 상한을 각각 128건까지 조정할 수 있다. 워커의 미확인 메시지 상한은 32건과 등록 배치 중 큰 값이다. 브로커와 수신 프로세스를 나눈 구성에서도 에이전트별 순번과 동기 커밋 조건을 적용한다. [16스트림 재시험](docs/validation/fleet-performance.md)

로컬 관제 출력은 등록마다 PubAck 수신 위치, PostgreSQL의 에이전트 커밋 위치와 소비자의 연속 ACK 위치를 별도 필드로 기록한다. 브로커 상태 조회는 소비자 ACK를 읽기 전후의 스트림 세대를 확인한다. 같은 세대에서 조회한 브로커의 저장 위치와 ACK 위치로 적체를 계산한다. [운영 상태 필드](docs/validation/fleet-recovery.md)

DB를 연결한 순서 보장 수신기는 등록별로 마지막 커밋 순번과 새로 발행할 순번의 차이를 제한한다. `jetStreamMaxUncommitted`의 기본값은 1,024건이고 실습 설정 범위는 1~4,096건이다. 요청에 발행 가능한 선행 구간이 있으면 먼저 보낼 수 있다. 다음 이벤트가 한도를 넘으면 DB 위치를 한 번 새로 확인하고, 여전히 초과하면 `429`, `Retry-After: 1`, `X-SentinelX-Backpressure: uncommitted-limit`를 반환한다. 클라이언트는 동일 배치를 다시 제출하고 커밋 조회로 확정되지 않은 이벤트를 유지한다. 발행 지연과 응답 유실 뒤에도 재시작한 수신기는 PostgreSQL 커밋 위치를 기준으로 같은 한도를 적용한다. [과부하 격리 검증](docs/validation/fleet-performance.md#스트림별-과부하-격리)

수신기는 발행 직전과 영수증 확정 직전에 연결 개정과 JetStream 스트림 생성 시각을 대조한다. 발행 도중 오류가 나도 부분 확인 위치는 같은 세대가 확인된 경우에만 남긴다. 등록 워커는 메시지를 가져온 뒤 PostgreSQL에 등록하기 전에 세대를 다시 확인한다. [스트림 교체 시험](docs/validation/fleet-recovery.md#연결-유지-중-브로커-스트림-교체)

보존 모드의 발행 부트스트랩은 PostgreSQL의 등록별 세대 바인딩을 읽는다. 커밋 조회용 계정에 바인딩 읽기 권한이 필요하다. 새 보존 등록은 고유한 물리 스트림과 subject를 설정하며, 정리는 그 세대 ID와 DB 증명이 일치할 때만 허용한다. 워커의 ACK는 커밋 뒤 스트림·소비자 생성 시각을 다시 대조한다. [세대 경계](docs/validation/fleet-recovery.md#수신기-재시작과-소비자-교체)

합성 복원에서 세대 전환은 스트림 상태 잠금 아래 새 브로커 세대의 DB 바인딩과 승인한 폐기 원장 해시를 기록한다. 등록 워커는 같은 행을 잠근 뒤 Read Committed 트랜잭션의 새 명령으로 세대를 읽는다. 재개 수신기는 HTTPS 기동과 인증에서 승인 해시를 검증한다. 일반 보존 모드의 발행과 커밋 조회는 영수증을 읽는 DB 스냅샷에서 기동 당시 승인과 현재 승인을 대조한다. 승인이 바뀌면 승인된 세대의 수신기를 새로 시작한다. 분리한 수신기 DB 계정에는 활성 복원 감사 행의 조회 권한도 필요하다. [합성 등록 재개](docs/validation/backup-restore.md#합성-등록의-수집-재개)

JetStream은 동일한 메시지 ID가 오면 본문을 비교하지 않고 기존 순번으로 duplicate PubAck를 반환한다. ID만 큐의 중복 키로 쓰면 서버가 바뀐 본문을 검토할 기회를 잃는다. ingress가 RFC 8785 canonical envelope 전체의 digest를 직접 계산해 broker key에 넣고 worker가 같은 digest를 재계산한다. DB에서는 원래 event ID를 고유 키로 유지하므로 동일 ID·다른 digest가 도착하면 먼저 저장한 사건을 보존하고 충돌을 별도로 기록한다. 브로커 동작은 [Phase 1의 로컬 실험](docs/validation/phase-1.md)에서 확인했다. 충돌 대량 제출은 장치 quota로 제한한다.

poison message는 schema/크기/지원 불가 원인에 따라 bounded DLQ에 넣고 DB에 원인과 참조를 commit한 뒤 ACK한다. 일시적 DB 오류는 1/5/30/120초 backoff+NAK, 긴 처리에는 진행 ACK를 사용하되 commit 전 최종 ACK하지 않는다. MaxDeliver 도달 advisory를 감시하는 reconciler가 원본 stream sequence로 DLQ 이관을 확인한다. 재처리는 승인된 schema/rule fix 뒤 별도 analysis run으로 실행한다. DLQ는 업무 성공 통계에 넣지 않는다.

근거: [JetStream 전달 모델](https://docs.nats.io/concepts/jetstream), [스트림과 중복 window](https://docs.nats.io/learn/jetstream/your-first-stream). ACK·retention·redelivery의 정확한 옵션명은 고정한 NATS 버전 문서와 통합 테스트로 재확인한다.

### 8.2 장애 경계

| 중단 지점 | 재시작 시 동작 |
| --- | --- |
| OS 관측 전/메모리 callback 중 | 복구 보장 없음. source loss/시간 공백 표시 |
| spool commit 전 | Event Log는 이전 북마크로 다시 읽기, ETW는 공백 표시 |
| spool commit 후/전송 전 | 동일 event ID와 record bytes 재전송 |
| PubAck 후/HTTP 응답 전 | 다시 publish 가능, NATS/DB dedup으로 흡수 |
| DB commit 전 | NAK/redelivery, state·alert 모두 rollback |
| DB commit 후/ACK 전 | inbox 확인 후 같은 payload면 skip+ACK |
| outbox publish 후/sent 표시 전 | 중복 publish 가능, downstream 작업 unique key |
| 증거 blob 저장 후/DB 연결 전 | staging blob을 digest로 대조해 재시도/보존, 무근거 삭제 금지 |
| DB 증거 메타 생성 후/blob 저장 전 | 상태 pending 유지, 완성 증거로 노출하지 않음 |

단일 NATS 노드는 호스트/디스크 파괴를 견디는 HA가 아니다. 로컬 crash 실험의 durable ACK 보장과 물리적 디스크 유실을 구분한다. 3노드 복제 실험은 여유 로컬 VM에서 수행할 확장 검증이며 기존 서버에 3개 컨테이너를 띄워 독립 장애 도메인이라고 부르지 않는다.

### 8.3 용량과 관측 지표

2 KiB 정규화 이벤트 기준 계산이며 인덱스·WAL·원본·증거·큐 복제·압축 비율은 제외했다.

| 유입량 | 하루 원문 용량 | 사용 위치 |
| --- | --- | --- |
| 1 EPS | 약 0.165 GiB | 공개 replay 상한 |
| 100 EPS | 약 16.48 GiB | 단일 실험 agent 부하 기준 |
| 5,000 EPS | 약 824 GiB | 30분 전용 실험; 하루 운영 계획 아님 |

5,000 EPS 30분은 900만건·약 17.17 GiB이며 DB/WAL 여유 포함 전용 free disk 150 GiB 이상을 준비한다. spool 2 GiB는 100 EPS에서 payload만 약 2.9시간분이며 실제 메타데이터로 더 짧아진다. “24시간 오프라인 보장”으로 표현하지 않는다.

기본 metrics는 source loss, callback drop, spool bytes/age, PubAck latency, rejected batch, queue lag/oldest age, redelivery, DLQ, DB commit, worker ownership, state cardinality/eviction, alert latency, certificate expiry/revocation age, evidence pending, response pending이다. high-cardinality event/agent ID를 무제한 metric label로 쓰지 않고 감사/DB에서 drill-down한다.

CPU·메모리·disk 상한과 수집 정책을 먼저 정하고 데이터 발생량에 맞춰 보존 기간을 산정한다. 공개 데모는 실제 이벤트를 무한 적재하지 않고 고정 corpus의 read-only replay를 사용한다.

## 9. mTLS와 인증서 수명주기

### 9.1 신뢰 체계와 키 용도

오프라인 root → 온라인 device intermediate → 장치 leaf의 2계층 private PKI를 사용한다. CA 구현은 자체 X.509 발급기가 아니라 별도 계정의 `step-ca`를 우선 선택한다. SentinelX는 등록 승인·identity binding·issuance ledger·폐기 enforcement를 직접 구현한다. CA provisioner가 임의 SAN·CA certificate를 발급하지 못하도록 template와 정책을 고정한다.

| 키/인증서 | 기본 수명·보관 | 용도 |
| --- | --- | --- |
| root CA | 5년, 암호화된 오프라인 보관·별도 복구 사본 | intermediate 서명만, 공개 서버에 개인키 없음 |
| device intermediate | 90일, signer 전용 계정/볼륨 | clientAuth leaf만, pathLen=0 |
| 장치 TLS leaf | 7일, 로컬 생성 CNG non-exportable 우선 | EKU clientAuth, SAN URI `urn:sentinelx:agent:<uuid>` |
| 장치 증거 서명 leaf | 90일, 별도 키·profile | digitalSignature와 프로젝트 전용 용도 OID, mTLS에 사용 금지 |
| server receipt/evidence signing | 90일, 제한된 signer 계정 | 수신 anchor·증거 manifest, TLS 키와 분리 |
| response ticket signing | 30일, 대응 전용 signer | ticket만 서명. CA나 규칙 배포 서명으로 재사용 금지 |
| policy/rule release signing | 180일, 로컬 릴리스 절차 | 승인된 버전·실행 모드·센서 allowlist 서명 |

root/중간 CA와 용도별 signer는 검증 trust store를 분리한다. 자기서명 인증서를 패키지에 넣었다는 이유로 신뢰하지 않는다. 초기 신뢰 root와 signer public key는 로컬 설치 패키지의 고정 hash 또는 사용자가 비교한 fingerprint로 전달한다. 브라우저 HTTPS 인증서와 장치 client CA는 별개다. bootstrap 서버도 hostname·serverAuth·신뢰 체인을 검증한다.

leaf의 notAfter는 issuer의 notAfter를 넘지 않으며 만료 임박 intermediate로 긴 leaf를 발급하지 않는다. 갱신·발급 시 parent chain의 유효기간과 폐기 상태도 확인한다. 기본 기간은 서비스 운영 주기와 실측 복구 가능성을 검토해 확정한다.

근거: [X.509/CRL RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), [step-ca 구성과 한계](https://smallstep.com/docs/step-ca/). 기간은 SentinelX 정책 제안이며 표준이 요구하는 값이 아니다.

### 9.2 등록

1. 관리자가 workspace·소유 동의·OS·관측 모드를 지정하고 256-bit 랜덤 일회용 token을 발행한다. 유효기간 10분, DB에는 hash만 저장한다. URL query·명령 기록·로그에 token을 남기지 않는다.
2. 장치는 TLS server 인증을 검증하고 로컬에서 키를 생성한다. CSR 서명으로 키 보유를 증명한다. 요청 SAN·subject는 신뢰하지 않는다.
3. API는 token 상태·만료·rate limit·CSR key type/size를 검사하고 원자적으로 token을 CSR SPKI hash에 예약한다. agent ID와 SAN은 서버가 결정한다. 관리자 화면에서 CSR fingerprint와 장치의 로컬 fingerprint를 비교해 승인한다. OS/호스트 이름은 자기신고이며 장치 attestation으로 간주하지 않는다.
4. signer가 고정 template로 발급하고 ledger에 serial·issuer·SPKI·agent·기간·profile을 기록한다. token은 소비 완료한다. signer timeout 시 같은 CSR/idempotency key로만 이어서 조회하고 다른 키로 재사용할 수 없다. 거절/실패한 token의 재발행은 새 token으로 한다.
5. 장치는 SAN·key match·체인·용도를 확인하고 atomic 교체 후 mTLS health를 보낸다. 관리자가 거절하거나 timeout이면 활성 장치가 되지 않는다.

발급된 인증서가 있어도 DB agent 상태가 active가 아니면 ingest를 거부한다. 초기 lab 모드 활성화는 인증서 속성만으로 허용하지 않고 로컬 물리적/대화형 절차가 따로 필요하다.

### 9.3 갱신·재키·폐기

유효기간의 2/3가 지나기 전에 jitter를 두고 새 키+CSR로 갱신한다. 현재 mTLS identity·active 상태·새 CSR 소유·같은 agent ID를 검증한다. 신·구 leaf overlap은 최대 1시간이며 새 인증서로 접속 확인 후 구 serial을 retired/revoked로 바꾼다. 인증서 교체가 stream_id/seq를 초기화하지 않는다. 만료된 인증서의 갱신은 허용하지 않고 관리자 재등록을 요구한다.

로컬 수신기는 승인된 새 leaf를 같은 등록의 SQLite 원장에 입력하고, 직전 leaf의 허용 종료 시각을 같은 트랜잭션에서 기록한다. Kestrel 핸드셰이크와 각 수집·영수증 요청은 접속에 사용한 실제 leaf를 바탕으로 원장을 확인한다. CA·EKU·장치 URI SAN 및 chain 검증을 적용하며, 기존 v1 원장은 쓰기 시 변환한다. [실습 갱신](docs/validation/local-pipeline.md#실습-mtls-인증서-갱신)

폐기는 이유·actor·유효 시각·범위를 ledger에 commit하고, API가 **모든 요청**에서 serial/issuer/SPKI와 agent 상태를 검사한다. 캐시 TTL ≤30초, 폐기 event invalidation을 병행하고 ledger를 60초 넘게 신선하게 확인하지 못하면 ingest와 대응 발행을 거부한다. 기존 TLS keepalive/long poll도 요청 단위 확인하며 poll 최대 30초로 제한한다. 폐기 직후 이미 accepted된 사건과 in-flight 작업의 처리 범위를 감사 로그에 기록한다.

step-ca의 폐기는 기본적으로 미래 갱신을 차단하는 성격이 있으므로 이것만으로 기존 mTLS 접속이 즉시 막힌다고 가정하지 않는다. 활성 차단은 SentinelX ledger allowlist와 request 검증으로 구현한다. CRL은 사용하는 CA 버전의 지원을 확인해 ingress 보조 통제로 배포하며 CRL 미지원/미갱신이 앱 검사를 대체하지 않는다. [step-ca 폐기 동작](https://smallstep.com/docs/step-ca/revocation/)을 참고한다.

intermediate 교체는 새 chain 사전 배포 → 신뢰 bundle 이중 운영 → leaf 재발급 → 미갱신 장치 확인 → 구 발급 중지 → 구 intermediate 폐기 순서다. root 교체는 구 root가 신뢰 가능한 계획 교체에서만 구 서명+로컬 설치 경로를 사용할 수 있다. root 탈취 시 구 서명으로 새 root를 신뢰시키지 않고 로컬 out-of-band 재등록한다. 폐기된 leaf를 되살려 롤백하지 않는다.

### 9.4 Nginx와 사용자 인증

장치 전용 listener는 `ssl_verify_client on`, 전용 client trust store, client EKU 검사와 최소 TLS 1.2/가능하면 1.3을 사용한다. 앱에는 `$ssl_client_escaped_cert`와 검증 결과를 고정 헤더로 전달하고 외부의 동명 헤더는 전부 덮어쓴다. fingerprint 헤더만 믿지 않고 전달된 cert의 serial/issuer/SPKI/체인/기간/SAN을 앱에서 검증한다. backend는 ACL 보호 Unix socket만 열어 직접 헤더 위조 접속을 차단한다. ingress root 권한이 탈취되면 이 경계는 깨진다.

공개 웹과 장치 listener를 별도 server block/도메인으로 분리하는 것이 기본이다. 추가 DNS가 미확정이면 local lab HTTPS만 사용하고 기존 서비스 경로의 client 인증을 일괄 활성화하지 않는다. [Nginx SSL 모듈](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)의 실제 설치 버전 지원을 배포 전에 확인한다.

사용자는 ASP.NET Core Identity 기반 로컬 계정·Argon2id/PBKDF2 등 검증된 password hasher 설정 검토·TOTP MFA를 사용한다. 1차 기본은 framework PBKDF2를 최신 권고 비용으로 고정하며 임의 병용하지 않는다. 승인자/PKI 관리자는 MFA와 최근 5분 재인증을 요구한다. HttpOnly/Secure/SameSite cookie, CSRF token, session rotation/revocation, 로그인 제한과 계정 enumeration 방지를 적용한다. 브라우저 localStorage에 관리자 bearer token을 저장하지 않는다.

## 10. 암호화·증거 무결성

### 10.1 보존 단위와 암호화

기본 증거는 수집 정책을 거친 바이트 record다. OS raw XML/EVTX는 승인된 lab 프로필에서만 보존하며 `raw-os`, `minimized-record`, `synthetic`, `derived`의 종류·원본 digest·redaction policy를 manifest에 명시한다. 정규화 결과는 원본을 덮어쓰지 않고 derived로 연결한다.

통신은 TLS, 장치 spool과 증거 blob은 AES-256-GCM을 사용한다. blob별 랜덤 DEK·96-bit nonce·128-bit tag, header의 format/key ID/blob ID를 AAD에 포함한다. 같은 key/nonce 조합 재사용을 금지하고 spool은 세그먼트마다 새 DEK와 충돌 없는 record counter nonce를 사용한다. plaintext hash는 증거 동일성, ciphertext hash는 저장 전송 검증으로 구분한다.

DEK는 별도 KEK로 wrapping하고 Windows KEK는 service identity의 CNG/DPAPI와 ACL, Linux는 root 소유 systemd credentials/보호된 key directory로 관리한다. 서버 backup key와 데이터 backup의 보관 위치를 분리한다. 암호화가 서버 root/장치 관리자/메모리 탈취를 방어한다고 주장하지 않는다. 인증 정보·DEK·raw 개인정보를 로그에 기록하지 않는다.

### 10.2 Hash chain과 외부 anchor

`C_i`는 `previous_hash/record_hash`를 제외한 수집 record의 RFC 8785 canonical UTF-8 bytes다. `G`는 agent+stream+genesis nonce의 canonical bytes에 domain separator를 붙여 SHA-256한 genesis다.

```text
H_0 = SHA256(UTF8("SX/GENESIS/v1\0") || canonical_genesis)
P_i = SHA256(C_i)
H_i = SHA256(UTF8("SX/RECORD/v1\0") || H_(i-1)[32 bytes] || P_i[32 bytes])
```

길이가 고정된 hash를 결합하므로 모호한 문자열 이어붙이기를 하지 않는다. seq·stream·수집 정책도 `C_i` 안에 들어간다. canonicalization 라이브러리는 RFC test vector와 C#/Rust 상호운용으로 검증하며 중복 key·잘못된 Unicode·비유한 수는 거부한다. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)를 따른다.

매 1,000건 또는 5초마다 `{agent,stream,first_seq,last_seq,head_hash,previous_checkpoint_hash,policy_hash}` checkpoint를 장치 증거 키로 서명한다. 저속 stream도 5초 heartbeat checkpoint를 만들어 마지막 구간 경계를 남긴다. 서버는 전달 순서가 바뀐 record를 제한 버퍼/DB staging에 두고 연속 구간이 검증되기 전에는 `chain_pending`이다. 60초 미완성은 gap alert이며 chain invalid와 구분한다.

서버는 연속 검증된 checkpoint에 자신의 수신 시각·cert thumbprint·last seq·head hash를 포함한 receipt를 별도 키로 서명한다. 장치는 이를 보관하며 사용자가 내려받은 receipt와 offline export를 비교할 수 있다. 서버도 receipt를 append-only 감사 자료와 별도 backup에 보관한다. 같은 서버의 파일 두 개는 독립된 제3자 timestamp가 아니다. 외부 RFC 3161 timestamp를 쓰지 않는 기본 구성에서는 정확한 수집 시각의 제3자 공증을 주장하지 않는다.

hash chain만으로 마지막 꼬리 전체 삭제를 검출할 수 없으므로 expected last_seq와 외부 보관 checkpoint/receipt를 검증자가 제공해야 한다. 알려진 anchor가 없으면 `internally-consistent / completeness-unproven`을 반환한다. 관리자 침해 전·수집 전 조작, 센서가 아예 보지 못한 사건은 증명할 수 없다.

로컬 구현은 PostgreSQL에 등록된 최신 헤드를 workspace·agent·stream 및 genesis에 묶어 독립 키로 서명한다. 도메인 접두어 `SX/CHECKPOINT/v1\0`와 RFC 8785 정규화 바이트를 ECDSA P-256/SHA-256으로 서명하며 P1363 시그니처를 base64url로 저장한다. Rust 검증기는 독립 보관 디렉터리의 최대 순번과 헤드를 대조한다. 배포 시에는 내보내기 계정의 쓰기 권한과 분리된 체크포인트 보관 및 백업을 사용한다. [체크포인트 검증](docs/validation/local-pipeline.md#서명-체크포인트-대조)

검증자 전용 상태를 사용하면 이전에 확인한 순번과 헤드, 공개키 지문에 현재 증거를 대조한다. 더 오래된 체크포인트와 동일 순번의 상충 헤드를 거부하고, 새 패키지의 체인이 이전 헤드를 포함하는지 확인한다. 파일 잠금은 여러 검증 프로세스의 상태 갱신을 직렬화한다. 검증 완료 후 임시 파일을 디스크에 동기화하고 원자적으로 교체한다. [검증자 상태 관리](docs/validation/local-pipeline.md#서명-체크포인트-대조)

키 교체 문서는 별도 도메인 `SX/CHECKPOINT-KEY/v1\0`에서 기존 키와 새 키 모두로 서명한다. 전환 순번·헤드와 기존 키 지문이 검증자 상태와 정확히 일치해야 한다. 새 키로 발급한 체크포인트와 증거 전체를 검증한 뒤 순번·헤드와 새 키 지문을 같은 상태 갱신으로 기록한다. [키 교체](docs/validation/local-pipeline.md#체크포인트-서명키-교체)

### 10.3 증거 패키지와 서명 형식

로컬 v2 내보내기는 PostgreSQL의 커밋 끝 순번과 해시를 먼저 고정한다. 시작 순번 1부터 일관된 읽기 트랜잭션으로 읽고 4 MiB 이하의 연속 조각으로 나눈다. 서명 도메인 `SX/MANIFEST/v2\0`를 사용하고, 매니페스트는 조각별 순번 범위·앞 조각의 헤드·현재 헤드·파일 해시·크기를 포함한다. 검증기는 조각 하나씩 읽어 순번, 체인, 파일과 규칙 팩 해시를 검증한다. [v2 계약](contracts/evidence/manifest.v2.schema.json)

패키지에는 `manifest.json`, `manifest.sig`, `objects/<sha256>`, checkpoint/receipt, signer certificate chain, 수집·변환 정책 hash, rule pack hash, custody log를 넣는다. manifest에는 format_version, case/workspace, creator, created_at, OS/time quality, event seq 범위, 파일별 이름·종류·길이·plaintext hash, 누락/정제/chain 상태, export 요청/승인, trusted anchor ID를 넣는다. `manifest.sig`는 manifest 자신을 목록에 재귀 포함하지 않는다.

서명은 domain separator `SX/MANIFEST/v1\0`와 canonical manifest bytes의 SHA-256 digest를 ECDSA P-256으로 서명한다. wire format은 **IEEE P1363 64-byte r||s**로 고정하고 base64url로 저장한다. .NET/Rust 간 DER과 혼용하지 않는다. ECDSA는 동일 문서에서 매번 같은 signature가 나올 필요가 없으며 signature bytes를 증거 ID로 쓰지 않는다. ID는 manifest digest다. [서명 형식 API](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.dsasignatureformat?view=net-10.0)를 명시적으로 사용한다.

독립 Rust verifier는 신뢰 root/허용 signer profile/기준 receipt를 외부 입력으로 받아 길이·hash·chain·seq·서명·key usage·인증서 체인·검증 시각·폐기 자료·completeness를 각각 판정한다. artifact에 동봉된 root를 자동 신뢰하지 않는다. 키가 현재 폐기됐거나 만료됐고 독립된 과거 timestamp가 없으면 “과거에 유효하게 서명됐다”를 확정하지 않고 `historical-validity-unknown`을 반환한다.

패키지는 파일 수 10,000·총 해제 크기 1 GiB·단일 blob 100 MiB 기본 상한, 경로 `..`/absolute path/ADS/symlink/hardlink/중복 이름 거부, 스트리밍 hash 검증을 적용한다. verifier는 임의 파일 실행·네트워크 fetching·자동 인증서 AIA 접속을 하지 않는다. 분석 대상 artifact가 지정 검증 디렉터리 밖에 쓰이지 않아야 한다.

custody는 요청·수집·수신·변환·내보내기·다운로드·검증·보존 연장·삭제 actor/시각/이유/digest를 기록한다. DB append-only 권한과 서명 checkpoint를 사용하되 물리적 WORM·법적 증거능력 보장을 주장하지 않는다.

## 11. 안전한 사고 대응

### 11.1 범위와 승인 흐름

유일한 대응 action type은 `STOP_LAB_FIXTURE`, `QUARANTINE_LAB_FILE`, `RESTORE_LAB_FILE`이다. 대상은 lab VM의 로컬 fixture launcher가 만든 job object 프로세스와 broker가 생성한 전용 directory의 manifest 등록 파일이다. 네트워크 격리·일반 프로세스 종료·레지스트리/방화벽 변경·임의 경로 삭제·셸은 제공하지 않는다.

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Approved: MFA 재인증 / 계획 hash 승인
    Proposed --> Rejected
    Approved --> Issued: 로컬 arm 확인 / ticket 서명
    Issued --> Claimed: 장치 nonce 영구 기록
    Claimed --> Executing: 대상 handle 재검증
    Executing --> Succeeded: 결과 검증 / 감사 기록
    Executing --> Failed
    Executing --> Unknown: crash / 결과 미확인
    Approved --> Expired
    Issued --> Expired
    Unknown --> Reconciled: 읽기 전용 현황 대조
```

기본은 propose-only다. analyst가 사건 근거·대상 stable ID·action·예상 영향·복원 계획을 제출하면 approver가 plan digest와 함께 승인한다. 제안자와 승인자는 별도 계정이며 같은 사람이 사용하는 lab 환경은 그 사실을 표시한다. 승인 후 target/인자/action/근거가 바뀌면 승인을 무효화한다. 실행 전 취소·장치 폐기·ticket expiry를 다시 확인한다.

로컬 사용자가 VM 콘솔에서 `lab-response`를 최대 30분 활성화하고 local fixture manifest에 대상 hash/file ID/job instance를 등록한다. 중앙 정책이 이 manifest를 확대하거나 arm을 켤 수 없다. VM 여부 검출 문자열만으로 권한을 주지 않는다. 설치 시 관리자 동의·전용 lab 등록·로컬 arm이 모두 필요하다.

ticket은 response_id, workspace/agent/boot, action enum, fixture instance, stable target ID, exact file hash 또는 process creation time, plan digest, approval actor/MFA 시각, issued_at/expires_at(최대 5분), nonce, local arm ID, signer key ID를 담고 서명한다. 에이전트가 poll로 받으며 TTL 안의 새 온라인 실행 권한 확인을 요구한다. 서버/ledger에 연결되지 않으면 실행하지 않는다. 시계 불확실·서명 unknown·정책 오래됨은 거부다.

### 11.2 대상 검증과 crash 안전성

프로세스는 launcher가 보관한 job membership, PID+creation time+boot+image hash를 확인하고 **동일 process handle**에 종료를 수행한다. 이름이나 PID만 보고 다시 열어 종료하지 않는다. PID 재사용·자식 재귀 전체 종료·시스템 프로세스/보호 프로세스는 거부한다. 이미 종료됐으면 `already-ended`이며 성공적인 새 종료로 표시하지 않는다.

파일은 broker 소유 실습 root 아래 manifest file ID·content hash·volume·hardlink count를 확인하고 reparse/symlink/hardlink/최종 경로 치환을 거부한다. Windows sharing/handle 기반 검증으로 검사와 이동 사이 교체를 막는다. 같은 volume의 broker 전용 non-executable quarantine directory로 원자 이동하고 복원 정보·원본 ACL·hash를 기록한다. cross-volume move는 지원하지 않는다. 복원은 별도 승인 ticket이며 원래 위치에 파일이 있거나 hash가 다르면 거부한다.

nonce와 실행 의도를 local ledger에 fsync한 후 action을 수행한다. 종료/파일 이동 자체와 DB commit의 완전 원자성은 불가능하므로 crash 시 unknown으로 남기고 재실행을 금지한다. reconciliation은 대상 상태를 읽어 결과를 확인하고 필요하면 새 계획을 승인받는다. 파일 이동 journal은 양쪽 stable file ID를 비교해 복원 가능성을 판단한다. 감사 저장 실패·disk full·broker 인증 실패 시 실행을 중단한다. 프로세스 종료는 되돌릴 수 없으므로 fixture 재실행만 복구 계획으로 명시한다.

## 12. 데이터베이스 설계

### 12.1 관계와 테이블

초기는 단일 소유자 workspace이며 모든 자원에 workspace_id를 둔다. 이것이 완성된 SaaS 다중 tenancy를 의미하지 않는다. API object authorization과 PostgreSQL RLS를 함께 검증한다. application 계정은 table owner/superuser/BYPASSRLS가 아니고 `FORCE ROW LEVEL SECURITY`·트랜잭션별 workspace context를 사용한다. worker도 메시지의 인증된 workspace로 context를 설정하며 connection pool 잔존 context를 금지한다.

| 테이블 | 주요 키·필드·관계 |
| --- | --- |
| workspaces, users, memberships | workspace+user+role, MFA 상태, session revocation version |
| agents, agent_streams | agent UUID, mode/status/owner, stream genesis·last seq·chain head·boot |
| enrollment_requests, certificates, revocations | token hash·CSR SPKI·상태; issuer+serial unique, agent/profile/validity/reason |
| event_registry | `(workspace, agent, stream, seq)` PK; event_id unique, payload hash, received_day, compact tombstone |
| events | 수신 UTC 날짜 partition, PK `(received_day,event_id)`; source/type/event_time/quality/normalized JSONB |
| raw_objects, event_objects | plaintext/ciphertext digest·size·class·DEK reference·blob path, event 참조 |
| entities, entity_aliases, edges | stable entity key, source alias unique, event 근거·revision·confidence |
| baselines, policy_versions, policy_results | 서명 baseline/정책 hash, observed state·freshness·event 참조 |
| rule_packs, rule_versions | ID/semver/hash/required sources/승인·서명·검증 fixture |
| partition_leases, inbox, analysis_state, checkpoints | fencing generation·event ID·rule state·watermark·processed seq |
| alerts, alert_evidence, cases, case_alerts | 결정적 alert key, rule hash, analysis_run, severity/confidence, 사건 상태 |
| response_plans, approvals, response_jobs, response_results | plan hash·승인 주체·ticket/nonce unique·상태·target stable ID |
| evidence_packages, custody_entries | manifest digest·서명·chain status·retention/hold·download audit |
| audit_entries, audit_checkpoints, outbox, dlq_entries | immutable actor/action/request/digest, signed checkpoint, delivery 상태 |

관계는 agent→stream→events→edges/alert_evidence→alerts→cases→response/evidence다. events의 삭제가 이미 export한 사건 근거를 cascade 삭제하지 않는다. 사건과 증거는 독립된 copied manifest 및 immutable digest 참조를 유지한다. dangling reference는 `expired-input`으로 표시한다.

### 12.2 분할·인덱스·멱등성

event_time은 조작될 수 있으므로 received_day로 일 단위 분할한다. 매일 미리 7일 partition을 만들고 알 수 없는 날짜를 위한 작은 default partition을 감시한다. PostgreSQL 분할 테이블의 global unique 제약 한계를 고려해 event ID 전역 동일성은 별도 registry에서 보장한다. event_registry는 agent hash로 분할해 동일 key가 같은 partition에 오게 한다.

events에는 `(workspace,agent,event_time DESC,event_id)`, `(workspace,type,event_time DESC)` B-tree와 received_at BRIN을 우선 사용한다. 모든 JSONB에 GIN을 만들지 않고 실제 탐지/질의 필드만 generated column/index로 승격한다. graph edge `(workspace,src,time)`/`(workspace,dst,time)`, alert `(workspace,status,created_at DESC)`, pending outbox partial index를 둔다. 실제 EXPLAIN ANALYZE와 index/WAL 용량을 기록한다.

멱등 트랜잭션은 registry insert → hash 충돌 확인 → event insert → analysis/edge/alert state → outbox/checkpoint 순서다. replay는 별도 analysis_run으로 결과를 격리하고 원본 ingest를 다시 만들지 않는다. migration은 전용 migrator 계정이 수행하고 runtime은 DDL·다른 프로젝트 DB 권한이 없다.

### 12.3 보존·삭제

| 자료 | 기본 기간·상한 | 삭제/예외 |
| --- | --- | --- |
| lab 선택 raw OS 자료 | 7일, endpoint별 2 GiB 기본 | 사건에 선택 보존한 blob만 90일까지 연장 |
| 정규화 hot events | 로컬 7일 + 용량 quota | 대량 실험은 run별 24시간 후 원자료 정제·요약 보존 |
| graph/state | event 연계 7일, state TTL ≤10분 | 사건에 필요한 subgraph는 증거로 복사 |
| registry/inbox tombstone | active stream 최소 seq floor + 최근 8일 hash | 삭제된 seq 재수락 방지를 위해 contiguous high-water와 hole 범위를 유지 |
| agents spool | 최대 72시간 재전송 시도 또는 2 GiB 선도달 | ACK 전 TTL 도달 시 수집 중지·유실 승인/기록, 자동 은폐 삭제 금지 |
| alert/case/evidence | 90일, 명시적 hold 가능 | hold 사유·승인·기한을 audit, 원본 무제한 수집 근거 아님 |
| DLQ | 7일, 1 GiB | 원인·hash·폐기 건수를 남기고 민감 원문 최소화 |
| 감사/PKI ledger/receipt | 180일, 키 검증에 필요한 공개자료 별도 | 계정 삭제 시 식별 최소화, 법적 의무라는 주장 없음 |
| 공개 replay | 고정 정제 corpus ≤100 MiB | 방문자별 실제 이벤트/개인정보 저장 안 함 |

registry TTL 이후 오래된 재전송은 stream seq high-water/hole ledger로 차단한다. agent timestamp가 아니라 최초 server receipt와 stream 범위를 기준으로 한다. 오래된 사건의 재분석은 별도 offline import/analysis mode로만 허용한다. 삭제·hold·backup 만료는 감사하며 별도 backup에 남는 기간도 화면에 설명한다. 파티션 DROP 전 pending analysis·hold export·backup 상태를 검증한다.

hole ledger는 무제한 sparse set으로 두지 않는다. stream별 마지막 연속 seq보다 4,096 이상 앞선 입력은 재시도 가능한 gap 응답으로 제한하고, 미완성 구간의 개수·나이를 감시한다. 전송 worker는 stream별 제한된 in-flight batch를 사용한다. 해소되지 않은 hole을 임의의 정상 연속 구간으로 바꾸지 않으며 관리자 승인 gap 선언·서명 anchor와 함께 보존한다. 중앙은 agent가 제시한 process entity/관계 ID를 그대로 신뢰하지 않고 source identity와 lifetime을 바탕으로 다시 계산한다.

## 13. API와 콘솔 계약

### 13.1 Endpoint 경계

| 메서드/경로 | 권한 | 동작/주요 제한 |
| --- | --- | --- |
| POST `/api/v1/enrollment-requests` | 일회 token+CSR | 관리자 승인 전 pending, rate limit·idempotency |
| GET `/api/v1/enrollment-requests/{id}/result` | token에 묶인 CSR proof | 다른 요청 발급 결과 조회 금지 |
| POST `/agent/v1/events:batch` | active mTLS agent | schema·source policy·seq·payload hash 검증, 항목별 accepted/rejected |
| POST `/agent/v1/heartbeat` | active mTLS agent | collector 상태·손실·clock·spool·capabilities |
| POST `/agent/v1/certificates:renew` | active mTLS+CSR | 같은 agent/신규 키만, SAN 서버 결정 |
| GET `/agent/v1/policy` | active mTLS agent | 서명된 버전과 not-modified 지원 |
| GET `/agent/v1/responses:poll` | active lab mTLS | ≤30초, 현재 local arm ID·nonce, fixed ticket |
| POST `/agent/v1/responses/{id}/result` | ticket 대상 agent | result unique·signature·stable target·audit |
| GET `/api/v1/agents`, `/events`, `/alerts`, `/cases` | viewer/analyst, workspace | cursor pagination, filter allowlist, query deadline |
| GET `/api/v1/processes/{id}/graph` | viewer/analyst | depth/node/edge 한도, inferred/confirmed 구분 |
| POST `/api/v1/cases`, PATCH `/cases/{id}` | analyst | ETag/If-Match, 상태 변경 audit |
| POST `/api/v1/responses/plans` | analyst | fixed action, immutable plan digest, dry run |
| POST `/api/v1/responses/plans/{id}/approvals` | approver+MFA | 자기 제안 승인 금지, 대상/plan hash 일치 |
| POST `/api/v1/responses/{id}:cancel` | approver | 실행 전 상태 CAS; 이미 executing이면 취소 보장 못 함 |
| POST `/api/v1/evidence-exports` | analyst+사건 접근권한 | 비동기 export, 목적·보존 기간·request audit |
| GET `/api/v1/evidence-exports/{id}/download` | 승인된 requester/auditor | 짧은 scoped download, 접근 감사, 공유 static URL 없음 |
| POST `/api/v1/agents/{id}:revoke` | PKI admin+MFA | 장치/serial 폐기, ticket 무효화·event invalidation |
| GET `/api/v1/audit`, `/policies/results`, `/rules` | 해당 role | immutable 기록·정책/규칙 버전 조회 |
| GET `/health/live`, `/health/ready` | 내부 health client | 세부 버전·비밀·DB 문자열 외부 노출 없음 |

관리자용 enrollment token 생성, CSR 승인, policy/rule activate, CA 운영은 별도 admin API와 audit를 둔다. role명이 곧 모든 자원 권한은 아니며 각 ID의 workspace와 action scope를 검사한다. 공개 빌드에는 agent/enrollment/response/admin router를 등록하지 않는다.

모든 mutation은 Idempotency-Key+body hash를 최대 8일 저장하고 동일 키/다른 본문은 409다. 동시 승인·취소·상태 변경은 version/ETag와 DB 상태 CAS로 보호한다. 에이전트 batch는 event ID가 멱등 키다. 오류는 Problem Details의 code/request_id/retryable·field errors로 표현하고 stack·SQL·token을 반환하지 않는다.

### 13.2 응답 예와 사용자 흐름

Phase 2 로컬 실습 구현은 같은 이벤트 envelope를 UTF-8 NDJSON으로 전송한다. 단일 등록 stream·loopback mTLS·SQLite 커밋을 범위로 하며, 성공 확인은 이 로컬 수신기의 저장을 뜻한다. 운영 수신 경로의 broker PubAck와 비교할 수 있도록 응답과 검증 범위를 기록했다. [로컬 mTLS 검증](docs/validation/phase-2-mtls.md)

현재 실습 배치는 HTTP 200에서 이벤트 ID와 본문 SHA-256을 상태별로 반환한다. `broker-accepted`와 `broker-duplicate`는 JetStream 저장을, `committed`와 `committed-duplicate`는 수신 SQLite 또는 PostgreSQL 등록 완료를 표시한다. 검역이나 등록 충돌 시 에이전트에 본문이 남는다. 배치 전송 실패는 같은 이벤트 ID와 본문으로 재시도한다. [수신과 커밋 확인](docs/validation/phase-3-ingest.md)

콘솔 첫 화면은 alert 수만 표시하지 않고 수집 가능한 장치 수·마지막 사건 시각·source별 공백·분석 lag·인증서 만료를 함께 보여준다. alert 상세는 조건별 true/false/unknown, 규칙/정책 버전, event provenance, 관계 간선의 확정도, ATT&CK 부분 매핑, 재생/실측 표시를 제공한다. 승인 화면은 대상 stable ID·계획 hash·실행 모드·기한·되돌릴 수 없는 영향·복원 방법을 확인할 수 있게 한다.

실시간 알림은 인증된 SSE로 제공하며 cursor로 재연결한다. SSE는 힌트이고 authoritative 이력은 DB 질의다. 로그/파일명/command line은 HTML로 해석하지 않고 escaped text로 렌더링한다. CSP·CSRF·object authorization·세션 만료·키보드 접근성을 E2E로 검증한다.

## 14. 계획 디렉터리 구조

아래 트리는 향후 목표 구조다. 현재 계약과 검증 도구, 합성 재생 CLI와 통합 검증이 있다. [Phase 1 검증](docs/validation/phase-1.md) · [Phase 2 재생 검증](docs/validation/phase-2-replay.md)

```text
sentinelx/
  AGENTS.md
  PRODUCT_SPEC.md
  ARCHITECTURE.md
  THREAT_MODEL.md
  ROADMAP.md
  TEST_PLAN.md
  src/
    windows/
      SentinelX.Agent.Cli/
      SentinelX.Agent.Service/
      SentinelX.Collector.Broker/
      SentinelX.Response.Broker/
      SentinelX.Windows.Interop/
    server/
      SentinelX.Api/
      SentinelX.Worker/
      modules/{Identity,Ingest,Graph,Detection,Policy,Cases,Evidence,Response,Pki}/
      SentinelX.Contracts/
    linux/
      agent/{src,audit,ebpf}/
    verifier/{src,tests}/
    console/{src,e2e}/
  contracts/{events,rules,api,evidence,response}/
  rules/{windows,linux,correlation,fixtures}/
  policies/{observe-only,lab,public-replay}/
  tests/{unit,integration,contracts,fuzz,security,replay,performance}/
  lab/{windows,linux,fixtures,scenarios,snapshots}/
  deploy/{local,public-demo,private-lab,nginx,backup}/
  docs/{adr,validation,runbooks,portfolio}/
  tools/{loadgen,redact,verify-environment}/
  .github/workflows/
```

runtime/spool, 실제 원본, key, backup은 Git 밖의 전용 데이터 디렉터리에 둔다. Windows/Linux 공통 계약을 먼저 고정하고 OS 고유 기능은 capability로 표현한다. Rust/C# 사이에서는 코드 공유보다 golden contract와 독립 검증을 우선한다.

## 15. 미확정 사항과 실현성 검증 순서

| 미확정 사항 | 먼저 검증할 내용 | 해결하지 못한 경우 |
| --- | --- | --- |
| Windows ETW provider·필요 토큰 | Windows 11 build 고정 VM에서 일반/관리자 수집 차이, TraceEvent API·손실 계수 | 수집 지원표와 unknown/degraded 표시 갱신. Sysmon만으로 ETW 구현 완료라고 하지 않음 |
| Linux kernel/BTF/tracepoint | 대상 Ubuntu VM의 kernel·BTF·capability·libbpf-rs build | auditd 검증부터 진행하고 eBPF는 미완료로 유지 |
| fsync always의 5,000 EPS | broker/DB 내구성 설정을 고정하고 storage latency 측정 | batching/index/worker 개선. 내구성을 낮춰 달성했다고 하지 않음 |
| JCS 라이브러리 호환성 | RFC vectors·Unicode·64-bit string·P1363 상호 검증 | 라이브러리 교체, 자체 암호 구현으로 대체하지 않음 |
| 기존 Ubuntu 자원·Nginx 버전·가용 domain | 승인 범위의 read-only inventory와 24시간 baseline | private lab은 local, 공개는 static/replay 최소 구성 |
| policy 조회 API·OS edition 차이 | 권한/edition/provider별 읽기 시험 | unknown/not-applicable 표시, 보호 기능을 끄지 않음 |

Phase 1을 시작했다. 검증한 API와 환경별 제약은 검증 기록에, 운영 변경 조건과 rollback은 로드맵에 정리했다. [Phase 1 검증 기록](docs/validation/phase-1.md) · [ROADMAP.md](ROADMAP.md)
