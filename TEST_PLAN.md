# SentinelX 검증 계획

기준일: 2026-12-07 KST · 버전: 0.1 · 상태: **계획 / 테스트 미실행**

이 문서의 수치·통과 기준은 제품 검증 목표다. Phase 1에서 실행한 계약 검사·Event Log 읽기·서명 상호운용·브로커 실험의 결과와 범위는 실제 검증 기록에 있다. [Phase 1 검증 기록](docs/validation/phase-1.md)

## 1. 검증 원칙과 기록

- 합성 fixture의 논리 검증, 정제된 실제 VM 이벤트 재생, 실제 OS 행위 수집, 부하 생성 데이터를 구분한다. 파일명·메타데이터·화면에 `synthetic / vm-observed / replay / benchmark`를 표시한다.
- 모든 run에 run ID, git commit, dirty 여부, OS/kernel/build, CPU/RAM/disk·hypervisor, 도구/라이브러리·컨테이너 digest, 활성 source·권한·정책, fixture/rule hash, UTC 시작·종료, 원자료·실패·제약을 남긴다.
- 정상 경로뿐 아니라 unknown/권한 부족/유실/중복/순서 역전/시계 오차/재시작/악의적 입력을 검증한다. 테스트 fixture에 tag가 있다고 탐지 로직이 항상 성공하게 만들지 않는다.
- 위협 검증은 무해한 프로그램과 가상 사건·격리 VM만 사용한다. production 로그 clear, 실제 비밀번호 추측, 악성코드, 자격 증명 접근, 네트워크 공격·외부 유출 실험은 하지 않는다.
- 데이터 기대값은 generator journal 또는 수동 ground truth로 별도 보관한다. 자기 코드가 출력한 성공 건수를 그대로 정답으로 쓰지 않는다.
- 실제 incident 기준 precision/recall을 주장할 표본이 없다. 고정 fixture와 정상 워크로드의 조건부 검출·오탐 수치만 보고한다.

기록 위치는 향후 `docs/validation/<phase>/<run-id>/`이며 `environment.json`, `commands.md`, `input-manifest.json`, `metrics.csv`, latency histogram, event/alert digest, 비교 보고서, 필요 시 정제 screenshot을 남긴다. 원본 개인자료·키는 Git 밖에 보관한다.

## 2. 요구사항별 검증 행렬

| 검증 ID | 요구사항 | 검사와 반드시 실패해야 할 조건 | 필요한 환경·증적 |
| --- | --- | --- | --- |
| T01 | SX-01 | CLI/service startup·종료·재시작, SafeHandle 해제, IPC ACL, spool sequence/북마크 원자성. 비권한 IPC·정책 변조 거부 | Windows VM, restart journal·handle/private bytes 추이 |
| T02 | SX-02 | ETW·Sysmon·Event Log source/type/version 매핑, timestamp/권한/loss, 북마크 재개. disabled provider·stale bookmark를 정상으로 표시하면 실패 | Windows 11 VM, source export와 독립 fixture journal 대조 |
| T03 | SX-03 | PID 재사용·동시 생성·늦은 부모·ETW/Sysmon 중복 관측·alias 충돌. 증거 없는 확정 actor/parent 간선 생성 시 실패 | golden graph와 실제 짧은 프로세스 표본 |
| T04 | SX-04 | 생성/수정/삭제/ACL/접근 거부/잠긴 파일/변경 중 해시·reparse·hardlink. 최초값 자동 baseline 승격 금지 | lab root만, baseline signer·변경 전후 digest |
| T05 | SX-05 | R01~R12 parser/type/조건/unknown 논리, duplicate key/tag/alias/깊이/regex 한도. 외부 코드/파일/네트워크 접근 가능하면 실패 | 비특권 unit/property/fuzz, rule golden 결과 |
| T06 | SX-06 | 30초 지연창·late·동일시각 tie·window 경계·서로 다른 process/계정·state TTL·동일 replay. crash 후 alert 누락/중복·잘못된 결합 시 실패 | reference evaluator·state snapshot·alert set digest |
| T07 | SX-07 | rule별 technique ID/버전/출처·부분 coverage·필수 source·unsupported 필드. 근거 없는 coverage/전체 탐지 표현 금지 | 고정 ATT&CK metadata·mapping review |
| T08 | SX-08 | pass/fail/unknown/not-applicable·stale·정책 hash·권한 부족·OS edition. missing을 pass로 처리하면 실패 | Windows/Linux capability별 결과 |
| T09 | SX-09 | 승인·MFA·plan hash·local arm·fixture·TTL·nonce·online 허가·handle. 빠진 조건마다 실행 0, crash unknown 자동 재실행 0 | 격리 Windows VM·broker audit·대상 outside digest |
| T10 | SX-10 | chain/checkpoint/receipt·JCS·P1363·AEAD·archive limits·외부 root·과거 cert 상태. 변조/누락/오키/자체 root를 valid로 처리하면 실패 | C# producer/Rust verifier 교차·offline 검증 자료 |
| T11 | SX-11 | token 예약·CSR proof/SAN·active ledger·renew/rekey/overlap·폐기·CA rotation·clock·프록시 위조. wrong EKU/agent/issuer/만료 수락 금지 | 전용 lab CA·mTLS ingress·현재/폐기 cert matrix |
| T12 | SX-12 | PubAck·DB ACK 경계, inbox/state/outbox, consumer fencing·DLQ/MaxDeliver, backpressure·quota·fsync. accepted 자료 누락·중복 효과 시 실패 | 실제 NATS/PostgreSQL·crash journal·부하 원자료 |
| T13 | SX-13 | timeline/graph/근거/가시성·role·session·CSRF·XSS·ETag·다운로드 권한·공개 router. IDOR·raw 노출 시 실패 | 실제 DB 연결 API+브라우저 E2E, 역할별 결과 |
| T14 | SX-14 | VM/network·fixture scope·snapshot/cleanup·실수집/합성 표기·다중 run 격리. 허용 root 밖 변경 시 실패 | VM manifest·전후 checksum·cleanup ledger |
| T15 | SX-15 | audit multi-record join/EOE timeout/rotation·eBPF exec/exit/ringbuf loss·BTF/cap 실패·namespace PID. 기존 audit daemon 중지/경쟁 금지 | Linux VM 실제 kernel, audit/eBPF 대조·권한 표 |
| T16 | SX-16 | contract/build/unit/integration/security/fuzz/load/restore CI와 release digest·SBOM. untrusted PR에서 privileged job/secret 접근 금지 | CI run link·artifact·수동 VM run 증적 |

단위 테스트는 규칙·계약·시간/상태 모델의 경계에 집중한다. 단순 DTO 생성이나 implementation을 그대로 복사한 테스트로 커버리지 숫자를 늘리지 않는다. 멱등성과 승인 같은 경계는 실제 DB·네트워크·OS 테스트가 필수다.

T03의 합성 범위는 mTLS·JetStream·PostgreSQL 통합 경로에서 검증했다. 실제 ETW/Sysmon의 중복 관측과 alias 검증은 독립된 실측 항목이다. [그래프 검증 기록](docs/validation/phase-3-graph.md)

T01/02/03/06/10의 Sysmon 합성 검증은 8건의 정제 및 등록, 읽기 위치 쓰기 실패 복구, 동일 PID·상이한 GUID 음성 대조, R09 근거 검증을 포함한다. Windows 11 원본 기록과 채널 북마크 실측은 별도로 진행한다. [Sysmon 검증 기록](docs/validation/sysmon.md)

## 3. 무해한 사고·장애 검증 시나리오

| 시나리오 | 입력·수행 범위 | 기대 관측과 거부 기준 |
| --- | --- | --- |
| S01 프로세스 관계 | VM fixture launcher가 자식 2개를 실행해 lab root에 text 생성 후 lab sink에 연결 | process.start/exit·parent·file/network provenance, R09 전체 조건만 후보. 파일만/다른 자식 연결은 음성 |
| S02 무결성·설정 변화 | broker 소유 text 1바이트 변경·ACL 변경, VM HKCU의 전용 fixture Run 값 생성 후 즉시 제거 | R01/R02/R10 근거, 변경 전후 digest·반환값. logoff/reboot로 지속 실행하지 않고 cleanup으로 baseline 복원 |
| S03 PID/부모 지연 | 합성 동일 PID 다른 creation time/boot, 실제 VM 짧은 자식 프로세스 churn | 합성 graph expected와 일치, source 없는 parent는 unresolved. 다른 실행에 file/alert 잘못 귀속 0 |
| S04 수집 공백 | collector만 중지·허용 provider 비활성, 합성 clear/invalid bookmark 이벤트, 작은 실습 buffer로 overflow 유도 | 중단/loss/unknown·gap alert. 실제 개인 PC 로그 삭제나 Sysmon 중지 없음. 사건이 없었다는 표시 금지 |
| S05 중복·순서 역전 | 고정 10만건을 20% 중복·0~45초 지연·batch 재전송, 동일 ID/다른 hash 1건 추가 | registry unique·정상 hash duplicate skip·충돌 격리, late 별도 run, 알림 중복 0 |
| S06 crash/단절 | API/NATS/worker를 격리 환경에서 각 commit 경계에 종료, 중앙 10분 연결 차단, outbox publish 후 중지 | durable 기록 전체 재수락·DB effects 한 번, spool 북마크 손실 없음, accepted 외 OS 공백은 구분 |
| S07 clock/window | 합성 시각 ±10분 jump, exactly 10/60/120초 경계, idle source 복귀, future timestamp | 미래 격리·clock unknown·정해진 inclusive/exclusive 윈도, late live 결과 자동 변경 금지 |
| S08 등록 위조 | 두 CSR이 한 token 동시 사용, 만료 token, admin 거절, 다른 SAN/CA:true CSR | 1개 CSR만 예약, server SAN/프로필, key proof 실패/미승인 cert 수락 0 |
| S09 갱신·폐기 | 정상 rekey 후 구 leaf 사용, ledger 폐기와 keepalive·long poll, intermediate 교체, CA unavailable | stream/seq 연속, 폐기 ≤60초 차단, 신뢰 bundle 전환·갱신 실패 표시, 허가 fail closed |
| S10 승인·재생·crash | missing/자기승인/만료/다른 boot·arm·target ticket, 동일 nonce 반복, intent 기록 뒤 crash | fixture 밖 실행 0, nonce 재사용 거부, uncertain 결과 자동 재실행 0, 읽기 전용 reconcile |
| S11 경로/PID 치환 | 검증 직후 파일 rename·reparse/hardlink 치환, PID 재사용, cross-volume/원복 경로 충돌 | 동일 handle/file ID 확인, 범위 밖 수정 0, 거부·사유·audit·복원 충돌 표시 |
| S12 증거 공격 | 내용 1바이트·중간 이벤트 삭제·순서 바꿈·꼬리 삭제·잘못된 cert·self root·archive traversal | 변조 실패 100%, anchor 미제공 꼬리는 completeness-unproven, expired/revoked 과거 유효성 unknown |
| S13 Linux audit | VM fixture exec·파일 생성, audit serial 레코드 분할·rotation·EOE 누락 replay | 실수집 exec/file 관측, serial 결합·partial 표시, 인자 기본 제거, 기존 daemon 유지 |
| S14 eBPF 유실·권한 | lab exec/exit 부하·작은 ringbuf·낮은 capability·BTF 없음 | reserve failure 계수·coverage degraded, verifier/load 실패 안전 종료, 보안 정책 우회 없음 |
| S15 공개 격리 | public build에서 agent/enroll/response/admin 경로·다른 방문자 세션·raw export 접근 시도 | route 부재/접근 거부, 고정 정제 corpus만, 실제 signer/CA/credential 없음 |
| S16 보존·복원 | 만료 event partition·case hold·pending export·DB/blob backup 복원, 복원 전 폐기했던 cert와 소비한 nonce | hold 누락 삭제 0, event expiry 표시·blob 연결 검증, restore quarantine·폐기/seq 대조 전 외부 수락 금지 |

추가 정상 대조군은 IDE build, 압축/해제, 문서 파일 생성, 정상 설치/업데이트 기록 replay, signed/unsigned 자체 fixture 실행, loopback HTTP 연결을 포함한다. 실제 PC의 보호 설정을 끄거나 인증 실패를 반복하지 않는다. R06/R12는 가명 계정의 합성 4624/4625가 기본이고 실제 인증 공격 도구를 사용하지 않는다.

각 상관 규칙은 정상 순서·경계 내 역전·경계 밖 지연·단계 누락·다른 그룹·동일 사건 중복·다른 실제 사건의 같은 payload·state restart를 검증한다. 테스트 reference evaluator는 성능 최적화 엔진과 독립된 단순 모델로 만들고, 무작위 입력의 결과 집합을 비교한다.

T06의 실시간 R09 검증은 종료에 의해 기존 연결 근거가 무효화되는 경우를 포함한다. 같은 탐지 ID에서 유효한 대체 근거와 이전 근거 이력을 검증하고, 대체가 없을 때 재검토 상태를 확인한다. 체크포인트 쓰기 실패 후 탐지·이력·처리 위치가 함께 롤백돼야 한다. 선택 범위 전에 등록된 시작 근거, 등록 순서 역전, 120초 경계와 기존 DB의 인덱스 마이그레이션에서 근거 ID의 일치를 확인한다. [회귀 검증](docs/validation/live-r09.md) · [범위 재분석](docs/validation/recovery-and-replay.md#r09-이력과-범위-재분석)

확장 실시간 규칙은 허용 범위 내 순서 역전, 같은 PID의 중복 집계 구분, 이전 부모 근거 조회, 유휴 시 확정, 늦은·미래 시각 검토, 서명 불일치 거부 및 결과 조회 위치를 확인한다. 상태 저장 실패 후 체크포인트와 출력이 함께 롤백되어야 하며 재시작 후 중복 없이 이어져야 한다. [확장 규칙 통합 시험](docs/validation/live-windows.md)

최초 트리거 14번 이후 16번에 바뀐 탐지는 15~16번 범위에서 근거 `12 → 13 → 15`를 비교하고 변경 사유와 순번을 반환한다. 15번만 조회해 16번의 변경 이력이 섞이지 않는지 확인한다.

Sysmon 회귀는 조회한 등록 순번 직전의 북마크 유실, 범위 안의 재개 및 읽기 성공을 반환하는지 검증한다. 과거 범위가 이후 수집 상태를 읽거나 재개 시점의 과거 공백을 지우면 실패한다.

T02/06/12에 66개 새 부팅, 북마크 유실 후 새 세대 재개, 메시지 네 건에서 포화되는 JetStream, 이력 기반 과거 시점 비교를 포함한다. 정리된 부팅의 늦은 기록은 재검토로 남기고, 브로커는 ACK와 DB 처리 증거가 있는 구간까지만 정리한다. [복구 검증](docs/validation/recovery-and-replay.md)

T12의 빈 브로커 복구는 PubAck 시점의 큐 보존, DB 커밋이 확인된 본문의 선택적 해제, 새 브로커에서 동일 바이트의 나머지 이벤트 재전송을 검증한다. 각 canonical 본문과 등록 이벤트 ID가 일치해야 한다. [커밋 검증](docs/validation/phase-3-ingest.md)

T12의 포화 복구에는 같은 배치의 등록 완료 네 건과 미등록 한 건을 포함한다. 신규 발행이 503일 때 네 건만 로컬 큐에서 해제돼야 한다. 브로커 중단 후 수신기를 다시 시작해도 PostgreSQL 조회가 가능해야 하며, mTLS 폐기와 등록 범위를 동일하게 검사한다. [포화 중 조회 검증](docs/validation/phase-3-ingest.md#2026-12-08-포화-중-커밋-조회-검증)

T12의 연결 복구는 수신기와 등록 워커가 떠 있는 상태에서 실습 브로커를 빈 저장소로 교체한다. 기본 프로필은 스트림과 소비자를 다시 확인해 같은 이벤트 ID를 한 번만 등록하고, 수동 정리 프로필은 이미 확인한 세대와 연결이 다르면 발행을 거절한다. [브로커 재연결 검증](docs/validation/phase-3-ingest.md#2026-12-08-수신기와-워커의-브로커-재연결-검증)

## 4. 성능·정량 완료 검증

### 4.1 공통 측정법

5분 warm-up 뒤 명시한 본 측정 구간을 사용한다. 부하 generator가 요청 시작 시간을 기록하고 비동기 응답을 수집해 느릴 때 전송량을 자동 줄이는 coordinated omission을 피한다. offered/accepted/processed/DLQ/dropped/pending을 분리하고 마지막 backlog drain 뒤 보존식으로 대조한다. 실패 요청과 timeout을 latency에서 제외해 좋은 수치만 만들지 않는다.

중앙 pipeline latency는 서버 수신→alert DB commit, end-to-end latency는 fixture ground truth→alert commit이다. clock 동기 오차를 함께 보고하고 불확실한 host time으로 단일 정확한 지연을 주장하지 않는다. p50/p95/p99/max와 run별 throughput·CPU·RSS·IOPS·fsync/commit latency·WAL·state 크기를 남긴다.

상관 규칙 latency의 시작점은 해당 조건을 만족하는 **마지막 필수 사건의 서버 수신 시각**이다. 첫 단계부터 120초 sequence가 완성되는 데 걸린 시간을 엔진 지연과 합치지 않고 별도 보고한다. 30초 watermark가 양성 경보 전체를 지연시키지 않는지 검사하고, live arrival trace 재현과 event-time offline 분석은 mode별 정답 집합을 사용한다. 같은 occurrence의 추가 근거가 새 중복 alert를 만들지 않는지도 확인한다.

fsync 기준은 NATS sync_interval always, PostgreSQL synchronous_commit on, spool FULL이다. 다른 프로필은 별도 실험 결과로만 공개한다. 고정 1,000만건 corpus는 50개 agent identity·프로세스/file/network/settings 혼합, 2 KiB 평균·64 KiB 최대, 다양한 key cardinality·12개 활성 rule을 사용한다. 탐지가 전혀 발동하지 않는 단순 heartbeat corpus만으로 성능을 발표하지 않는다.

| ID | 환경·워크로드 | 통과 기준 |
| --- | --- | --- |
| P01 agent 정상 부하 | Windows 11 4 vCPU/8 GiB VM, collector+worker 모두, 100 EPS 30분. 별도 idle baseline과 scan 동시 부하도 기록 | CPU는 전체 4 vCPU 용량 대비 평균 ≤5%, 합계 private bytes ≤250 MiB, 앱 내부 drop 0. source loss는 별도 수치·발견 시 원인 |
| P02 수집 ground truth | 무해 fixture 프로세스 1,000개를 정상 부하로 실행, 독립 launcher journal과 Sysmon/ETW 대조 | 선택 process.start의 정상 구간 관측 ≥99.5%, 누락 목록·source별 분모 공개. 핵심 실제 시연 사건은 100% 근거 확인 |
| P03 중앙 지속 부하 | 전용 8 vCPU/16 GiB/free150 GiB Linux, 5,000 EPS×30분=900만건, 16 partition·활성 R01~12 | accepted 대비 최종 committed+명시 DLQ 합계 일치, 정상 valid 입력 DLQ 0·drop 0·중복 alert 0, latency p95 ≤2초/p99 ≤5초, bounded state 유지 |
| P04 burst/복구 | 정상 5,000 EPS 중 10,000 EPS 60초 burst, 별도 100 EPS 중앙 단절 10분=60,000건 | burst backlog 5분 이내 해소·신규 수집 유지, 단절 corpus 2 GiB spool 내·복구 후 10분 이내 적재·누락/중복 효과 0 |
| P05 API/graph | DB 1,000만 events, 20 concurrent readers, 최근24h agent+time query와 bounded graph(200 nodes/500 edges) | query p95 ≤500ms, graph p95 ≤1초, timeout·truncated 표시, DB 실행계획·cold/warm cache 결과 구분 |
| P06 자원 고갈 | 전용 capped volume·작은 큐 quota·network fault·DB unavailable, 다른 프로젝트와 무관한 VM | quota 상한 준수·Publish 실패를 accepted로 응답하지 않음·health gap/backpressure, 기존 host 파일 채움 금지 |
| P07 공개 demo | D2 승인 자원, 최대1 EPS replay·10 concurrent visitors 30분 | app+DB+NATS 합계 hard memory ≤768 MiB, corpus≤100 MiB, 실제 ingest/CA/response 부재. 7일 자원 관찰에 기존 서비스 영향 없음 |
| P08 안정성·복원 | 4시간 정상 워크로드, 24시간 lab soak, 별도 DB/blob restore | high severity 오탐 ≤1건/시간, 반복 run 메모리 지속 증가 원인 없음, RPO≤24h/RTO≤60min 실제 복원 1회 이상 |

S16/P08의 로컬 사전 검증에서는 단일 등록의 DB 백업을 새 클러스터에 복원한다. 이벤트 원본 15건, 서명 체크포인트와 최신 폐기 원장을 대조하고 이전 인증서 거부 및 새 인증서의 기존 커밋 조회를 확인한다. 복원 소요 시간은 새 클러스터 초기화부터 mTLS 조회 검증까지 기록한다. [복원 검증과 재현](docs/validation/backup-restore.md)

복원 수신기 시작 시험에서는 누락되거나 오래된 원장, 오래된 서명 체크포인트, 다른 검증 키, 원본 바이트 손상 각각에서 TLS 수신기를 열기 전에 기동을 거부해야 한다. 성공 후에는 새 인증서에 기존 커밋만 제공하고, 이후 원장이 오래된 사본으로 교체되면 인증을 거부해야 한다. [복원 기동 회귀](docs/validation/backup-restore.md#검증을-통과한-복원-수신기-시작)

수집 재개 회귀는 복원 위치보다 앞서 스풀에서 원본을 해제한 경우를 거부하고, 온전한 스풀에서는 새 세대에서 미커밋 원본 세 건을 이어서 커밋해야 한다. 전환 재시도에서 감사 행은 하나이며 구 세대의 발행·등록·정리는 거부해야 한다. T12 운영 상태 회귀는 DB 잠금 중 브로커 ACK가 독립적으로 유지되는지 확인한다. [복원과 전환](docs/validation/backup-restore.md#합성-등록의-수집-재개)

P03 목표를 못 달성하면 기능을 줄여 완료라고 하지 않는다. profiler로 병목·fsync 비용·DB roundtrip·index/WAL·batching을 분석하고 동일 내구성 조건에서 재측정한다. 하드웨어 부족은 미검증으로 표시하고 실제 측정 범위만 공개한다. 5,000 EPS를 실제 한 대의 PC 이벤트 수집 능력과 혼동하지 않는다.

16개 로컬 등록에서 5,000 EPS를 목표로 한 사전 시험과 2,000 EPS로 60초간 보낸 시험의 수락·등록·탐지 지연 및 최종 정합성을 기록했다. 전체 P03의 환경과 통과 조건은 위 표를 따른다. [부하 실측과 재현](docs/validation/fleet-performance.md)

SX-12·SX-16 및 TM-20 회귀에서는 A의 등록 워커를 정지하고 PubAck 처리를 늦춘다. A는 커밋 전 발행 한도에서 429를 반환해야 한다. A의 발행 확인이 늦는 동안 B는 같은 브로커에서 커밋해야 한다. A 수신기를 재시작한 후에도 한도가 유지되어야 하며 워커 복구 후 각 스트림의 커밋 순번·해시·소비 ACK 위치를 확인한다. [과부하 격리 검증](docs/validation/fleet-performance.md#스트림별-과부하-격리)

T12의 결합 장애 회귀는 PubAck 유실 뒤 같은 저장소의 브로커와 수신기를 재시작한다. 커밋 전 재제출은 과부하 상태를 반환해야 하며 브로커에 중복 저장이 없어야 한다. 일부 소비 ACK 뒤 워커를 재시작하고 최종 원본 바이트·헤드·세대·ACK 위치를 대조한다. 상태 로그 시험에서는 검역을 포함한 브로커 ACK 위치와 에이전트 커밋 위치가 달라질 때 각 순번의 기준과 관측 시각을 확인한다. [결합 장애와 운영 상태 검증](docs/validation/fleet-recovery.md)

T12/T16의 스트림 교체 회귀는 브로커가 이벤트를 저장한 뒤 수신기가 응답하기 전에 시험 전용 스트림의 세대를 바꾼다. 진행 중 요청과 재시도에서 503, 새 스트림 저장 0건, 이전 DB 헤드, 대기 중인 원본 바이트를 함께 확인한다. GitHub PR은 스트림 교체, 발행 응답 유실, 복원 승인 회귀를 실행한다. 전체 DB 통합은 수동으로 실행한다. [회귀 절차](docs/validation/fleet-recovery.md#연결-유지-중-브로커-스트림-교체)

수신기를 재시작한 뒤 DB의 보존 세대와 빈 브로커가 충돌하면 신규 발행이 503이고 기존 커밋 조회가 성공해야 한다. 워커의 DB 커밋 직후에 소비자를 교체하면 새 소비자의 ACK 위치는 0이어야 하며 검증해 재생한 뒤에만 전진해야 한다. [재시작 경계](docs/validation/fleet-recovery.md#수신기-재시작과-소비자-교체)

T11/T16의 복원 회귀는 세대 전환과 대기 중인 구 워커의 등록을 같은 DB 행에서 경합시킨다. 전환 뒤 DB 순번과 구 소비자 ACK가 그대로인지, 새 세대에서 원본이 순서대로 재생되는지 확인한다. 전환 전부터 이어진 TLS 연결, 구 수신기의 새 연결, 승인 전에 기동한 다음 세대 수신기의 요청은 모두 거부돼야 한다. 승인된 설정과 원장으로 기동하면 수집이 재개돼야 한다. 다음 수신기의 기동 전·후로 과거 폐기 원장을 대체해 연결이 거부되는지 확인하고 기존 감사 행의 별도 승인 해시도 검증한다. [복원 회귀](docs/validation/backup-restore.md#합성-등록의-수집-재개)

T12의 합성 HTTP 계측은 발행 확인 유실과 세대 교체가 서로 다른 503 원인으로 기록되는지 확인한다. 계측을 끈 경로에서는 진단 헤더가 없어야 한다. 같은 코퍼스와 내구성으로 반복한 부하는 원인별 합계를 실제 503 시도 건수와 대조한다. [503 계측과 반복 측정](docs/validation/fleet-performance.md#503-원인-계측과-r09-반복-측정)

단독 발행 비교는 같은 JSONL을 새 브로커에 같은 .NET 발행 코드로 보낸다. 브로커의 파일 저장과 동기화 조건을 유지하고 발행 확인을 집계한다. 전체 경로와 비교할 때 DB 커밋과 탐지까지 걸린 시간은 별도 지표로 본다. 2,500 EPS 60초 시험을 두 번 수행했으며 두 실행 모두 기한을 넘긴 건이 있어 기존 2,000 EPS 회귀 기준을 유지한다. [성능 측정 결과](docs/validation/fleet-performance.md#브로커-단독과-전체-경로-비교)

예약부터 첫 요청 시작까지의 지연, 첫 시도부터 최종 응답까지의 지연, 제한 시간 안에 시작한 건수와 미전송 건수를 각각 기록한다. `--timeline`은 등록별 요청 범위와 DB·분석 커밋 범위를 같은 시작점을 기준으로 내보낸다. `--require-pass`는 JSON을 기록한 뒤 기준 미달에 종료 코드 2를 반환한다. 단일 호스트의 두 실행 경로는 `--broker-only-first`로 순서를 뒤집어 비교할 수 있다. [성능 도구](tools/benchmark_fleet.py)

혼합 부하에서는 순차·횟수·고유값·조상 탐지의 근거 목록을 SQL 결과와 대조한다. 예상 결과의 누락, 추가 탐지, 잘못된 근거, 재검토는 정확성 실패다. `verify_local.py`와 GitHub Actions 수동 통합 워크플로는 고정 시드로 2스트림에 900건을 예약하고 예상 탐지 900건 전체를 검증한다. 로컬 회귀는 같은 코퍼스를 윈도 엔진의 R09 한 규칙으로 평가해 탐지 300건의 근거도 검증한다. 자동 회귀는 정확성을 판정하고 지연은 별도 부하 시험에서 판단한다. [혼합 부하 결과](docs/validation/fleet-performance.md#네-규칙-혼합-부하)

통제 부하는 바이트가 같은 코퍼스와 같은 윈도 엔진으로 규칙 수를 비교한다. 브로커 수 비교에서는 네 규칙과 수신 프로세스 수, 배치 크기, 저장 내구성을 고정한다. 등록 기한 판정은 클라이언트가 PostgreSQL 커밋 완료를 받은 시각에 적용한다. 로그 기록 시각, 기한 후 커밋 건수와 배치 수, 마지막 배치 크기 및 초과 시간을 별도로 보존한다. [통제 부하 계획과 결과](docs/validation/fleet-performance.md#같은-윈도-엔진에서-규칙-수와-브로커-수-비교)

SX-12·SX-16의 부하 진단은 늦은 DB 범위와 요청별 마감 상태를 교차 계산한다. 앞선 요청보다 뒤의 HTTP 200이 먼저 와도 미시작, HTTP 응답 대기, DB 커밋 대기 건수가 정확해야 한다. 세 건수의 합은 전체 기한 초과 건수와 같아야 한다. 429와 503 원인도 스트림별로 대조한다. 혼합 코퍼스의 등록 전용 대조군은 분석 워커를 끄고 체인·DB 커밋·ACK를 확인한다. 분석 워커의 결과 쓰기를 수정한 뒤에는 상태 쓰기 실패 시 결과와 체크포인트가 함께 롤백되고, 재시작 뒤 결과 커서와 근거 목록이 이어지는지 확인한다. [마감 회귀](tests/integration/check_fleet_deadline.py) · [스트림별 부하 기록](docs/validation/fleet-performance.md#스트림별-기한-초과와-탐지-결과-쓰기)

T12·T16의 합성 선행 인출 회귀는 두 번째 레코드를 가져온 뒤 워커를 종료하거나 소비자를 교체한다. 종료 직전과 교체 뒤에 미커밋 레코드가 DB에 추가되거나 ACK 위치를 전진시키지 않았는지 확인한다. 같은 DB에서 워커를 다시 시작해 본문 바이트, 헤드, 순번, 고유 ID와 연속 ACK 위치를 대조한다. 부하 시험에서는 매 N번째 등록 배치의 개별 DoubleAck 표본과 배치 완료 시간을 함께 수집하고, 스트림별 동시 HTTP 요청 한도 1과 2를 동일 코퍼스로 비교한다. [복구 회귀](tests/integration/check_receipt_restart.py) · [성능 검증](docs/validation/fleet-performance.md#개별-ack와-선행-인출-및-http-동시성-비교)

혼합 부하 보고서에서 하나의 탐지 앵커에 대응하는 요청 시작과 등록·탐지 커밋 응답을 대조한다. 등록과 탐지 로그의 출력 순서가 바뀌어도 같은 시퀀스를 연결하고 음수 관측 간격을 보존해야 한다. 동일 탐지를 두 HTTP 배치 크기로 나눈 회귀에서 이벤트별 명목 예약 지연이 같아야 한다. 요청 크기 비교는 네 규칙의 결과별 근거와 ACK 위치까지 확인하며, 기준선과 후보를 역순으로 반복한다. [마감 및 구간 회귀](tests/integration/check_fleet_deadline.py) · [배치 크기 성능 검증](docs/validation/fleet-performance.md#요청-배치-크기와-탐지-지연-구간-비교)

초기 연결과 마감 구간 회귀는 10초 경계의 요청이 다음 예약 구간에 들어가고, 시작 지연이 정확히 1초인 요청과 1초를 넘긴 요청이 구분되는지 확인한다. 마감 후 커밋된 범위는 같은 스트림과 시각 및 순번 범위의 워커 계측과 연결해 인출 후 남은 시간과 DB 잠금·삽입·커밋 시간을 대조한다. 예열 부하 시험에서는 예약 시각을 공통 기준으로 유지하고, 명시적으로 연 소켓을 실제 HTTP 요청에서 재사용했는지 확인한다. [마감과 초기 연결 검증](tests/integration/check_fleet_deadline.py) · [예열·배치 90건 비교](docs/validation/fleet-performance.md#초기-mtls-연결과-90건-요청-배치-비교)

가변 요청 회귀는 첫 180건의 분할과 마지막 120건의 균등화가 순번을 연속으로 보존하는지 확인한다. 마감에 걸친 DB 커밋 범위를 실제 HTTP 요청 경계와 교차해 기대 건수를 산출해야 한다. 요청 경계가 달라도 같은 탐지 응답은 같은 이벤트 명목 예약 지연을 가져야 한다. [가변 요청 경계 회귀](tests/integration/check_fleet_deadline.py) · [가변 배치 부하 시험](docs/validation/fleet-performance.md#첫-요청-분할과-마지막-요청-균등화)

PubAck 회귀는 이벤트 순번으로 응답 관측 시각을 연결한다. 뒷순번 응답이 먼저 관측돼도 각 이벤트의 발행→응답 지연과 발행 그룹의 응답 분산을 정확히 계산해야 한다. 등록 회귀는 최종 삽입 묶음이 행 상한에 도달한 상태에서 헤드 갱신을 실패시키거나 워커를 종료한다. 이벤트·헤드·ACK가 전진하지 않아야 하며, 같은 배치 내 중복과 부분 ACK 재전달 뒤 원본과 연속 ACK 위치를 대조한다. [PubAck 표본 회귀](tests/integration/check_fleet_deadline.py) · [등록 실패와 재전달](tests/integration/check_jetstream_ingest.py)

시작 시차를 둔 부하는 스트림별 예약 시각을 검증하고 공통 등록 기한을 적용한다. 탐지 지연은 해당 스트림의 요청 예약 시각부터 계산한다. 가져오기 상한 비교는 SQL 삽입 행 수 상한과 실제 브로커의 미확인 메시지 한도를 고정하고, 각 배치의 소비자 세대 확인·메시지 확인·다음 가져오기 시각을 대조한다. [시차와 배치 실측](docs/validation/fleet-performance.md#송신-시작-시차와-등록-배치-비교)

로컬 단계별 사전 검증은 500·1,000·2,000 EPS의 목표 시간과 기한 내 수락 건수를 각각 기록한다. 제출 종료 뒤 등록·검역·미처리 건수를 맞춰 보고, R09의 근거 순번과 브로커 소비 확인 위치를 대조한다. 파일 크기와 등록→탐지 p95/p99, 송신 완료 후 적체 해소 시간도 함께 기록한다. [계측 결과](docs/validation/live-r09.md#2026-12-09-단계별-목표-부하)

연결 재사용 모드는 HTTP 배치의 예정·전송·수락·등록 완료 시각을 기록한다. 다중 요청에서는 브로커 순서가 바뀐 레코드 수를 추가로 측정하고, PostgreSQL 체인·R09 근거와 커밋 후 소비 확인을 대조한다. 삽입 상한 1과 32를 교차 실행해 삽입 SQL 왕복 횟수, 등록 배치 시간과 탐지 지연을 비교한다. [추가 계측](docs/validation/live-r09.md#2026-12-09-커밋-알림과-다중-행-삽입)

### 4.2 정확성 보존식과 경계

```text
generator valid IDs = 최종 unique committed IDs
accepted IDs = committed IDs ∪ pending IDs ∪ 명시적 DLQ IDs
같은 event_id + 같은 hash → 업무 효과 1회
같은 event_id + 다른 hash → 충돌 격리, 정상 commit 금지
같은 input + rule/clock/schema version → 같은 alert evidence set
승인/arm/target/TTL/nonce/online gate 중 하나 실패 → action count 0
```

각 집합의 중복·교집합·미확인 pending을 점검한다. OS가 생성하기 전 사건과 durable commit 이전 사건을 accepted 집합에 넣지 않는다. TTL이 지나거나 물리적 디스크가 파괴된 사건은 설정된 보장 밖이며 해당 실패를 성공 통계에서 숨기지 않는다.

## 5. 장애 주입·암호 검증

### 5.1 내구성과 crash window

계측 barrier로 spool transaction 전/후, PubAck 전/후, registry/state/alert transaction 전/후, consumer ACK 전/후, outbox publish 전/후, blob rename 전/후, response intent/action/result 전/후에 중단을 주입한다. 각 지점 최소 20회 반복하며 ID 집합·state hash·alert key·nonce ledger를 대조한다. 무작위 종료만으로 모든 경계를 검증했다고 하지 않는다.

브로커/worker 프로세스 종료와 게스트 OS 강제 중단을 구분한다. 전원 손실에 가까운 실험은 snapshot이 있는 전용 VM과 복구 가능한 volume에서만 실시하고 hypervisor flush·host cache의 한계를 적는다. 실제 호스트 전원 차단·운영 서버 kill·운영 디스크 fill을 하지 않는다. 단일 노드의 물리 디스크 영구 파괴는 recovery 보장 밖이며 backup 복원으로 별도 검증한다.

worker 파티션 lease 만료·두 consumer 경쟁을 만들어 stale fencing generation의 commit을 거부하는지 확인한다. DB commit 실패에서 cache state가 진전됐어도 재시작/rollback 후 기준 상태로 돌아와야 한다. MaxDeliver advisory가 발생하면 원본 event가 DLQ ledger와 연결돼야 하며 단순 ACK 누락으로 조용히 멈추면 실패다.

실습 회귀는 발행 묶음의 중간 PubAck 유실 뒤 실제 브로커를 재시작하고 같은 이벤트를 다시 보낸다. PostgreSQL은 복수 삽입 뒤 커밋 전 오류와 워커 프로세스 종료를 주입해 등록 위치와 소비 ACK를 확인한다. 전체 커밋 뒤 한 이벤트만 ACK하면 남은 이벤트가 중복으로 소비 확인되며 순번·헤드·고유 ID 개수가 처음 기록과 일치해야 한다. [등록 복구 검증](docs/validation/phase-3-ingest.md#2026-12-09-제한된-동시-발행과-등록-배치)

R09 회귀는 알림 전용 연결을 종료한 뒤 재구독을 확인하고, 알림을 생략한 등록도 체크포인트 조회로 처리되는지 확인한다. 등록 회귀는 같은 트랜잭션에 첫 이벤트와 그 중복을 입력해 등록 1건·중복 1건으로 처리하는지 확인한다.

동시 mTLS 발행 회귀는 후속 배치가 기다리는 중에 수신기를 종료한다. 수신기 재시작 전 브로커가 비어 있고, 재시작 후 수락·등록 순번과 마지막 해시, R09 근거가 일치해야 한다. 하나의 배치에 공백이 있는 경우 앞의 연속 구간을 처리하는지, 선행 이벤트가 오지 않으면 재시도 응답을 보내는지도 확인한다. 성능 검증은 첫 전송→등록 커밋과 첫 근거 전송→탐지 커밋의 p95·p99를 기록하고, 같은 내구성 설정에서 발행 창 4·8·16·32를 각각 반복 비교한다.

SX-05/06/11/12/16 회귀는 커밋된 ID와 다른 본문을 제출할 때의 감사 실패·재시도·중복, 3초 DB 잠금과 1초 대기 기한, 암호화 큐 전송 재개, 서로 다른 두 등록의 브로커 포화 격리를 검증한다. 규칙은 같은 입력에 독립적으로 계산한 횟수와 고유값 근거 순번, 확정 조상, 잘린 서명과 다른 공개키 거부를 확인한다. 서명 후 JSON 키 순서를 바꾸면 원래 서명이 유효해야 한다. 임계값을 바꾸면 검증·분석·버전 비교가 모두 실패해야 한다. 하트비트는 등록 불일치와 잘못된 본문을 거부하며 수집 상태 미확인과 인증서 만료 임박을 구분한다. [재현 및 범위](docs/validation/fleet-recovery.md)

### 5.2 암호학·증거 golden vectors

- JCS: key 순서·공백·Unicode·escape·빈 객체·decimal string·중복 key·잘못된 UTF-8/서로게이트·금지 number. RFC vector와 C#/Rust digest 교차 대조.
- SHA-256 chain: genesis·연속·중간 삭제·순서 교환·record field 변경·다른 stream 끼워넣기·restart chain·누락 checkpoint·알 수 없는 tail.
- 커밋 체크포인트 회귀는 같은 스트림의 12번과 15번을 독립 키로 서명한다. 최대 순번을 사용해 유효한 12건 패키지를 거부하는지, 변조된 체크포인트와 다른 키, 파일명 변경, 동일 순번 덮어쓰기를 차단하는지 검증한다.
- 분할 증거 회귀는 합성 등록 이벤트 10,200건을 세 조각으로 내보내 최신 체크포인트와 대조한다. 조각 누락·중복·재정렬 매니페스트를 다시 서명해도 실패해야 하며, 중간 조각의 바이트 변경도 거부한다.
- 검증자 상태 회귀는 12번에서 15번을 기록한 뒤 12번으로 돌아간 보관본, 동일 순번의 다른 헤드, 더 큰 순번으로 이어진 상충 체인, 상태 파일 유실을 거부하는지 확인한다. 검증 실패 후 기존 상태를 다시 읽어 순번을 유지했는지 확인한다.
- 체크포인트 키 교체는 이전 상태를 보존한 채 새 키로 15→10,200번을 검증한다. 미승인 새 키·전환 문서 변조·이전 키 재사용·새 키로 서명한 오래된 보관본 및 상충 체인을 거부한다.
- ECDSA P-256: C# 서명/Rust 검증과 반대 방향, 정확한 64-byte P1363, DER 입력 거부·다른 domain/profile/key·변조 signature 실패. randomized signature bytes의 비결정성을 정상으로 인정.
- AES-GCM: key/nonce/tag/AAD/ciphertext 변경 실패, nonce counter crash 복구·segment key rotation. 중복 key/nonce 조합 발생 시 release 실패.
- X.509: untrusted root·wrong issuer/SAN/EKU/key usage·CA:true leaf·expired/not-yet-valid·revoked·retired·issuer rotation·새 CSR SPKI mismatch. 온라인 상태 미확인과 유효 서명 판정을 구분.
- 실습 인증서 전환은 동일한 수신기와 기존 TLS 연결에서 전환 전·후의 새 leaf와 이전 leaf를 시험한다. 순번 연속성·v1 원장 이행·겹침 기한·폐기 후 403/TLS 차단·재시작 뒤 상태 보존을 확인한다.
- Package: byte/hash/길이 불일치·중복 entry·누락 object·archive traversal·ADS·absolute path·symlink/hardlink·압축폭탄·파일 수/해제량 상한. 해제 없이 streaming 검증 가능한 범위 우선.
- 신뢰 출력: content integrity/signature trust/chain completeness/historical validity 별도 결과. 동봉 root만으로 trusted가 되거나 receipt 없는 tail을 complete라 하면 실패.

## 6. 보안 테스트와 release gate

| ID | 대상·방법 | 통과 기준 |
| --- | --- | --- |
| G01 API 권한 | role×endpoint×workspace×객체 소유권 matrix, sequential/임의 ID·download replay·ETag 충돌 | 비권한 읽기/쓰기/승인/다운로드 0, 실패 시 정보·다른 객체 존재 노출 최소화 |
| G02 웹/세션 | 로그 필드 XSS·CSP·CSRF·cookie·MFA 우회·login rate·session revoke·SSE 재접속 | script 실행/CSRF mutation/MFA 생략 승인 0, 만료 세션 자료 접근 금지 |
| G03 mTLS ingress | cert 없음/wrong CA/EKU/expired/revoked, 위조 cert header, backend 직접 접근 | 잘못된 identity 수락 0, 폐기≤60초, Unix socket ACL 우회 실패 |
| G04 DSL/state DoS | regex worst case·AST 깊이·group/partial 폭증·unknown operator·YAML alias/tag·rule I/O | 예산 초과 안전 거부·health, worker 전체 무응답·외부 접근 없음 |
| G05 정책/업데이트 | pack byte 변경·old signed version·다른 signer·baseline 자동승격·잘못된 hot reload | 검증되지 않은 활성화 0, 기존 state 버전 유지·잘못된 rollback 거부 |
| G06 parser fuzz | envelope/XML metadata/audit/DSL/evidence archive/인증서 wrapper의 seed corpus+mutation, 비특권 격리 | 각 parser 최소 5분·10만 입력 목표, crash/hang/outside write 0; 실제 실행 수·coverage·재현 seed 공개 |
| G07 key/crypto | 키 ACL·non-exportability 경계·nonce reuse·purpose confusion·P1363·trust anchor | 다른 역할 키 접근/서명 용도 혼용 0, cross-language vector 일치 |
| G08 개인정보 | token/command line/환경변수/개인 경로를 포함한 합성 입력으로 log/spool/export/public artifact 검사 | 금지 필드 유출 0, raw opt-in/정제 lineage·보존·다운로드 audit 일치 |
| G09 supply chain/CI | dependency audit·SBOM·이미지 scan·Actions SHA pin·PR 권한·release signature 검증 | 영향 있는 미해결 high/critical 0, privileged runner는 untrusted PR 실행 안 함, secret 노출 0 |
| G10 signer/response | CA template SAN/key usage 주입·임의 digest signing 요청·승인 ticket 위조/재생·local arm 원격 확대 | 범용 signing oracle·범위 밖 대응 0, 모든 거부 reason/audit 기록 |

보안 검증은 소유한 local/lab endpoint만 대상으로 한다. 필요 도구는 승인된 정적 분석·dependency scanner·브라우저/API test·libFuzzer/cargo-fuzz 등이며 실제 운영 서비스를 무차별 스캔하지 않는다. 사용한 도구 버전과 룰을 고정한다. 중요 결함은 수정 후 해당 회귀와 관련 경계 검증을 다시 실행한다.

## 7. CI/CD와 최종 승인 조건

### 7.1 Job 설계

1. PR 비특권 job: .NET/Rust/TS format·lint·build, schema/rule fixture, crypto golden, unit/property, secret scan·lockfile 검사. 최소 GitHub token 권한·Actions commit SHA pin.
2. Linux integration job: ephemeral PostgreSQL/NATS로 dedup/state/outbox/fencing·API 권한·retention·migration/restore 검증. 테스트마다 새 schema/volume과 비운영 계정 사용.
3. Browser job: 공개/관리 콘솔 role·시나리오·CSRF/XSS·unknown 표시·다운로드·세션 격리. 실패 screenshot/trace는 민감정보 정제 후 보관.
4. Windows hosted job: 비특권 contract·parser·spool·replay·verifier와 build. hosted runner에서 ETW kernel/session/service privilege가 있다고 가정하지 않음.
5. 수동 승인 lab job: 신뢰한 branch의 서명된 artifact를 snapshot VM으로 전달해 Windows service/ETW/Sysmon/response, Linux audit/eBPF 실제 수집 검증. public PR의 코드를 관리자 runner에서 실행하지 않음.
6. 선택 실행 성능/fuzz job: 전용 머신·고정 dataset으로 P01~08와 G06. 자원 비용상 매 PR 전체 부하를 반복하지 않고 영향 있는 변경/단계 gate에서 실행.
7. Release job: 검증 완료 artifact digest·SBOM·checksums·서명·지원표·검증 보고서 생성. 기본은 artifact 생성까지이며 운영 배포는 별도 승인된 변경 packet으로 실행.

네트워크/OS 환경 차이로 skipped된 항목은 passed가 아니다. 실제 OS 검증 증적을 release checklist에 첨부해야 한다. 모든 검증을 mock만으로 대체하지 않는다.

### 7.2 완료 gate

- SX-01~SX-16 각각 implemented/validated/documented, T01~T16 결과·제한·증적 연결.
- R01~R12 고정 양성 최소3·음성5·경계/누락2씩: 양성100%, 음성 오탐0. 요구 source가 없으면 unknown을 검증하고 전체 rule 통과로 계산하지 않음.
- Windows/Linux 실제 수집과 공통 engine·evidence verifier 통합, 모든 P0 위협의 거부 테스트 통과.
- P01~P08·G01~G10 결과와 미충족 항목 공개. 목표 미달/장비 부재를 완료로 바꾸지 않음.
- 변조·오인증서·승인 없는/일반 PC 대응 실행 0, 지명한 장애 범위 durable 사건 누락/중복 업무 효과0.
- DB/blob restore·PKI 폐기 상태 복구·retention/hold·rollback 실험과 운영 runbook.
- 운영 변경은 승인 범위 내에서만 수행하고 기존 서비스 smoke·자원 영향 기준 통과.
- 공개 demo의 합성/재생/실측·권한·coverage·수집 불완전성·서명 한계가 포트폴리오에 명시됨.

Phase 0의 완료 gate는 이 계획을 실행하는 것이 아니라 문서가 서로 충돌하지 않고 테스트 가능한 기준을 갖추었는지 확인하고 사용자 설계 검토를 받는 것이다. Phase 0 검토 이후에만 P1을 시작한다.
