# SentinelX 위협 모델

기준일: 2026-12-07 KST · 버전: 0.1 · 상태: **설계 초안 / 완화책 구현·검증 전**

분석 방법은 자산·공격자·데이터 흐름·신뢰 경계를 먼저 정의하고 STRIDE 관점으로 위협을 식별하는 방식이다. 표의 위험도는 설계 우선순위이며 실측 위험 확률이나 보안 인증 결과가 아니다. 상세 통제는 [ARCHITECTURE.md](ARCHITECTURE.md), 검증은 [TEST_PLAN.md](TEST_PLAN.md)에 연결한다.

## 1. 보호 대상과 보장 범위

| 자산 | 보호 목표 |
| --- | --- |
| 장치와 기존 서비스 | 수집으로 인한 훼손 방지, 대응 권한 오남용 방지, 기존 운영 자원 격리 |
| 이벤트·프로세스 관계 | 수신 후 변경·ID 충돌·잘못된 귀속 검출, 관측 공백 표시 |
| 규칙·정책·baseline | 승인되지 않은 변경과 rollback 방지, 버전·근거 유지 |
| 장치 개인키·등록 token | 유출·위장 등록·만료/폐기 후 사용 방지 |
| CA·ticket·evidence signer | 키 용도 분리, 승인 없는 서명 방지, 폐기·복구 |
| 사건·증거·감사 | 기밀성, 접근 통제, 변경 검출, provenance·보존/삭제 추적 |
| 사용자 계정·승인 | 세션/역할 탈취 방지, 대상이 바뀐 뒤 승인 재사용 방지 |
| 파이프라인 상태 | 재처리 일관성, 처리 누락/중복 효과 검출, 자원 상한 |

EDR 관측이 보호하려는 호스트보다 항상 높은 신뢰를 갖는다고 가정하지 않는다. user-mode 센서이며 악의적인 관리자·kernel 공격자에 맞서 은밀하게 지속되거나 무력화를 막는 제품이 아니다. 호스트를 보호하기 위해 자격 증명, 메모리, 사용자 콘텐츠를 광범위하게 수집하지 않는다.

## 2. 공격자와 환경 가정

| 공격자/오류 주체 | 가능한 능력 | 대응과 한계 |
| --- | --- | --- |
| 인터넷 공격자 | 요청 위조·재생·대량 전송·TLS 중간자 시도 | 서버 인증·mTLS·quota·요청 크기·등록 제한 |
| 일반 로컬 사용자/프로세스 | 파일명·로그 필드·허용 경로 자료 조작, PID churn, 제한된 IPC 접속 | 비신뢰 입력·service SID ACL·대상 stable ID 검증 |
| 탈취된 agent 키/침해된 agent | 자기 장치의 합법적 TLS로 가짜 사건·거대한 payload·시계 조작 | 장치 단위 제한·서명·폐기·수집 신뢰 표시. 실제 사건 진실성은 보장 불가 |
| 권한 낮은 콘솔 사용자 | 다른 사건 ID·download URL·승인 API 추측 | object authorization·workspace scope·role/MFA·audit |
| 악의적 규칙 작성자 | regex/state 폭증·오탐 유발·자료 누출 의도 | 제한 DSL·예산·no I/O·서명 pack·shadow 검증 |
| 서버 앱 프로세스 침해 | 앱 DB 계정·내부 publish·서명 요청 경로 악용 | DB role 분리·signer 정책·로컬 대응 gate. 앱 권한 내 데이터 노출 가능 |
| 서버 root/ingress 관리자 침해 | 프록시 헤더·파일·DB·온라인 키 교체/탈취 | 오프라인 root·외부 receipt 사본·장치 로컬 제한. 서버 전체 신뢰 보장 불가 |
| 호스트 admin/kernel 공격자 | 수집기 중지·시계/로그/센서 조작·키 사용·메모리 접근 | 중단/불일치 탐지 가능한 부분 기록. 완전한 방어·증거 진실성 보장 불가 |
| 실수한 운영자/결함 | 잘못된 baseline·retention·인증서 갱신·migration·서버 자원 고갈 | 변경 검토·dry run·backup·복원·단계 배포·rollback |

소유/관리 권한이 확인된 장치, 신뢰할 수 있는 설치 패키지, 정상 동작하는 암호 primitive와 OS API, flush를 이행하는 실험 디스크를 기본 가정으로 한다. 이 가정이 깨지면 보장이 어떻게 달라지는지 결과에 명시한다. 테스트 환경은 production 자격 증명과 단절하고 Windows VM snapshot과 host-only network를 사용한다.

## 3. 신뢰 경계와 검증 책임

| 경계 | 통과 자료 | 수신 측 책임 |
| --- | --- | --- |
| B01 OS/provider → collector | ETW/EVT/audit/BPF byte와 metadata | 버전/길이/타입/인코딩 검증, pointer 수명, 권한·loss 표시 |
| B02 collector → agent IPC | 허용 이벤트·상태 | peer token·ACL·framing·최대 크기, 허용 type 외 거부 |
| B03 agent → 디스크/키 저장소 | spool·bookmark·seq·checkpoint | ACL·AEAD·fsync·원자성·quota·불완전 기록 복구 |
| B04 agent → 인터넷 → ingress | TLS cert·batch·정책 요청 | server 인증, client trust/기간/EKU, rate/body/timeout |
| B05 ingress → 앱 | 검증된 cert header·본문 | Unix socket ACL, 헤더 덮어쓰기, chain/SAN/ledger 재검증 |
| B06 앱 → CA/signer | 승인 CSR·ticket/manifest digest | 용도·identity template·승인·주체·속도 검증; 범용 signing oracle 금지 |
| B07 앱 → NATS → worker | 비신뢰 사건·작업 | subject ACL, schema/hash, consumer fencing·멱등 트랜잭션 |
| B08 worker/API → DB/blob | 이벤트·상태·증거 | 전용 role·RLS·DDL 분리·crypto·custody·보존 |
| B09 브라우저 → API | 세션·조건·사건 ID·승인 | 인증·CSRF·object 권한·ETag·MFA·HTML escaping |
| B10 중앙 ticket → agent → response broker | 고정 action·target·nonce | 서명·온라인 허가·로컬 arm·TTL·manifest·handle 재검증 |
| B11 evidence package → verifier | archive·manifest·인증서·객체 | 외부 trust anchor·길이/경로 상한·서명/hash·historical validity 구분 |
| B12 public replay → private lab/기존 서버 | 배포 artifact·정제 corpus | 분리 build/DB/계정/네트워크, 실제 agent/CA/대응 route 부재 확인 |

가장 위험한 신뢰 확대는 B05의 인증 헤더 신뢰, B06의 서명 요청, B10의 원격 대응, B11의 자체 동봉 root 신뢰다. 이 네 경계는 정상 동작 데모 외에 거부 테스트를 필수로 한다.

## 4. 위협 목록과 검증 연결

P0는 구현 단계 진입/완료 전에 반드시 해결해야 하는 설계 보안 조건, P1은 기능 완료 시 함께 검증해야 하는 항목이다. 표의 통제는 계획 상태다.

| ID / 우선 | 위협·유형 | 예방·검출·복구 | 검증 |
| --- | --- | --- | --- |
| TM-01 P0 | 일회 등록 token 탈취/재사용, CSR SAN 위조 · S/E | token hash·10분 TTL·CSR SPKI 예약·관리자 fingerprint 비교·SAN 서버 결정·idempotency | T11, S08 |
| TM-02 P0 | agent cert/키 유출·폐기 후 연결 유지 · S | CNG/ACL·짧은 leaf·request별 ledger·≤60초 차단·key rotation·re-enroll | T11, S09 |
| TM-03 P0 | 외부가 인증 프록시 헤더 위조 · S/E | 전용 mTLS listener·헤더 덮어쓰기·socket ACL·앱 cert/ledger 검증 | T11, 보안 G03 |
| TM-04 P0 | event ID 재생 또는 같은 ID 다른 payload · T/R | broker 키에 서버 계산 digest 포함·DB stream/seq 고유키·tombstone floor·충돌 격리 | T06/T12, S05 |
| TM-05 P1 | PID 재사용·부모 지연·alias 오결합 · T | boot/start identity·source GUID·수명 일치·불명확 candidate·지연 종료로 무효화된 근거의 이력 보존 | T03, T06, S03 |
| TM-06 P0 | OS/collector 유실과 로그 삭제를 정상으로 표시 · T/R | 공백 상태와 운영자 승인 순번, 이전·새 채널 세대, 손실 미확인 표시 및 소스 신선도 | T02, S04 |
| TM-07 P0 | command line/XML/경로에서 비밀·개인정보 유출 · I | default deny 필드·원본 opt-in·가명화·export 검토·retention·secret scan | T02/T10, 보안 G08 |
| TM-08 P0 | DSL regex/그룹 폭증·YAML 객체 생성 · D/E | strict AST·no tags/alias/code·길이/상태/시간 예산·no I/O·격리 health | T05/T06, G04 |
| TM-09 P1 | 규칙/baseline 무단 교체·과거 취약 pack rollback · T | 서명 hash·승인·버전 floor·shadow replay·state version isolation | T04/T05, G05 |
| TM-10 P0 | broker ACK/DB commit 간 crash로 누락·중복 alert · T/R | ID·digest 커밋 확인까지 spool 본문 보존·개별 PubAck 매칭·배치 커밋 후 개별 소비 ACK·재연결 시 스트림 검증·fsync·dedup | T12, S05/S06 |
| TM-11 P1 | 공격자가 장치 timestamp를 앞뒤로 조작 · T/D | 수신 시각 보존·future bound·skew/clock unknown·bounded watermark·late 별도 run | T06, S07 |
| TM-12 P0 | 대응 plan 승인 후 target/action 치환·ticket replay · E/T | immutable digest·MFA·별도 제안/승인·nonce fsync·TTL·agent/boot/arm binding | T09, S10 |
| TM-13 P0 | 일반 PC 또는 비fixture 대상에 대응 · E | broker 기본 비활성·로컬 arm·고정 action·로컬 manifest·handle/job/file ID | T09, S11 |
| TM-14 P0 | symlink/reparse/hardlink/경로 교체로 파일 탈취 · E/T | broker 소유 root·동일 handle·최종 경로·link count·same-volume move·restore 충돌 거부 | T04/T09/T10, S11 |
| TM-15 P0 | 증거 바이트·순서·꼬리 삭제·자체 root 주입 · T/R | hash chain·서명 checkpoint·외부 receipt·명시 expected seq·외부 trust anchor | T10, S12 |
| TM-16 P0 | archive traversal/압축폭탄/인증서 parser 공격 · E/D | read-only verifier·해제/파일 수/경로/형식 제한·검증된 parser·fuzz | T10/T16, G06 |
| TM-17 P0 | 키/nonce 재사용·키 용도 혼동·서명 encoding 오해 · T/I | blob/segment별 key·counter nonce·AAD·용도별 trust store·P1363 vectors | T10/T11, G07 |
| TM-18 P0 | 콘솔 IDOR/역할 우회·CSRF/XSS·session theft · S/I/E | object 권한·RLS·CSRF·MFA·cookie·escaping/CSP·session revoke | T13, G01/G02 |
| TM-19 P1 | 공개 데모에서 실장치/대응/CA로 접근 · I/E | 별도 artifact/계정/DB/네트워크·미등록 router·고정 corpus | T13/T14, S15 |
| TM-20 P0 | 디스크/메모리/queue/DB 고갈로 기존 서비스 영향 · D | byte quota·backpressure·DiscardNew·cgroup limits·dedicated volume·no public real ingest | T12, 성능 P06 |
| TM-21 P1 | 라이브러리/업데이트/CI supply chain 침해 · E/T | lockfile·digest·SBOM·서명 release·Actions SHA pin·PR secret 금지 | T16, G09 |
| TM-22 P0 | CA/signer를 범용 발급·서명 oracle로 악용 · S/E | key purpose/template·승인 ledger·입력 type·rate·독립 계정·no root online | T11/T09, G10 |
| TM-23 P1 | 보존 작업이 사건 증거/감사까지 삭제 · T/R | hold 검토·case copy·digest·partition precheck·delete audit·복원 연습 | T10/T16, S16 |
| TM-24 P1 | Linux audit daemon 경쟁/과다 권한·BPF ring drop · D/E | 기존 daemon dispatcher·관측 전용 BPF·capability probe·reserve failure 계수 | T15, S13/S14 |
| TM-25 P0 | 대응 후 crash를 실패로 보고 자동 재실행 · T/E | intent/nonce 선기록·unknown 상태·읽기 전용 reconciliation·새 승인 | T09, S10 |
| TM-26 P0 | backup 복원으로 폐기 cert/ticket/낮은 seq 상태 부활 · S/T | restore quarantine·폐기 ledger/stream high-water 대조·전체 session/ticket 무효화 | T11/T16, S16 |

TM-23/26의 복원 실습은 새 PostgreSQL 클러스터에서 복원된 원본·헤드를 서명 체크포인트로 검증하고, 백업 뒤 갱신한 폐기 원장을 대조한 후 커밋 조회를 연다. 인증서 교체 뒤 폐기된 인증서와 새 인증서로 각각 실제 mTLS 조회를 시험한다. [백업 복원 실습](docs/validation/backup-restore.md)

복원 수신기는 별도 신뢰 설정에서 기대한 체크포인트와 원장 해시를 읽고 검증을 통과한 뒤 기존 커밋 조회만 연다. 인증서 확인 시에도 같은 스냅샷 해시를 대조한다. 신뢰 설정의 운영 권한과 소스 최신성 확인은 복원 DB의 권한과 분리한다. [복원 수신기 기동 조건](docs/validation/backup-restore.md#검증을-통과한-복원-수신기-시작)

TM-26의 합성 수집 재개는 최신 스풀의 완전한 미커밋 구간과 복원 체크포인트가 이어질 때만 새 세대를 승인한다. 전환과 등록이 같은 상태 행을 잠그고 등록은 잠금을 얻은 뒤 현재 세대를 다시 읽는다. 전환 감사 행의 폐기 원장 해시를 새 수신기의 기동과 인증에 적용한다. 운영 중인 수신기는 요청에서 읽은 DB 스냅샷의 승인 세대와 원장 해시가 기동 시점과 다르면 발행과 커밋 조회를 거부한다. 이미 해제된 이벤트의 원본을 복구하려면 별도 보관본이 필요하다. [수집 재개 실습](docs/validation/backup-restore.md#합성-등록의-수집-재개)

STRIDE 표기: S 위장, T 변조, R 부인/추적 실패, I 정보노출, D 서비스 거부, E 권한 상승.

## 5. 공격 경로별 검토

### 5.1 중앙이 침해된 경우

등록 알림은 본문이 비어 있는 조회 신호다. 알림 전송자가 누구든 R09는 커밋된 이벤트와 자체 체크포인트를 조회해 순차 처리한다. 알림이 유실되거나 연결이 종료되면 주기 조회와 재구독으로 이어 간다. 등록 트랜잭션이 실패하면 해당 배치의 소비 ACK는 보류된다.

같은 `fleet` 프로세스의 검증 캐시는 등록별로 제한하며 일치하는 SHA-256과 전체 바이트를 확인한다. 캐시 결과로 등록 순서, 원본 체인, 채널 연속성이나 DB 커밋을 증명할 수 없다. 브로커에 직접 들어온 다른 등록의 입력이 검역되는지 통합 시험에서 확인한다.

폐기 원장이 없는 고정 인증서 등록은 성공한 체인 검사를 최대 2초간 보관한다. 매 요청마다 등록 지문, 체인의 전체 유효 기간과 보관 기한을 확인한다. 폐기 원장을 사용하는 등록은 모든 요청에서 원장과 체인을 검증한다. 기존 TLS 연결에서 인증서가 만료·폐기되면 요청을 차단하는지 각각 시험한다.

확장 규칙은 등록 시각보다 5분을 넘는 미래 시각과 이미 확정한 구간으로 들어온 사건을 검토 대상으로 기록한다. 허용 범위에 있는 장치 시각도 신뢰할 수 없으므로 수집 시간 차이로 탐지 범위가 줄어들 수 있다. 시간 경계와 큐는 등록별 DB에 있고, 상태·출력은 규칙 묶음 해시별로 분리된다. 보관 한도나 분석 한도를 넘은 구간은 검토 사유를 남기고 원본 등록 기록을 보존한다. [확장 규칙 검증](docs/validation/live-windows.md)

수신기 발행 순서 제어는 동일 등록에서 기다리는 요청을 최대 여덟 배치와 1초로 제한한다. 기다리는 동안 발행 잠금을 해제해 선행 요청을 받을 수 있다. 수신기 재시작과 PubAck 유실은 PostgreSQL의 연속 커밋 위치를 다시 읽어 재시도한다. [순서 제어와 복구 검증](docs/validation/phase-3-ingest.md#스트림별-발행-순서)

TM-20 과부하 완화는 DB의 커밋 순번보다 앞으로 발행을 시도할 수 있는 구간을 등록마다 제한한다. 이 한도는 에이전트 순번에 적용된다. 브로커의 실제 메시지 수와 저장 바이트에는 별도 할당량이 있다. 같은 브로커나 디스크를 공유하는 등록들은 해당 자원의 장애와 포화 영향을 함께 받을 수 있다. [격리 시험](docs/validation/fleet-performance.md#스트림별-과부하-격리)

수신 상태에서 발행 확정과 소비 ACK는 브로커 세대를 포함하고, DB 커밋은 에이전트 순번으로 기록한다. 소비자의 생성 시각이 바뀌면 ACK 전진 시각 추적을 새로 시작한다. 상태 로그의 관측값을 영수증이나 커밋 증거로 사용하지 않는다. [등록별 운영 상태](docs/validation/fleet-recovery.md)

TM-04/20에서 브로커 연결이 유지되어도 같은 이름의 스트림을 다시 만들 수 있다. 발행 전후와 등록 직전에 스트림 세대를 대조한다. 세대 변경으로 발행 확인을 보류하더라도 이미 브로커에 전달된 바이트가 있을 수 있으므로 에이전트 큐는 PostgreSQL의 동일 ID·해시 커밋을 확인할 때만 해제한다. [스트림 교체 회귀](docs/validation/fleet-recovery.md#연결-유지-중-브로커-스트림-교체)

보존 발행은 재시작과 재연결 뒤에도 DB의 세대 바인딩을 확인한다. 새 물리 세대의 이름과 subject는 세대마다 발급한 GUID에 묶고, ACK는 DB 커밋 뒤 스트림과 소비자 생성 시각을 재확인한다. 정리 권한을 가진 관리자가 물리 세대 식별자를 재사용하는 경우는 실습의 관리 경계 밖이다. [재시작과 소비자 교체 검증](docs/validation/fleet-recovery.md#수신기-재시작과-소비자-교체)

TM-10의 합성 선행 인출에서는 가져온 메시지가 대기하는 동안 소비자가 바뀔 수 있다. 등록 직전 연결과 스트림·소비자 생성 시각 검사로 이전 소비자가 전달한 배치를 폐기한다. 보존 모드의 DB 세대 바인딩과 커밋 뒤 개별 ACK를 함께 적용한다. [선행 인출 회귀](tests/integration/check_receipt_restart.py)

TM-04/10/20에 대해 같은 ID·제출 해시의 충돌은 한 번만 기록하고 감사 커밋이 실패하면 재시도를 요구한다. 순번 공백이 발생한 시점부터 잠금 재획득과 DB 재조회에 동일한 취소 기한을 적용한다. 큐 정리는 커밋 증명이 있는 행만 대상으로 삼는다. 전용 DB와 스트림은 등록 간 데이터 혼합을 차단하지만 프로세스 장애와 공용 브로커 자원 고갈은 함께 영향을 준다.

TM-02/06에 대해 하트비트 수신 시각과 인증서 만료는 서버에서 계산한다. 큐 크기·수집 성공 시각·공백 수는 에이전트의 자체 보고로 표시한다. 하트비트가 최신이어도 센서의 완전성은 별도 평가한다. TM-08/09에 대해 규칙 묶음을 고정 공개키로 검증하고 같은 입력으로 버전을 대조한다. 유효하게 서명된 과거 버전을 전역에서 거부하는 정책은 후속 범위다.

공격자가 API 권한으로 정상 서명 요청을 만들거나 false event를 넣을 가능성을 가정한다. CA template/ledger는 무관한 SAN 발급을 제한하고 response signer는 plan/승인 상태를 검사한다. 그래도 같은 서버의 앱·signer·DB가 함께 침해되면 중앙 통제가 깨질 수 있다. 최후 경계는 장치에 고정된 response key 용도·로컬 arm·fixture manifest·고정 action과 로컬 감사다. 서버가 로컬 manifest/arm을 원격 확대할 API는 없다.

기존 서버에서 signer와 DB를 다른 컨테이너에 넣는 것만으로 host root 공격에 독립적인 보안 영역이 생기지 않는다. 공개 프로필에서는 signer/CA/response 모듈을 아예 실행하지 않는다. private lab의 root compromise 실험은 VM에서만 수행한다.

### 5.2 호스트가 침해된 경우

관리자는 수집기를 중단하고 로그·시계·입력을 바꿀 수 있다. 서버는 heartbeat 부재·source gap·서명/seq 불일치를 알릴 수 있지만 침해된 호스트가 만든 그럴듯한 거짓 사건을 암호학만으로 판별할 수 없다. CNG non-exportable도 관리자가 해당 서비스 문맥의 키 사용을 악용하는 상황을 완전히 막지 못한다. 하드웨어 attestation·PPL·자체 kernel driver는 범위 밖이며 이를 구현한 것처럼 표현하지 않는다.

### 5.3 증거가 반출된 경우

독립 verifier가 내용 변경·중간 누락·잘못된 key·archive 경로 공격을 검출하도록 한다. 검증자가 기대한 마지막 checkpoint/receipt를 모르면 전체 꼬리 삭제를 알 수 없다. 서명 키 탈취 시점 이전임을 제3자 timestamp 없이 증명할 수 없고 패키지의 created_at은 자기신고 시각이다. 결과는 content-integrity/signature-trust/chain-completeness/historical-validity 네 축으로 반환한다.

로컬 실습에서는 증거 서명키와 다른 체크포인트 키를 신뢰하고, 별도 권한으로 보관한 체크포인트 중 최대 순번을 대조한다. 검증자 전용 상태가 있으면 보관본과 증거가 함께 과거로 돌아가도 확인했던 순번보다 이전이면 거부한다. 같은 순번의 다른 헤드와 더 높은 순번에서 기억한 헤드를 포함하지 않는 분기도 거부한다. 신뢰하는 검증자 상태까지 함께 교체하거나 첫 검증에 오래된 보관본을 제공하면 최신성은 확인할 수 없다. [체크포인트 검증](docs/validation/local-pipeline.md#서명-체크포인트-대조)

분할 증거의 서명은 조각 순서, 순번 범위 및 각 조각의 앞뒤 헤드를 포함한다. 검증기는 서명 유효성과 함께 조각 해시, 경계 연속성, 등록 순번과 이벤트 정체성을 독립적으로 확인한다. 4 MiB 조각 크기와 1 GiB 총량 상한으로 읽기 비용을 제한한다. [분할 증거 계약](contracts/evidence/manifest.v2.schema.json)

검증자가 체크포인트 키를 교체할 때에는 기존 키와 다음 키의 서명, 기억한 헤드와 스트림을 검증한다. 이전 키만으로 교체 이후의 신뢰를 되돌릴 수 없으며 최초 키 전달과 검증자 상태의 보호가 신뢰의 경계다. 기존 키 탈취 여부를 확인한 뒤 전환을 승인하는 운영 절차와 키 유실 복구는 별도 관리한다. [전환 검증](docs/validation/local-pipeline.md#체크포인트-서명키-교체)

### 5.4 정책/보관이 잘못된 경우

규칙이 정확해도 필요한 필드가 수집되지 않거나 자료가 삭제되면 판정 근거가 사라질 수 있다. required_fields/source capability와 retention precheck를 activation gate로 두고, unknown을 음성으로 치환하지 않는다. 관리자가 explicit hold를 승인하더라도 불필요한 개인자료 전체를 보존하지 않는다.

## 6. 개인정보·권한 행렬

| 작업 | viewer | analyst | approver | PKI admin | auditor | agent |
| --- | --- | --- | --- | --- | --- | --- |
| 정제 이벤트/alert 조회 | 자기 영역 | 자기 영역 | 자기 영역 | 부여된 조회만 | 감사 목적 범위 | 자기 receipt만 |
| 사건 작성·분류 | 금지 | 허용 | 별도 analyst 권한 시 | 금지 | 금지 | 금지 |
| 대응 제안 | 금지 | 허용 | 별도 analyst 권한 시 | 금지 | 금지 | 금지 |
| 대응 승인 | 금지 | 금지 | MFA·자기 제안 제외 | 금지 | 금지 | 금지 |
| 장치 등록·폐기 | 금지 | 금지 | 금지 | MFA 허용 | 조회 | 자기 CSR 요청 |
| raw evidence 다운로드 | 금지 | 별도 scope·목적 | 부여된 scope만 | 기본 금지 | 승인된 scope | 자기 원본 로컬만 |
| rule/policy 활성화 | 금지 | 검토 요청 | 별도 policy-admin 권한 | 기본 금지 | 조회 | 서명 pack 수신 |

역할 하나를 추가했다고 모든 자료를 읽게 하지 않는다. debug 로그도 같은 민감도 기준을 따른다. 실행 인자·계정·경로의 공개 정제 결과는 자동 secret scan과 사람의 공개 검토를 통과해야 한다.

## 7. 잔여 위험과 release gate

| 잔여 위험 | 수용 이유·표현 제한 |
| --- | --- |
| user-mode/선택적 수집의 blind spot | 학습 범위상 kernel driver 없음. “모든 행위 수집/미탐 없음” 금지 |
| 기존 저자원 서버의 단일 장애점 | 무료 기존 자원 제약. 공개 데모 가용성을 기업용 SLA로 표현 금지 |
| 테스트 fixture 기반 정확도 | 통제 데이터의 재현성 확보. 현실 공격 탐지율·전체 ATT&CK coverage로 일반화 금지 |
| 온라인 signer/키 보관의 한계 | 유료 HSM/KMS 없이 OS 보호 사용. host root 방어 보장 금지 |
| time/identity 불확실 | OS clock/짧은 프로세스/소스 부재. unknown·candidate를 보존 |
| 프로세스 종료 비가역성 | 무해 fixture만 허용, 재실행으로 실습 복구. 완전 rollback 가능 주장 금지 |

Phase 0 종료 전에는 P0 위협마다 설계 통제와 테스트 ID가 있어야 한다. 구현 release 전에는 P0 통제의 실제 거부/장애 검증이 전부 통과해야 한다. 미해결 high/critical 보안 결함은 release blocker이며 정상 경로 데모로 대체할 수 없다. 새 수집 필드·source·권한·API·응답 action·공개 배포가 추가되면 이 위협 모델을 갱신한다.
