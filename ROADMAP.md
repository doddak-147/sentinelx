# SentinelX 개발 로드맵·배포 계획

기준일 2026-12-14 KST · 버전 0.5 · 확장 규칙 실시간 검증과 다중 스트림 성능 측정

개발·배포 계획은 SX-01~16과 검증 계획의 단계 종료 조건을 따른다. 실제 Phase 1 결과는 별도 검증 기록에 있다. [PRODUCT_SPEC.md](PRODUCT_SPEC.md) · [TEST_PLAN.md](TEST_PLAN.md) · [Phase 1 검증 기록](docs/validation/phase-1.md)

## 1. 진행 원칙과 의존성

첫 목표는 UI가 아니라 `실제 OS 사건 → durable 전송 → 근거 있는 판정 → 독립 검증 가능한 증거`의 얇은 수직 경로다. 이후 센서·상관 규칙·수명주기·안전 대응·Linux·부하·공개 시연을 확장한다. 실시간 처리만 먼저 만들고 보안 검증을 끝에 몰지 않는다. 초기 mTLS와 spool 원자성은 수직 경로에 포함하고 CA 자동화·고급 증거 관리는 다음 단계에서 완성한다.

의존성은 P0 → P1 → P2 → P3 → P4 → P5 → P6이며 P7 Linux와 P8 콘솔은 계약이 안정된 P4 이후 착수할 수 있다. P9 통합 검증은 P6/P7/P8 완료 뒤, P10 운영 공개는 P9와 별도 운영 변경 승인 뒤 진행한다. 한 사람이 구현할 때 병렬 팀이 존재한다고 가정하지 않는다.

전체 32~48주, 주 15~20시간을 가정한 초기 범위 추정이다. 일정 약속이나 축소 기준이 아니다. OS 권한/VM/저장 장치 병목에 따라 다시 산정하고 실제 작업시간·실험 실패·의존성을 기록한다. Linux/eBPF/보안 검증을 시간 부족으로 완료 범위에서 삭제하지 않는다.

## 2. 단계별 산출물·진입·종료 조건

| 단계 / 추정 | 구현·설계 내용 | 종료 증거와 다음 단계 gate |
| --- | --- | --- |
| P0 설계 · 초안 작성 완료 | 문서 6개, 20항목 대응표, 요구사항/위협/테스트 연결, 운영 변경 경계 | 문서 일관성 확인 후 사용자 지시로 P1 진입 |
| P1 기반·실현성 검증 · 진행 중 | 전용 Git 저장소, .NET/Rust 빌드, 이벤트·규칙·증거 계약, Windows Event Log, JCS/P1363, 로컬 NATS | 로컬 검증 기록 완료. Windows 11 VM에서 ETW/Sysmon, Linux VM에서 BTF와 tracepoint 실측 대기 |
| P2 Windows 관측 경로 · 진행 중 | SX-01/02/04. 합성 재생, Sysmon 채널·EVTX 어댑터, 암호화 큐, mTLS와 NTFS 기준선 | 자동 전송 재개와 하트비트, 합성 Sysmon 읽기 위치 복구와 R09 근거를 확인했다. Windows 11 VM에서 ETW·Sysmon 동시 관측, EVTX 실측과 서비스·시스템 설정 평가를 검증해야 한다. [Sysmon 검증](docs/validation/sysmon.md) |
| P3 중앙 내구성·그래프 · 진행 중 | SX-03/12. 에이전트별 스트림과 DB, 충돌 감사, 근거 이벤트를 포함한 프로세스 그래프 | 두 등록에서 순서와 포화 격리, PID 재사용·늦은 부모·부팅별 격리를 검증했다. 파티션 재할당·분석 outbox·실수집 소스 간 alias는 후속 범위다. [다중 에이전트](docs/validation/fleet-recovery.md) |
| P4 규칙·상관·정책 · 진행 중 | SX-05/06/07/08. 서명된 규칙 묶음, 횟수·고유값·조상 재생과 실시간 처리, 전용 R09 워커 | 순서가 바뀐 부모 근거, 상태 저장 실패 후 복구, 지연·미래 이벤트 검토를 확인했다. 운영 규칙 R01~R12 전체 검증이 남아 있다. [실시간 규칙 검증](docs/validation/live-windows.md) |
| P5 PKI·증거 · 진행 중 | SX-10/11. P-256 분할 증거와 Rust 검증기, 검증자 상태, 체크포인트 키 교체, 실습 mTLS leaf 전환과 폐기 | 10,200건의 분할 증거, 검증자 상태를 이어받는 서명키 교체, 재시작 없는 leaf 전환과 폐기 적용을 시험했다. 자동 CA 발급·갱신, CA 교체와 운영 증거 보존은 후속 범위다. [증거 검증](docs/validation/local-pipeline.md#서명-체크포인트-대조) |
| P6 안전 대응 · 3~4주 | SX-09/14, local arm·fixture launcher/job·response broker·고정 action·approval ticket·nonce·reconciliation | T09/14, S10/11, 승인 없는/일반 PC/범위 밖 실행 0, crash 후 재실행 금지 |
| P7 Linux auditd/eBPF · 진행 중 | SX-15. Rust audit fixture 결합과 필드 최소화 | 교차 순서 레코드와 누락·미지원 그룹을 구분한다. 실제 auditd 연결, eBPF 적재·유실 계수와 공통 전송은 Linux VM에서 검증한다. |
| P8 관제 콘솔 · 진행 중 | SX-13. React/TypeScript 로컬 보고서 조회, 탐지 근거·관계·관측 부족 표시 | Chrome 데스크톱·모바일과 잘못된 보고서 거부를 검증했다. 온라인 사건 관리·역할 권한·MFA와 대응 화면은 후속 범위다. |
| P9 통합·부하·보안·복원 · 진행 중 | SX-16. 로컬 회귀, 다중 스트림 부하와 장애 복구, GitHub Actions 검증 워크플로 | 전환 이후 기존 수신기의 요청을 차단하고 승인된 새 세대에서 스풀 재전송을 검증했다. R09 단독 2,000 EPS는 같은 코퍼스 비교에서 두 번 통과했다. 개별 PubAck 계측과 최종 등록 DB 배치를 적용했다. 동일 코퍼스의 등록 전용 대조군은 두 빌드 모두 60초 내 120,000건을 커밋했다. 변경 후 혼합 탐지 p95는 1.887초와 1.562초였고 등록 마감은 90건과 483건이 넘었다. 네 혼합 실행 모두 종합 기준에 미달했다. 선행 인출 뒤 워커 종료와 소비자 교체 복구를 검증했다. 복원 회귀는 PR과 수동 CI에 포함한다. 5,000 EPS 지속 부하·호스팅 CI 실행·운영 보존 및 복원·릴리스 서명은 검증 대기 상태다. [복구 시험](docs/validation/fleet-recovery.md) · [최신 성능 시험](docs/validation/fleet-performance.md#개별-puback-표본과-최종-등록-배치-비교) · [백업 복원](docs/validation/backup-restore.md) |
| P10 공개·운영·포트폴리오 · 2~3주 | 기존 서버 read-only inventory·영향 분석·review packet, 승인 후 별도 demo 배포, rollback/복원 연습·정제 영상 | 기존 서비스 영향 기준 통과, 공개 E2E·7일 자원/오류 관찰, source/CI/성능/제한 사항 공개 |

P1의 Linux spike는 전체 Linux 구현을 앞당긴다는 의미가 아니라 개발 장비가 필수 요구를 지원하는지 확인하는 짧은 실현성 검사다. eBPF가 미지원인 호스트에서는 별도 로컬 VM kernel을 준비하고 P7을 미완료로 추적한다.

## 3. 개발 환경과 변경 관리

### 3.1 환경

| 환경 | 구성과 사용 |
| --- | --- |
| 개발 PC | 일반 권한의 replay·규칙·verifier·frontend 개발. 실제 시스템 변경 없음이 기본 |
| Windows 실습 VM | Windows 11 x64, 4 vCPU/8 GiB, snapshot, host-only network, 승인 Sysmon·ETW·lab fixture |
| Linux 실습 VM | 지원 Ubuntu/kernel/BTF, 4 vCPU/8 GiB, auditd와 eBPF 읽기 전용 센서 |
| 전용 부하 환경 | 8 vCPU/16 GiB·free 150 GiB, DB/NATS 별도 볼륨, 전용 corpus와 부하 generator |
| CI | hosted Windows/Linux의 비특권 unit/contract/build. 실제 kernel·service·audit는 별도 VM runner의 수동 승인 job |
| 기존 Ubuntu | 승인 전 inventory만. 승인 뒤 정적/경량 replay만 공개하는 기본안 |

필요 장비를 못 확보하면 지원되지 않는 성능 결과를 작성하지 않는다. VM의 CPU quota·storage type·host contention을 기록한다. production 네트워크·DB·인증서·개인 자료를 실습에 복사하지 않는다. VM snapshot은 제품 backup과 구분한다.

### 3.2 브랜치·검증 기록

`sentinelx/`에 전용 로컬 Git 저장소를 만들었다. 초기 브랜치는 `codex/phase-1`이다. GitHub 저장소 생성·push·PR·공개 게시 여부는 별도 지시에 따른다.

각 단계는 구현 commit·OS/도구 버전·실행 명령·fixture hash·원자료·결과·실패/수정·제약을 `docs/validation/phase-N.md`에 기록한다. 계약/기술 변경은 `docs/adr/`에 결정·대안·측정 근거를 남긴다. 개인정보를 정제한 증적만 저장소에 올린다.

## 4. 기존 서버 활용 전략

### 4.1 현재 확인 사실과 미확인 정보

사용자 설명상 Naver Cloud Ubuntu/Nginx/HTTPS가 있고, 공개 프로젝트 문서에서 Contestly·Risk Lens·LabShelf와 BatchWatch 연동을 확인했다. **실서버의 사양·여유 RAM·디스크·DB instance·포트·Nginx 버전·실제 배포 상태는 이 Phase 0에서 확인하지 않았다.** 문서상의 운영 구성을 실제 inventory로 대체하지 않는다.

읽기 전용 inventory는 사용 가능한 관리 경로가 제공되고 해당 조사 범위가 승인됐을 때 수행한다. 비밀을 출력/복사하지 않고 아래 자료만 수집한다.

- Ubuntu/kernel, CPU/RAM/swap, 파일시스템 free/inode, 최근 OOM·disk pressure.
- 서비스 unit/컨테이너 이름·resource limit·열린 listener와 충돌 후보; credential 원문 제외.
- Nginx site 구조·server_name·location·upstream·설치 버전과 reload 검사 방식. private key 파일 내용을 읽지 않는다.
- DB 종류/버전·인스턴스·계정 권한·백업 job·기존 DB별 용량. 기존 사용자 자료를 읽지 않는다.
- 수집/백업/점검/인증서 갱신 timer·cron 시각, 24시간 CPU/RAM/IO baseline.
- 공개 URL별 status·응답 시간·핵심 기능 smoke baseline. 서버 주소와 인증정보는 비공개 inventory에만 보관.

### 4.2 자원에 따른 배포 선택

| 선택 | 필요한 여유·상한(제안) | 공개 기능 |
| --- | --- | --- |
| D1 정적 데모 · 기본 fallback | 별도 정적 경로·총 asset ≤100 MiB, 기존 Nginx 승인 설정 | 정제된 고정 corpus의 브라우저 재생·설명·검증 결과. 정적임을 표시 |
| D2 경량 replay API | baseline 뒤 최소 1.5 GiB available RAM과 10 GiB free, 기존 안정성 여유까지 검토 | 전용 앱 ≤256 MiB + DB ≤384 MiB + NATS ≤128 MiB, 합계 hard limit ≤768 MiB. 고정 corpus·≤1 EPS, 실제 agent/CA/response 없음 |
| D3 private 실수집 lab | 기존 서버에는 기본 배포 안 함 | 전체 Windows/Linux/mTLS/CA/증거/대응·부하 검증은 로컬 환경 |

D2는 별도 `sentinelx-demo` network/volume/계정과 전용 PostgreSQL instance·DB user를 사용한다. localhost 임시 포트는 inventory 후 확정하며 예시 포트를 예약된 사실처럼 쓰지 않는다. DB/NATS 관리 포트는 외부 공개하지 않는다. 공개 UI는 실제 데이터 수집·대응을 시연할 수 없음을 분명히 표시한다.

기존 DB instance 재사용은 기본안이 아니다. 독립 DB 계정만으로 CPU/IO/백업 영향을 격리할 수 없기 때문이다. 전용 instance 자원이 부족하면 D1로 전환한다. 데이터 디렉터리는 `/srv/sentinelx-demo/` 아래 전용 볼륨 제안이며 실제 경로는 승인 packet에서 확정한다. 기존 앱 디렉터리·DB 계정·백업 볼륨을 공유하지 않는다.

### 4.3 자원 제한과 보관

D2 앱 CPU 0.5 core, DB 0.5 core, NATS 0.25 core 후보와 memory/pids/file limits, 5 GiB data budget, 로그 rotation, 앱 request/방문자 rate limit를 둔다. 컨테이너/OS 전체 OOM이 기존 서비스를 죽이지 않도록 hard limit·restart backoff를 검증한다. 기존 디스크 free <20% 또는 available RAM <사전 합의 하한이면 배포 중단한다. 정확한 하한은 inventory에서 기준선과 함께 승인받는다.

대용량 이벤트 retention을 기존 서버에 적용하지 않는다. 공개 corpus는 immutable이며 방문자 상태는 브라우저 또는 bounded TTL 세션이다. private forensic 자료는 공개 DB에 넣지 않는다. D2의 replica=1은 HA가 아니다.

## 5. 운영 변경 영향 분석·승인 packet

운영 환경 변경 전 사용자의 승인을 받는 것은 원요청의 명시 조건이다. 승인 요청은 아래 항목을 준비한 **구체적 변경안**으로 제출한다. 현재 이 계획 자체는 운영 변경 승인이 아니다.

| 검토 대상 | 예상 영향 | 사전 검증·완화·승인 자료 |
| --- | --- | --- |
| Nginx site 추가 | route 충돌·reload 실패·TLS 영향 | 기존 설정 별도 backup/checksum, 전용 server block, 새 route diff, `nginx -t`, 기존 URL smoke |
| 컨테이너/전용 DB/NATS | 메모리·CPU·IO·디스크 경쟁 | local compose 검증·hard quota·limit 파일·24h baseline·stop threshold |
| DNS/TLS | 잘못된 hostname·기존 갱신 영향 | 새 hostname·인증서 범위·갱신 경로·만료/rollback 표, 기존 cert 재사용 여부 명시 |
| DB/migration | 데이터 훼손·기존 계정 권한 오염 | 전용 instance/user·schema diff·새 volume만·restore 검증, 기존 DB migration 없음 |
| timer/log/backup | 예약 충돌·disk 증폭 | 기존 예약과 분리, 실행 시간·보존·백업 한도, credential 노출 검사 |
| 공개 attack surface | 등록·대응·비밀 endpoint 노출 | public build route 목록·nginx deny·비권한 E2E·스캔 결과 |

packet에는 artifact commit/image digest·정확한 파일 경로/포트/도메인·변경 diff·권한·서비스 시작 순서·예상 중단·관찰 구간·rollback 명령·기존 서비스별 smoke 결과·backup 경로/checksum을 포함한다. approval 범위를 벗어나면 변경 전에 새 검토를 받는다.

## 6. 배포 순서·중단 기준·롤백

### 6.1 승인 이후 순서

1. 승인된 설정/DB/volume backup과 restore 검증 결과 확인. 기존 서비스의 status·핵심 기능·p95 baseline 저장.
2. SentinelX 전용 계정/디렉터리/volume/network 생성, secret을 source와 분리. 기존 파일 소유권 변경 금지.
3. 전용 DB 생성·migration·정제 corpus seed, localhost health 확인. 기존 DB에 연결할 수 없는 권한 테스트.
4. 앱/NATS를 quota 안에서 시작하고 보안 route·최대 body·로그·restart 제한 검사.
5. 전용 Nginx site 설정을 diff로 적용, `nginx -t` 통과 후 reload. reload 실패 시 즉시 기존 설정 복원.
6. 외부 HTTPS·role·시나리오·공개 제한·기존 서비스 smoke 확인. 1시간 집중 관찰과 24시간 자원 비교.
7. 7일간 오류/자원/기존 서비스 상태를 관찰하고 결과를 기록한다. 사용자가 요청하지 않은 자동 알림/예약은 생성하지 않는다.

### 6.2 중단/롤백 trigger

- 기존 서비스 health/smoke 실패, 새 5xx 지속, 기존 p95가 baseline보다 20% 넘게 악화된 상태가 10분 지속.
- 기존 프로세스 OOM·메모리 하한 위반, disk free <20%, 큐/로그 무제한 증가.
- 예상 밖 agent/enrollment/CA/response 경로가 공개되거나 실제 개인정보·secret이 노출.
- DB 권한·route·migration이 승인된 범위를 벗어남.

새 배포를 먼저 중지하고 원인을 조사한다. 지표 기준은 초기 제안이며 baseline과 승인 packet에서 확정한다. 단발성 네트워크 지연만으로 기존 서비스 장애라고 단정하지 않는다.

### 6.3 롤백 실행 계획

1. SentinelX 외부 route만 차단하고 전용 앱/worker를 stop한다. 기존 서비스·DB·Nginx 전체를 일괄 stop하지 않는다.
2. 변경한 전용 site를 제거/이전 버전으로 복원한 뒤 `nginx -t`와 reload. 기존 서비스별 외부 smoke를 다시 실행한다.
3. 변경 전 artifact/image로 되돌린다. DB migration이 backward compatible하지 않으면 기존 volume을 덮어쓰지 않고 검증한 snapshot을 **새 SentinelX volume/DB**에 복원해 전환한다.
4. 로그·새 데이터·오류 원인·증거는 전용 비공개 경로에 보존한다. 사용자 데이터나 미승인 디렉터리를 재귀 삭제하지 않는다.
5. cert/secret 유출이면 폐기·재발급을 수행한다. 폐기 상태를 과거 backup으로 되돌리지 않는다. 복원 중 전체 response ticket/session을 무효화하고 PKI ledger·seq high-water를 대조하기 전에는 외부 수락을 열지 않는다.
6. 기존 서비스 health·데이터 접근·예약 작업·자원 회복을 확인하고 사용자에게 원인·영향·재배포 조건을 보고한다.

RPO ≤24h/RTO ≤60min은 **전용 로컬 복원 실험**의 목표다. 실서버 운영 수치는 승인된 backup 방식과 실제 복원 결과가 있기 전까지 보장하지 않는다. 같은 디스크의 backup만으로 디스크 파괴 복구를 주장하지 않는다. 기존 무료 보관 위치 사용 가능 여부는 inventory에서 확인한다.

## 7. 최종 제출·미완료 추적

완료 패키지는 실측 3~5분 영상, 정제된 replay corpus·manifest·독립 verifier, CI 증적, 정상 대조군과 실패 케이스, 성능 histogram/원자료, OS 지원표, 취약점/잔여 위험, 배포·복원 기록, 면접용 ADR 5개 이상을 포함한다. 공개 자료에는 정확한 commit/OS/도구 버전과 합성·실측 여부를 표시한다.

진행 상태는 `planned → implemented → validated → documented`로 구분한다. 최종 SX-01~16 모두 검증·문서화를 마쳐야 전체 범위 완료다. D1만 공개했어도 로컬 full lab 검증이 있으면 공개 demo 제약을 명시할 수 있지만, 정적 replay만으로 Windows/Linux 수집이나 대응이 구현됐다고 표시하지 않는다.

Phase 0 검토 후 첫 구현 작업은 P1의 계약과 권한·수명·암호 상호운용 spike다. 설계 검토 중 발견한 변경은 여섯 문서에 먼저 반영하고 기능 구현을 시작한다.

## 8. Phase 0 문서 확인 기록

2026-12-07 KST에 요청한 Markdown 6개만 생성했다. 로컬 링크 대상·코드 fence 짝·예시 JSON 문법, 원요청 20항목 대응표, SX-01~16/T01~16/S01~16/P01~08/G01~10/TM-01~26/R01~12의 참조 존재를 확인했다. 수동 설계 검토에서는 ACK와 fsync의 차이, watermark와 경보 지연, PID 재사용, source epoch, 꼬리 삭제 검증의 anchor 필요성, CA 폐기 enforcement, 대응 crash 후 unknown 처리, backup에서의 폐기 상태 복구를 대조했다.

Phase 0 당시의 결과는 설계 초안과 문서 확인이다. 이후 사용자 진행 지시에 따라 Phase 1 작업을 시작했다. [Phase 1 검증 기록](docs/validation/phase-1.md)
