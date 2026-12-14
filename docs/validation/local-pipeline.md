# SentinelX 로컬 통합 검증

2026-12-07 KST · Windows 10 x64, .NET 10.0.404, Rust 1.100.1, PostgreSQL 17.12, NATS 2.15.3과 Chrome에서 검증했다. 아래 통합 경로는 허용된 코드와 합성 입력으로 재현한다.

```mermaid
flowchart LR
    A["합성 이벤트와 암호화 큐"] --> B["mTLS · JetStream"]
    B --> C["PostgreSQL 이벤트 등록"]
    C --> D["그래프와 규칙 재생"]
    D --> E["로컬 관제 보고서"]
    D --> F["C# P-256 증거 서명"]
    F --> G["독립 Rust 검증"]
    C --> H["별도 키로 커밋 체크포인트 서명"]
    H --> G
```

| 기능 | 검증 결과 |
| --- | --- |
| 탐지 재생 | 15건의 입력에서 R09가 2건을 탐지했다. 근거 순번은 `1 → 3 → 2`와 `10 → 11 → 12`였다. 같은 입력의 출력이 일치했고, 다른 PID·120초 초과·누락 소스·미확정 actor와 잘못된 DSL 타입을 검사했다. |
| 증거 검증 | 15건이 담긴 패키지를 C#으로 서명하고 Rust에서 검증했다. 다른 공개키, genesis 불일치, 순서 변경, 잘림, 미등록 파일, 잘못된 외부 기준 해시를 거부했다. 별도로 서명한 12건의 접두부는 내부 무결성만 통과했고 15건의 외부 기준 해시 검증에는 실패했다. |
| 분할 증거 | mTLS → JetStream → PostgreSQL을 거친 10,200건을 `1–4096`, `4097–8192`, `8193–10200`으로 내보냈다. Rust가 세 조각과 최신 체크포인트를 검증했다. 실제로 서명한 누락·중복·재정렬 매니페스트와 바이트 변조를 거부했다. |
| 체크포인트 검증 | 2026-12-08 KST에 실제 DB 커밋 순번 12와 15를 별도 키로 서명했다. 두 파일을 함께 보관하자 Rust는 15번을 선택하고 유효하게 서명된 12건 패키지를 거부했다. 서명된 본문 변조, 파일명 변경, 다른 키, 동일 순번 덮어쓰기도 거부했다. |
| 체크포인트 롤백 | 검증자는 순번 12, 15, 10,200을 차례로 기록했다. 15번을 기억한 뒤 12번 보관본, 동일 순번의 다른 해시, 기억한 위치에서 갈라진 더 긴 체인을 거부했다. 증거 검증에 실패하거나 검증자 상태 파일이 유실되면 진행을 중단했다. |
| 실습 인증서 폐기 | 전용 SQLite 원장에 등록한 인증서 지문을 폐기했다. 같은 TLS 연결의 후속 요청은 403으로 거부됐고 새 연결은 TLS에서 차단됐다. 수신기 재시작 뒤에도 상태가 유지됐다. |
| mTLS 갱신 | 실행 중인 수신기의 v1 원장에 새 leaf를 등록했다. 기존 연결을 유지하면서 새 인증서가 다음 이벤트를 같은 스트림에 등록했다. 전환 시간 종료와 명시적 폐기가 각각 기존 연결의 후속 요청과 신규 TLS 연결을 차단했다. |
| 체크포인트 키 교체 | 검증자가 기억한 순번 15의 헤드를 두 키로 승인했다. 승인 없이 바꾼 키와 변조된 전환 기록, 교체 후 이전 키·이전 순번·더 긴 상충 체인을 거부했다. 새 키로 10,200건까지 검증했다. |
| Windows 무결성 | 직접 지정한 NTFS 경로의 파일 해시·파일 ID·ACL digest를 서명된 기준선과 비교했다. 수정·추가·삭제를 구분하고 하드링크는 미확정으로 반환했다. 다른 루트, 기준선 변조, 경로 이탈 입력을 거부했다. |
| 관제 콘솔 | 실제 분석 결과를 샘플로 사용했다. Chrome에서 규칙 필터, 근거 선택, 잘못된 보고서 거부·정상 보고서 열기, 모바일 화면의 너비를 브라우저 테스트로 검증했다. |
| Linux audit 재생 | 합성 SYSCALL·EXECVE·PATH 레코드를 시간·노드·serial로 결합했다. 결과 2건과 미완성 1건, 미지원 1건을 구분했다. 명령행 인자, 경로, 노드 이름을 출력하지 않았다. |
| 자동 검증 | 의존성 잠금 파일과 GitHub Actions 워크플로를 추가했다. 핵심 검사를 로컬에서 실행했고, PostgreSQL/JetStream 전체 경로의 원격 실행은 수동 워크플로에 분리했다. |

## 재현 명령

.NET·Rust 빌드와 로컬 NATS·PostgreSQL 준비 명령은 중앙 수신 문서에 있다. Windows에서 Rust GNU를 사용하는 경우 이전 검증 기록처럼 ASCII 경로의 toolchain과 출력 디렉터리를 사용한다. [JetStream 준비](phase-3-ingest.md#재현) · [Rust 빌드 환경](phase-1.md#재현)

```powershell
dotnet $receiver analyze SETTINGS DSN contracts/rules/lab-sequence.v1.json
dotnet $receiver export SETTINGS DSN contracts/rules/lab-sequence.v1.json SIGNER_PEM NEW_DIRECTORY CREATOR_UUID
sentinelx-verify PACKAGE_DIR TRUSTED_PUBLIC_SEC1 GENESIS_SHA256 EXPECTED_HEAD
dotnet $agent integrity-baseline ROOT ALLOWLIST_JSON SIGNER_PEM BASELINE_OUTPUT
dotnet $agent integrity-check ROOT BASELINE_JSON TRUSTED_PUBLIC_SEC1
sentinelx-audit-replay lab/fixtures/linux-audit-synthetic.log
```

`ALLOWLIST_JSON`은 관측 루트의 상대 파일 경로 배열이다. 기준선 승인에 사용하는 P-256 서명키와 증거 서명키는 실습에서도 절차상 구분한다. 검증자의 공개키는 패키지 파일이 아닌 별도 신뢰 경로에서 전달한다. 외부 기준 해시를 제공하지 않은 증거는 `external-anchor-unproven`으로 표시한다. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)

`export`는 1번부터 마지막 커밋 또는 지정한 `AS_OF`까지 고정한다. 10,000건과 24 MiB 안에서는 분석 보고서가 포함된 v1을 쓴다. 어느 한도를 넘으면 v2로 등록 이벤트 조각과 규칙 팩을 내보낸다. 조각마다 최대 4,096건·4 MiB를 저장하며, 패키지당 최대 1,024개 조각·1 GiB와 내보내기 120초 예산을 적용한다. Rust는 조각을 순서대로 읽어 개별 파일의 해시와 앞뒤 연결, genesis에서 마지막 헤드까지의 이벤트 체인을 확인한다. [v2 계약](../../contracts/evidence/manifest.v2.schema.json)

## 실습 mTLS 인증서 갱신

수신기 설정의 `revocationDatabase`에 전용 SQLite 경로를 지정한다. 설정의 `clientFingerprint`는 최초 인증서 식별자로 사용한다. 같은 실습 CA에서 발급하고 동일한 장치 URI SAN 및 `clientAuth`를 갖춘 유효한 새 인증서의 공개 PEM을 등록한다. 최초 설치에만 `revocations-init`을 사용한다.

```powershell
dotnet $receiver revocations-init SETTINGS.json
dotnet $receiver stage-lab-renewal SETTINGS.json RENEWED_CLIENT_CERT.pem 10
dotnet $agent send-lab SPOOL_DB RECEIVER_URL ROOT_CA.pem RENEWED_CLIENT_CERT.pem RENEWED_CLIENT_KEY.pem
dotnet $receiver revoke-lab SETTINGS.json OLD_FINGERPRINT
```

수신기는 1~60분으로 정한 전환 기간에 기존 leaf와 새 leaf를 허용한다. 기존 leaf의 X.509 유효기간과 폐기 여부도 각 요청에서 확인한다. 전환 기간 종료 또는 명시적 폐기 뒤 기존 TLS 연결의 후속 요청은 403으로 거부하고 새 연결은 TLS에서 차단한다. 기존 큐와 스트림을 사용한다. v1 원장은 첫 쓰기에서 트랜잭션으로 확장된다. 원장을 읽지 못하면 장치를 거부한다. 새 leaf 발급과 승인은 로컬 실습 운영자가 수행한다.

## 서명 체크포인트 대조

```powershell
dotnet $receiver checkpoint SETTINGS DSN CUSTODY_SIGNER_PEM EXISTING_CUSTODY_DIR
sentinelx-verify PACKAGE_DIR TRUSTED_PUBLIC_SEC1 GENESIS_SHA256 --checkpoints CUSTODY_DIR CUSTODY_PUBLIC_SEC1
sentinelx-verify init-checkpoint-state NEW_VERIFIER_STATE_DIR
sentinelx-verify PACKAGE_DIR TRUSTED_PUBLIC_SEC1 GENESIS_SHA256 --checkpoints CUSTODY_DIR CUSTODY_PUBLIC_SEC1 --checkpoint-state VERIFIER_STATE_DIR
```

스트림별 보관 디렉터리를 준비하고 증거 내보내기 계정과 별도 권한으로 관리한다. 보관 주체는 체크포인트 전용 P-256 PEM과 SEC1 공개키를 사용한다. 검증자에게 공개키와 최신 파일을 포함한 일관된 보관 디렉터리 스냅샷을 독립 경로로 전달한다. 발급 명령은 PostgreSQL의 마지막 커밋 위치에 해당하는 레코드와 해시가 일치할 때만 서명하며 동일 순번 파일을 덮어쓰지 않는다.

검증기는 최대 1,024개 보관 항목의 서명, 스트림 식별자, genesis, 파일명과 순번을 검증한다. 가장 큰 순번과 헤드가 패키지와 일치하면 `trusted-checkpoint-matched`를 반환한다. 전달받은 스냅샷 이후의 커밋이나 수집 시각은 이 체크포인트로 증명할 수 없다. [체크포인트 계약](../../contracts/evidence/checkpoint.v1.schema.json)

`--checkpoint-state`를 쓰면 검증자 전용 디렉터리에 스트림·체크포인트 공개키 지문·마지막 순번과 헤드를 기록하고, 완료 시 `trusted-checkpoint-state-matched`를 반환한다. 한 디렉터리는 한 스트림과 현재 승인된 키에 연결한다. 검증자는 배타 잠금이 유지되는 동안 기존 상태를 읽고, 패키지 전체가 기억한 헤드를 포함할 때만 상태 파일을 원자적으로 갱신한다. 최초 검증은 독립 경로로 전달받은 보관본을 기준으로 한다. 이후 판단은 검증자 상태를 별도 권한과 백업으로 보호한다는 전제에 의존한다. 두 디렉터리 모두 과거 상태로 복원되는 경우와 전원 손실 내구성은 별도 검증 범위다.

## 체크포인트 서명키 교체

기존 키로 전환 지점의 증거를 검증해 순번과 헤드를 상태에 기록한다. 전환 문서는 PostgreSQL의 등록된 헤드에서 발급하므로, 발급된 순번이 검증자 상태와 정확히 일치해야 한다. 기존 키와 새 키가 문서에 각각 서명한다. 새 키의 체크포인트는 새 전용 보관 디렉터리에 발급한다.

```powershell
dotnet $receiver checkpoint-key-transition SETTINGS DSN OLD_SIGNER_PEM NEW_SIGNER_PEM NEW_TRANSITION_FILE
dotnet $receiver checkpoint SETTINGS DSN NEW_SIGNER_PEM NEW_CUSTODY_DIR
sentinelx-verify PACKAGE_DIR EVIDENCE_PUBLIC_SEC1 GENESIS_SHA256 --checkpoints NEW_CUSTODY_DIR NEW_PUBLIC_SEC1 --checkpoint-state VERIFIER_STATE_DIR --key-transition TRANSITION_FILE OLD_PUBLIC_SEC1
```

검증자는 두 서명, 스트림 식별자, 키 지문 및 기억한 헤드를 확인한 뒤 증거 전체를 검증한다. 성공 시 검증 상태에 새 키를 기록하고 이후에는 새 키의 보관본과 기존 상태를 사용한다. 기존 키를 잃어 양쪽 서명을 만들 수 없는 경우는 별도 복구 승인 절차가 필요하다. [키 전환 계약](../../contracts/evidence/checkpoint-key-transition.v1.schema.json)

## 전체 로컬 회귀

Windows에서 핵심 로컬 회귀를 한 번에 실행하려면 위 도구와 브라우저를 준비해 다음 명령을 사용한다. Python 가상 환경에는 두 requirements 파일의 고정 의존성을 설치하고, 콘솔의 `npm ci`와 Rust의 `cargo build --locked --release`를 먼저 실행한다.

```powershell
.cache/central/Scripts/python.exe -m pip install -r tools/phase1/requirements.txt -r tests/integration/requirements-jetstream.txt
.cache/central/Scripts/python.exe tools/verify_local.py --dotnet (Get-Command dotnet).Source --rust-release $rustRelease --nats-server $nats --postgres-bin $postgresBin
```

관제 화면은 합성·EVTX·등록 장치의 오프라인 재생 보고서와 수집 상태 이력을 읽는다. Sysmon R09 실시간 워커는 별도 실습 경로에서 체크포인트 복원과 10,200건 합성 측정을 마쳤다. 운영 규칙 전체, 장치 인증서 수명주기, 실시간 대응, 실제 OS 센서 실측, 5,000 EPS 시험과 Ubuntu 변경은 로드맵에서 추적한다. [실시간 검증](live-r09.md) · [로드맵](../../ROADMAP.md)
