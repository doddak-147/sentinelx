# SentinelX

Windows와 Linux의 OS 보안 이벤트를 수집해 규칙과 관계로 분석하고, 결과의 근거를 서명된 증거로 검증하는 EDR 연구 프로젝트다.

현재 Windows에서 합성 이벤트를 재생하고 SQLite에 암호화해 보관할 수 있다. 이벤트와 북마크를 같은 트랜잭션에 저장해 중단 뒤 이어서 처리한다. 로컬 mTLS 수신은 SQLite 모드와 JetStream 모드를 제공한다. JetStream 모드에서 에이전트는 PostgreSQL 커밋을 확인할 때까지 암호화 본문을 보관한다. 등록된 이벤트는 수집 순번 기준의 프로세스 관계로 조회할 수 있다. [전송과 커밋 확인](docs/validation/phase-3-ingest.md)

로컬 릴리스 기준점에서 검증한 소스 커밋, 성능 보고서, SBOM과 재현 명령을 확인할 수 있다. [v0.1.0-lab 증적](docs/releases/v0.1.0-lab/README.md)

## 관제 화면 열기

Node.js 24 환경에서 실행한다. 브라우저가 보여주는 기본 기록은 실제 로컬 통합 검증에서 생성한 합성 보고서다.

```powershell
cd src/console
npm ci
npm run dev
```

터미널이 표시한 loopback 주소를 열어 탐지를 선택하면 증거 순서와 프로세스 관계를 확인할 수 있다. `보고서 열기`는 분석 CLI의 JSON을 브라우저에서 읽는다. [탐지·증거·관제 검증](docs/validation/local-pipeline.md)

## Windows에서 재생

저장소 루트에서 .NET SDK 10.0.404를 사용한다. 새 로컬 DB 경로를 지정하고 샘플을 재생한다.

```powershell
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$project = 'src/windows/SentinelX.Agent.Cli/SentinelX.Agent.Cli.csproj'
dotnet restore $project --locked-mode
dotnet build $project -c Release --no-restore
$cli = 'src/windows/SentinelX.Agent.Cli/bin/Release/net10.0-windows/SentinelX.Agent.Cli.dll'
New-Item .cache -ItemType Directory -Force | Out-Null
dotnet $cli init .cache/replay.db
dotnet $cli replay .cache/replay.db lab/fixtures/windows-observe.jsonl
dotnet $cli status .cache/replay.db
dotnet $cli peek .cache/replay.db
```

`peek`은 전송 대기 중인 이벤트를 JSONL로 출력한다. 재생 명령을 다시 실행하면 같은 입력의 완료된 위치를 건너뛴다. DB는 암호화 키를 보호한 Windows 사용자 계정에서 연다. 실습용 로컬 전송은 인증서와 수신기를 임시로 준비하는 통합 검증 명령으로 재현할 수 있다. [mTLS 실행 절차](docs/validation/phase-2-mtls.md#재현) · [개발 로드맵](ROADMAP.md)

- Phase 1의 계약, 서명 상호운용, Event Log 및 JetStream 결과. [검증 기록](docs/validation/phase-1.md)
- Phase 2의 재생, 북마크, 암호화 및 복구 결과. [검증 기록](docs/validation/phase-2-replay.md)
- Sysmon 채널·EVTX 어댑터, ProcessGuid 검증 및 격리 VM 재현 절차. [Sysmon 검증](docs/validation/sysmon.md)
- 실시간 R09 체크포인트 복구와 60,000건의 예약·수신·커밋 지연 실험. [측정 및 재현](docs/validation/live-r09.md)
- 16스트림에서 합성 이벤트 150,000건과 R09 탐지 50,000건을 대조한 부하 시험. [처리량·지연 및 재현](docs/validation/fleet-performance.md)
- 발행 응답을 지연시켜 한 등록의 미커밋 상한과 다른 등록의 처리 지속을 검증했다. [과부하 격리 시험](docs/validation/fleet-performance.md#스트림별-과부하-격리)
- 발행·등록·소비 ACK의 진행 위치를 따로 추적하며, 발행 응답 유실 후 브로커·수신기·워커의 연속 재시작을 검증했다. [운영 상태와 복구 시험](docs/validation/fleet-recovery.md)
- 보존 스트림의 세대는 수신기 재시작 뒤에도 DB 바인딩을 확인한다. 복원 수신기는 원본 체인과 서명 체크포인트, 최신 폐기 원장 검증을 통과하면 기존 커밋 조회를 연다. [세대 복구](docs/validation/fleet-recovery.md#수신기-재시작과-소비자-교체) · [백업 복원](docs/validation/backup-restore.md)
- 이벤트 시간 기반 횟수·고유값·조상 규칙의 실시간 처리, 지연 사건 검토 및 결과 이어 읽기. [확장 규칙 실습](docs/validation/live-windows.md)
- 부팅 상태 정리, Sysmon 북마크 재개, 브로커 포화 복구와 R09 이력 조회. [복구 및 재분석](docs/validation/recovery-and-replay.md)
- 10분 단절 후 신규 수집을 포함한 63,000건 자동 복구에 260.17초가 걸렸다. 다중 에이전트, 규칙 서명·버전 비교와 운영 상태 조회도 검증했다. [실습 명령과 검증 결과](docs/validation/fleet-recovery.md)
- Phase 2의 mTLS 인증, 저장 확인, 연결 중단 후 재전송 결과. [검증 기록](docs/validation/phase-2-mtls.md)
- Phase 3의 JetStream 저장 확인, PostgreSQL 등록과 소비 확인 경계. [검증 기록과 재현 명령](docs/validation/phase-3-ingest.md)
- Phase 3의 PID 재사용, 부모 도착 지연, 파일·네트워크 관계 조회. [그래프 검증과 재현 명령](docs/validation/phase-3-graph.md)
- 탐지 재생, 파일 무결성, Rust 증거 검증과 자동 검증 범위. [로컬 통합 검증](docs/validation/local-pipeline.md)
- 전체 제품 범위와 완료 조건. [제품 명세](PRODUCT_SPEC.md)
