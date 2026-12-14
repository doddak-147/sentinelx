# Phase 1 검증 기록

2026-12-07 KST에 전용 로컬 저장소 `codex/phase-1`에서 실행했다. Windows 10 Education x64 빌드 19045의 비상승 권한 계정을 사용했다. .NET SDK 10.0.404, Rust 1.100.1 Windows GNU, Python 3.14.4, NATS 2.15.3을 사용했다. SDK와 NATS 바이너리 압축 파일은 공식 배포 해시와 대조했다. Cargo와 NuGet의 의존성은 lockfile에 기록했다. [.NET 배포 메타데이터](https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/10.0/releases.json) · [NATS 릴리스](https://github.com/nats-io/nats-server/releases/tag/v2.15.3)

| 검증 | 결과 |
| --- | --- |
| 계약과 두 언어 빌드 | 이벤트·규칙·증거 계약 검사 23개 통과. .NET 빌드 경고와 오류 0개. Rust release 빌드 성공 |
| JCS | 유니코드 키 순서가 포함된 고정 벡터와 C#·Rust 출력이 일치. 합성 manifest bytes도 일치. SHA-256 `322314b300e2da54e494fe92d540a67e4fa165ae4b9ced56266718f6abea456e` |
| P1363 | C# 서명을 Rust에서, Rust 서명을 C#에서 검증. 정상 서명 2건 수락. 본문 변조와 잘린 서명 4건 거부. 개인키는 테스트 프로세스 메모리에서 생성 |
| Windows Event Log | System의 EventLog 6005를 제한 조회해 북마크 일치와 다음 레코드로 이동을 확인. ID·호스트 이름·이벤트 본문은 저장하지 않음 |
| Windows ETW | Kernel-Process provider 등록 메타데이터 조회 성공. 같은 실행이 생성한 fixture provider의 ETW 세션 시작은 `permission-denied`. 커널 이벤트 수집과 손실 계수 검증은 대상 VM에서 진행 |
| Sysmon / Security | Sysmon Operational 채널 `not-found`. Security 채널은 query를 여는 요청에 `permission-denied` |
| NATS | `sync_interval: always` 설정 유효. 임시 file stream에서 PubAck 받은 레코드 3건을 브로커 프로세스 강제 종료 후 모두 복구. 호스트 전원 손실과 5,000 EPS는 별도 검증 |
| Linux BTF | 실행 가능한 Linux 배포판을 확인하지 못했다. 프로브는 Windows에서 `linux-kernel-required`를 반환했다. Linux 측 커널, BTF, tracepoint, 권한은 VM에서 확인 |

## 설계에 반영한 결정

NATS duplicate window 안에서 같은 `Nats-Msg-Id`로 `one`과 `two`를 보내면 두 번째 요청도 성공 응답을 받지만 기존 sequence가 반환되고 `two`가 저장되지 않았다. 메시지 키를 `event_id:SHA256(payload)`로 바꾸자 동일 본문의 재전송만 중복 처리하고 내용이 다른 두 사건을 모두 저장했다. 처리 단계에서 원래 event_id를 고유키로 사용해 내용 충돌을 격리하도록 설계를 고쳤다. DB 충돌 처리의 실행 검증은 Phase 3에 한다. [아키텍처](../../ARCHITECTURE.md) · [JetStream 중복 제거](https://docs.nats.io/learn/jetstream/your-first-stream)

GNU 링커는 한글이 포함된 경로의 빌드 산출물과 sysroot를 열지 못했다. Rust toolchain과 빌드 출력 경로를 ASCII 임시 경로에 둔 뒤 빌드했다. 처음 .NET SDK를 실행했을 때 생성된 ASP.NET Core 개발 인증서는 해당 실행에서 생성된 항목을 식별해 개인키와 함께 제거했다. 재현 명령은 최초 실행 자동 생성을 끈다.

Rust JCS 도구의 `pipe` API는 JSON을 파싱한 후 직렬화하며 중복 키의 존재를 검증하는 입력 경계로 사용할 수 없다. 상호운용 실험은 준비된 고정 벡터를 사용한다. 최종 verifier는 입력의 원래 바이트에서 엄격한 파싱을 적용하고, 외부 신뢰 앵커와 증거 범위를 별도로 확인해야 한다. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)

## 재현

저장소 루트의 PowerShell에서 실행한다. 고정 버전의 .NET SDK, Rust, Python과 NATS 서버를 준비한다. Windows GNU 사용 시 Rust 설치 경로와 `CARGO_TARGET_DIR`를 ASCII 경로로 지정한다.

```powershell
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = 'true'
dotnet restore tools/phase1/dotnet/Phase1.csproj --locked-mode
dotnet build tools/phase1/dotnet/Phase1.csproj -c Release --no-restore
cargo build --release --locked --manifest-path tools/phase1/rust/Cargo.toml

py -3 -m venv .cache/py
.cache/py/Scripts/python.exe -m pip install -r tools/phase1/requirements.txt
$assembly = 'tools/phase1/dotnet/bin/Release/net10.0/Phase1.dll'
$rust = 'tools/phase1/rust/target/release/sentinelx-phase1-vectors.exe'
if ($env:CARGO_TARGET_DIR) {
    $rust = Join-Path $env:CARGO_TARGET_DIR 'release/sentinelx-phase1-vectors.exe'
}
.cache/py/Scripts/python.exe tools/phase1/check_contracts.py --dotnet (Get-Command dotnet).Source --assembly $assembly --rust $rust
dotnet $assembly windows
.cache/py/Scripts/python.exe tools/phase1/probe_nats.py (Get-Command nats-server).Source
```

승인된 Linux VM에서는 `python3 tools/phase1/probe_linux.py`를 실행한다. 이 프로브는 BTF·tracepoint 경로·현재 capability·auditd 단서를 보고한다. 실제 eBPF 적재나 audit 이벤트는 별도 검증 항목이다.

Phase 1에서 남은 실측은 승인된 Windows 11 VM의 ETW 및 Sysmon, Linux VM의 BTF 및 실행 tracepoint다. ETW와 Event Log의 차이, 선택한 토큰의 권한, 지원 provider나 설정을 검증 표에 추가한 뒤 대상 환경 지원 범위를 확정한다.
