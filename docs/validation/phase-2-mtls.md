# Phase 2 로컬 mTLS 전송 검증

2026-12-07 KST에 Windows 10 Education x64 빌드 19045와 .NET SDK 10.0.404에서 실행했다. Windows 에이전트 CLI·로컬 ASP.NET Core 수신기·별도 SQLite DB로 합성 자료 전송을 검증했다. 장치 인증 및 전송과 관련한 SX-01·SX-11·SX-12의 일부와 TM-02·TM-04·TM-10의 로컬 경계를 다룬다.

## 전송과 저장 확인

1. `send-lab`은 암호화 큐에서 순번순으로 최대 500건 또는 1 MiB를 읽고 `https://127.0.0.1:<port>/agent/v1/events:batch`에 canonical NDJSON으로 보낸다. 클라이언트는 전용 root, serverAuth와 IP SAN을 확인한다.
2. 수신기는 명시적으로 loopback HTTPS에 바인딩한다. 전용 root의 clientAuth leaf, 등록한 인증서 SHA-256, 에이전트 URI SAN을 모두 확인한다. 요청의 workspace·agent·stream도 등록과 일치해야 한다.
3. 수신기는 이벤트 스키마를 적용하고 중복 JSON 키·잘못된 크기·canonical bytes 불일치·연쇄 해시 오류를 거부한다. 새 레코드는 등록된 genesis 또는 저장된 마지막 해시부터 순번이 연속되어야 한다.
4. 같은 ID와 같은 digest의 재전송에는 `committed-duplicate`를 반환한다. 같은 ID와 다른 digest 또는 해시 사슬의 단절은 HTTP 409다. 묶음의 한 항목이 실패하면 새로 삽입한 항목도 함께 취소한다.
5. 수신 SQLite의 WAL/FULL 커밋이 끝난 뒤 확인 응답을 보낸다. 클라이언트는 보낸 ID·digest 쌍 전체를 응답과 대조한다. 그 결과가 일치할 때 한 트랜잭션으로 로컬 확인 기록을 적용한다. 실패한 전송은 다음 `send-lab` 호출에서 같은 바이트로 재시도할 수 있다.

수신 SQLite에는 합성 레코드만 보관한다. 임시 인증서의 신뢰 범위는 두 프로세스 안의 전용 root다. 수신기 설정의 leaf 지문은 로컬 실습 등록 값이다. 해당 leaf의 갱신·폐기, 중앙 브로커 수락, 실제 OS 이벤트 전송은 이후 단계에서 연결한다. [ASP.NET Core 인증서 인증](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/certauth?view=aspnetcore-10.0) · [SQLite 동기화 설정](https://www.sqlite.org/pragma.html#pragma_synchronous)

## 실측 결과

| 검사 | 결과 |
| --- | --- |
| TLS 서버 이름 및 클라이언트 인증 | 잘못된 서버 IP SAN, 미제시 인증서, 같은 CA에서 발급하되 등록하지 않은 인증서, 지문을 등록했지만 장치 URI SAN이 잘못된 인증서를 각각 거부했다. |
| 요청과 묶음 원자성 | 다른 workspace는 403, 순번이 빠진 묶음은 409, canonical JSON 뒤에 공백이 붙은 입력은 400이었다. 세 경우 모두 수신 저장 건수는 0이었다. |
| 응답 검증 | 정상 TLS 채널의 응답 일부가 빠지거나 마지막 항목 digest가 다르면 원래 대기 4건이 모두 남았다. |
| 연결 실패 후 복구 | 실제 수신기에 먼저 2건을 저장하고 에이전트에는 확인을 전달하지 않는 방식으로 확인 응답 유실을 재현했다. 수신기가 중지된 동안 에이전트 전송은 실패했고 4건이 큐에 남았다. 수신기 재시작 후 저장 결과는 고유 4건, 중복 확인 2건, 에이전트 대기 0건이었다. |
| 같은 ID의 내용 변경 | 기존 이벤트의 PID와 레코드 해시를 바꿔 보낸 경우에 409를 반환하고 기존 4건을 그대로 보관했다. |

임시 수신 DB를 실제로 닫고 재시작했다. 측정 범위는 프로세스 중단이며, 호스트 전원 손실이나 10분 지속 단절은 별도 시험이다.

## 재현

저장소 루트의 PowerShell에서 실행한다. 테스트는 임시 디렉터리에 인증서와 DB를 준비하고 실행 종료 때 정리한다.

```powershell
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$agentProject = 'src/windows/SentinelX.Agent.Cli/SentinelX.Agent.Cli.csproj'
$receiverProject = 'src/server/SentinelX.LabReceiver/SentinelX.LabReceiver.csproj'
dotnet restore $agentProject --locked-mode
dotnet restore $receiverProject --locked-mode
dotnet build $agentProject -c Release --no-restore
dotnet build $receiverProject -c Release --no-restore
py -3 -m venv .cache/mtls
.cache/mtls/Scripts/python.exe -m pip install 'cryptography==50.0.1'
$agent = 'src/windows/SentinelX.Agent.Cli/bin/Release/net10.0-windows/SentinelX.Agent.Cli.dll'
$receiver = 'src/server/SentinelX.LabReceiver/bin/Release/net10.0/SentinelX.LabReceiver.dll'
.cache/mtls/Scripts/python.exe tests/integration/check_lab_transport.py (Get-Command dotnet).Source $agent $receiver
```

직접 실행할 때 수신기에 넘기는 JSON 설정은 `database`, `rootCertificate`, `serverCertificate`, `serverKey`, `clientFingerprint`, `workspaceId`, `agentId`, `streamId`, `genesisHead`를 받는다. `port`를 0으로 설정하면 Windows가 빈 포트를 선택한다. 에이전트 `status`의 workspace·agent·stream·genesis head를 설정 값으로 사용한다. 수신기가 출력한 URL과 실습용 PEM 파일을 `send-lab DB URL ROOT CERT KEY`에 지정한다.
