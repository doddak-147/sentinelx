# Sysmon 수집 및 탐지 검증

2026-12-07 KST · SX-02, SX-03, SX-06, SX-10, SX-14 · T01, T02, T03, T06, T10 · TM-04

## 실행 결과

| 경계 | 결과 |
| --- | --- |
| Windows Event Log API | 비어 있는 EVTX에서 검사 0건, 행위 0건, 읽기 성공 상태 1건, 손실 상태 `unknown`을 확인했다. 채널이 없는 호스트에서 접근하면 실패와 `unavailable/channel-missing` 상태를 기록했다. |
| 수집과 재개 | 합성 XML 12건에서 행위 9건, 범위 밖 2건, 미지원 버전 1건을 구분했다. 읽기 위치 쓰기 실패 시 큐와 읽기 위치가 함께 롤백됐다. 북마크 해시가 맞지 않으면 원래 커서를 보존하고 재시도 두 번에 수집 공백을 한 건만 저장했다. |
| 필드 최소화와 등록 | 전송 데이터에서 명령줄·사용자명·전체 경로·주소를 제외했다. 기본 재생 등록은 Sysmon 입력을 거절했고, 명시적인 Sysmon 합성 등록으로 행위 9건과 상태 6건이 mTLS → JetStream → PostgreSQL에 도달했다. |
| 탐지와 그래프 | 연결이 빠진 구간은 관측 부족이었다. 같은 PID의 다른 GUID, 종결 이후 연결, 재부팅 이후 같은 PID와 GUID가 R09를 추가 발생시키지 않았다. 같은 부팅·프로세스의 실행 → 파일 생성 → 연결에서 R09 1건을 만들었다. |
| 증거 | 15건의 체인, 채널 세대 전환, 증거 객체 3개, P-256 서명과 수집기 체인 끝을 확인했다. 별도 분석 프로세스에서 같은 커밋 범위를 열면 JSON이 바이트 단위로 일치했다. |
| fixture 실행 | 고정 내용의 테스트 파일 생성과 IPv4 loopback TCP 전송을 실제 실행했다. 파일과 연결을 분리한 실행의 PID가 서로 달랐다. |
| Windows 11 VM | 실제 Sysmon 채널의 Event 1/3/5/11, 채널 북마크 재개, 레코드 보존 중단 및 Sysmon이 포함된 EVTX 재생은 실측 대기다. |

2026-12-08 KST 환경 확인에서 Windows 10 Education 호스트에 활성 하이퍼바이저, VM 관리 명령 및 Sysmon Operational 채널이 없었다. C: 여유 공간은 10.05 GiB였다. 관측 스크립트는 채널 사전 검사에서 중단됐고 출력 디렉터리를 만들지 않았다. 재부팅·롤오버·북마크 복구와 실제 R09 탐지는 Windows 11 실습 VM이 준비된 뒤 검증한다.

## 수집 계약

| 모드 | 입력 | `data_class` |
| --- | --- | --- |
| `sysmon-xml-fixture` | 검증 코드에서 생성한 한 줄당 XML 한 건 | `synthetic` |
| `sysmon-evtx` | 읽기 권한이 있는 EVTX | `evtx-replay` |
| `sysmon-channel` | 현재 장치의 Sysmon Operational 채널 | `approved-device` |

채널을 읽으면 실행당 최대 10,000개의 선택된 기록을 순서대로 검사한다. 허용한 이벤트 버전은 프로세스 시작 1/5, 네트워크 연결 3/5, 종료 5/3, 파일 생성 11/2다. 네트워크 이벤트는 Sysmon 측 설정에서 수집 대상에 들어 있어야 한다. [Microsoft Sysmon 이벤트](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Sysmon 설정과 필터](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files)

정확한 fixture 실행 경로, 지정된 파일 디렉터리, 해당 프로세스가 시작한 TCP loopback 연결과 지정 포트를 적용한다. Windows 경로 비교는 로그 텍스트만 검사한다. 파일 ID는 DPAPI로 보호한 spool별 비밀키로 HMAC-SHA-256을 계산한다. 원본 XML은 메모리에서 처리하고 증거 묶음에는 정제된 이벤트를 저장한다. 실제 수집 모드는 수신기 등록과 일치해야 하며 이 분류는 수집 경로를 나타낸다. 수집기 호스트 자체의 무결성 증명은 별도 단계다.

SQLite의 한 트랜잭션에 큐, 해시 체인, 원본 레코드 ID와 북마크를 함께 기록한다. 필터로 건너뛴 레코드도 원본 읽기 위치를 전진시킨다. 재시작 후 Windows API에서 북마크 자체를 찾아 레코드 ID와 XML 해시를 확인한 뒤 다음 기록을 읽는다. EVTX는 최대 128 MiB이며 내용 해시를 spool에 바인딩한다. 읽기 위치를 확인할 수 없으면 실패하고 마지막 커밋 위치를 보존한다. 선택된 이벤트 사이의 ID 간격만으로 손실을 계산할 수 없으므로 `loss_status`는 `unknown`이다. [Windows Event Log 북마크](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events)

라이브 채널에서는 Windows System 로그의 Kernel-General ID 12에 담긴 시작 시각을 읽고, 이벤트 시각을 확인 가능한 부팅 구간에 대응시킨다. 부팅마다 별도 ID를 부여하면서 스트림 ID와 전송 순번은 유지한다. 보존 기간 이전 기록, 모호한 시각, 독립 부팅 근거가 없는 EVTX는 부팅 미확인으로 처리한다. 그런 Sysmon 행위는 보존하며 확정 그래프와 실시간 매칭에서 제외한다. 합성 모드만 `boot_id`와 `fixture_reboots_utc`를 입력으로 사용한다. [Microsoft의 Windows 부팅 이벤트 설명](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-logs)

`source.health`는 동일한 해시 체인으로 읽기 성공, 접근 거부, 미지원 이벤트, 북마크 유실, 채널 부재·부팅 미확인을 전송한다. 동일 상태와 이유가 연속되는 동안 추가 레코드를 만들지 않는다. 미지원 이벤트의 읽기 위치와 상태는 같은 트랜잭션에서 커밋한다. 관제의 수집 상태 이력은 읽기 성공 뒤에도 과거 공백을 표시하며, 읽기 성공은 해당 조회가 완료됐다는 뜻이다.

공백이 확인되면 `sysmon-recover`로 새 채널 세대에서 수집을 재개할 수 있다. 수집 상태 이력에 공백 순번과 이전 원본 ID를 표시한다. [재개 명령과 검증](recovery-and-replay.md#북마크-유실-후-수집-재개)

## 다음 실측 절차

Windows 11 VM에서 fixture와 에이전트를 빌드하고 Sysmon을 구성한 뒤 PowerShell 7.5 이상에서 아래 실습 스크립트를 실행할 수 있다. 스크립트는 채널을 읽고, 양성 및 음성 fixture를 실행하고, 서로 다른 CLI 프로세스로 북마크를 재개한다. 결과 폴더에는 fixture 실행 기록과 정제된 spool을 보관한다.

```powershell
./tools/sysmon-lab/Invoke-Observation.ps1 -AgentAssembly $cli -FixtureExecutable $fixture -OutputDirectory $newLabDirectory
```

1. 관리 권한을 받은 Windows 11 VM의 스냅샷에서 Sysmon 버전, 네 이벤트 활성 여부, 읽기 계정의 채널 권한과 필터 설정을 기록한다. 원본 EVTX는 VM의 제한된 작업 디렉터리에 보관한다.
2. `dotnet build tools/sysmon-lab -c Release`로 fixture를 준비한다. `FixtureData` 디렉터리와 IPv4 loopback TCP 리스너를 준비한다. `SentinelX.Fixture.exe both <FixtureData> 18080`으로 양성을 만든다. 같은 실행 파일의 `file`과 `connect`를 별개 프로세스로 실행해 음성을 만들고 각 JSON의 PID·시각을 보관한다.
3. [예시 정책](../../lab/fixtures/sysmon-policy.example.json)을 복사해 실행 파일의 절대 경로, 파일 디렉터리와 포트를 입력한다. R09 예제에서 쓰기 가능한 위치라는 분류는 실습 운영자가 지정한다. System 로그에 확인 가능한 부팅 기록이 있는지 확인한다. 재부팅 시험은 정책과 spool을 재사용한다.
4. 에이전트를 빌드한 뒤 모드마다 별도의 spool을 `init`으로 만들고 수집한다. 처음 최대 1건을 읽고 프로세스를 종료한 뒤 같은 명령에서 한도를 늘려 재개한다. 독립적으로 식별한 예상 Sysmon 기록과 전송 순번을 비교해 빠진 근거와 중복이 없음을 확인한다.

   ```powershell
   dotnet $cli sysmon-channel $channelDb $policy 1
   dotnet $cli sysmon-channel $channelDb $policy
   dotnet $cli sysmon-evtx $archiveDb $policy $approvedEvtx
   ```

5. 각 spool의 수집 모드에 맞는 `captureMode`로 loopback 수신기를 등록한다. 채널에서 읽은 기록으로 [Sysmon R09 규칙](../../contracts/rules/sysmon-lab-sequence.v1.json)을 분석하고 증거를 검증한다. 양성 1건, 별개 프로세스 음성 0건, 재시작 뒤 중복 0건 및 독립 기록 기준의 `ProcessGuid`와 증거 ID를 기록한다. EVTX에서는 부팅 미확인으로 분류되는지 확인한다. Event 3이 관측되지 않으면 네트워크 근거 부족으로 기록한다.

실시간 분석 워커는 합성 Sysmon 스트림에서 지연 허용, 체크포인트 복원과 탐지 중복 방지를 검증했다. Windows 11 VM에서는 채널 수집부터 같은 검증을 이어간다. [실시간 R09 검증](live-r09.md)

## ETW와 실행 기록 대조

로컬에서 무해한 프로그램을 세 번 실행해 서로 다른 PID 세 개, 임시 파일 두 개와 loopback 메시지 두 건을 확인했다. 이 실행 결과는 실습 프로그램 자체의 동작 확인에 사용했다.

2026-12-13 로컬 점검에서 Windows 10 Education 19045의 System 로그 북마크 재개와 Kernel-Process 공급자 등록을 확인했다. Sysmon 채널은 발견되지 않았고 일반 권한에서 ETW 세션 시작은 거부됐다. Windows 11 실습 VM의 관측 결과는 대기 중이다.

VM에서 새로 빌드한 실습 프로그램과 ETW 관측 도구를 함께 지정한다. PowerShell 7.5 이상에서 실행한다.

```powershell
dotnet build tools/phase1/dotnet -c Release
dotnet build tools/sysmon-lab -c Release
$probe = 'tools/phase1/dotnet/bin/Release/net10.0/Phase1.dll'
$fixture = 'tools/sysmon-lab/bin/Release/net10.0-windows/SentinelX.Fixture.exe'
dotnet $probe windows
./tools/sysmon-lab/Invoke-Observation.ps1 -AgentAssembly $cli -FixtureExecutable $fixture -EtwAssembly $probe -OutputDirectory $newLabDirectory
```

`fixture-etw`는 SentinelX 실습 프로그램 전용 EventSource에서 실행별 PID와 동작 코드만 읽는다. 실행 기록과 ETW 표식 세 건이 일치하고 보고된 ETW 손실이 0이어야 한다. 이후 같은 PID와 실행 시작 시각을 Sysmon 시작·파일·연결·종료 기록과 대조한다. 세션 종료와 파일 기록은 실습 범위에 한정한다. 이 검사는 사용자 정의 ETW 공급자의 전달과 Sysmon 근거를 확인한다. 커널 프로세스 공급자의 실제 관측률 검증은 별도 항목이다.
