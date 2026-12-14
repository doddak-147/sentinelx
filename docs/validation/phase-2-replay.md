# Phase 2 Windows 로컬 재생 검증

2026-12-07 KST에 Windows 10 Education x64 빌드 19045의 비상승 권한 계정에서 실행했다. 대상은 로컬 fixture를 받는 Windows CLI와 전용 SQLite DB다. SX-01 및 T01의 재생·저장 부분, TM-04와 TM-10의 로컬 경계, TM-17의 레코드 암호화 부분을 다룬다.

## 저장 구조

입력은 최대 16 MiB, 100,000건의 합성 JSONL이다. DB를 입력 전체의 SHA-256에 묶고 한 레코드씩 순서대로 처리한다. 하나의 SQLite 트랜잭션에서 이벤트 바이트, 연쇄 해시와 북마크를 함께 갱신한다. 재시작 시 마지막으로 확정된 북마크에서 재개한다. SQLite는 WAL 및 `synchronous=FULL`을 사용한다. [SQLite 동기화 설정](https://www.sqlite.org/pragma.html#pragma_synchronous)

이벤트 바이트는 레코드마다 새 AES-256-GCM 키를 사용해 암호화한다. 키를 Windows DPAPI CurrentUser로 감싸고 이벤트 ID를 암호화의 추가 인증 데이터에 포함했다. 주어진 fixture 규모에서는 레코드별 키의 사용이 간단하고 트랜잭션 실패 후 동일 키의 nonce 재사용을 피할 수 있다. 전송 대기 암호문 예산은 기본 32 MiB이며, 이 값은 SQLite 파일이나 WAL의 물리적인 최대 용량과 다르다. 서비스 계정 ACL, 장기 키 관리, 디스크 여유 검사와 보존 정책은 실제 수집 전에 검증한다.

테스트 전용 `ack-fixture`는 지정한 ID와 전체 이벤트 JCS의 SHA-256이 일치할 때만 암호문을 대기열에서 회수하고 확인 이력을 남긴다. 실제 전송에서는 mTLS 응답과 중앙의 내구성 수락을 검증한 뒤에만 대응하는 처리를 연결한다. local chain head에는 제3자 시각과 수신 앵커가 없으므로 사용자가 정상 길이를 모르는 경우 완전성을 보장할 수 없다.

## 검증 결과

2026-12-13에 전송 재개, 대기 암호문 예산 2 GiB 설정, 디스크 여유 검사, 확인 이력 정리를 추가했다. [복구 검증](fleet-recovery.md)

| 실험 | 결과 |
| --- | --- |
| 스키마와 연쇄 해시 | 샘플 4건을 독립 Python 검사로 검증했다. 저장 자료를 다시 열었을 때 네 사건의 순번·ID·JCS bytes가 유지됐다. 같은 입력을 다시 넣으면 0건이 추가됐다. |
| 확인·암호화 | 잘못된 확인 digest를 거부했다. 동일한 올바른 확인 두 번은 한 번만 반영했다. DB의 암호문 마지막 바이트를 바꾸자 읽기가 실패했다. |
| 원자성과 용량 | SQLite trigger로 2번 이벤트의 북마크 갱신을 실패시키자 이벤트 삽입도 함께 취소됐다. trigger 제거 뒤 2번부터 이어서 저장했다. 대기 예산 초과에서는 북마크가 진행되지 않았다. |
| 프로세스 중단 | 총 512건을 재생하는 도중 프로세스를 강제 종료했다. 마지막으로 확정한 북마크에서 재개한 결과, 순번 1~512의 512건을 저장했고 SQLite integrity check가 통과했다. |
| DB와 동시 실행 | 같은 fixture를 두 프로세스에서 재생해도 각 사건은 한 번만 저장됐다. 기존 일반 SQLite DB에 SentinelX 초기화를 시도하자 거부됐고 파일 바이트가 유지됐다. |

검증은 프로세스 중단을 다룬다. 전원 손실, 실제 Windows 센서 북마크와 OS 로그 보존 기간, 중앙 전송 단절은 후속 실험에서 구분해 측정한다.

## 재현

먼저 CLI를 빌드하고 Phase 1의 Python 의존성을 설치한다. 테스트는 임시 DB와 합성 자료를 사용한다. [CLI 실행](../../README.md) · [Python 의존성 준비](phase-1.md#재현)

```powershell
$cli = 'src/windows/SentinelX.Agent.Cli/bin/Release/net10.0-windows/SentinelX.Agent.Cli.dll'
.cache/py/Scripts/python.exe tests/integration/check_replay_spool.py (Get-Command dotnet).Source $cli
```
