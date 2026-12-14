# SentinelX v0.1.0-lab

2026-12-15 KST 로컬 기준점이다. [manifest.json](manifest.json)은 검증 대상 소스 커밋과 증적 SHA-256, 로컬 도구 버전을 연결한다. 로컬 태그에 아래 증적과 생성 절차를 포함한다.

| 증적 | 범위 |
| --- | --- |
| [R09 보고서](r09-2000.json) | 16스트림, 2,000 EPS × 60초 목표, 120,000건 입력 |
| [혼합 규칙 보고서](mixed-2000.json) | 같은 부하 규모에서 순차·횟수·고유값·조상 규칙 검증 |
| [혼합 규칙 사전 확인](mixed-smoke.json) | 합성 입력 900건과 정확한 탐지 근거 900건 확인 |
| [CycloneDX SBOM](sentinelx.cdx.json) | NuGet·Cargo·npm·Python 의존성과 원본 의존성 파일 |
| [SHA-256 목록](SHA256SUMS) | 위 JSON 증적과 매니페스트의 파일 무결성 확인 |

혼합 규칙 시험은 최종 등록 120,000건과 탐지 119,968건의 정확한 근거를 확인했다. 2,000 EPS 시험은 R09 대조군과 혼합 규칙 모두 기한과 지연 기준에 미달했다. 복원 후 세대 전환과 상태 조회 격리를 포함한 로컬 회귀를 통과했다. [혼합 부하 실측](../../validation/fleet-performance.md#네-규칙-혼합-부하) · [복원과 전환](../../validation/backup-restore.md#합성-등록의-수집-재개)

## 재현

아래 PowerShell 변수에는 각 로컬 도구의 경로를 지정한다. `$rustRelease`는 빌드한 Rust 검증기 디렉터리다. 성능 보고서에는 새 파일 경로를 사용한다.

```powershell
python tools/verify_local.py --dotnet $dotnet --rust-release $rustRelease --nats-server $nats --postgres-bin $postgresBin
$profile = @('--partitions','16','--rate','2000','--seconds','60','--request-batch','120',
    '--publish-window','128','--registration-batch','128','--stage-timings','--fixture-seed','1215')
python tools/benchmark_fleet.py $dotnet $receiver $nats $postgresBin @profile --require-pass --report .cache/r09-2000.json
python tools/benchmark_fleet.py $dotnet $receiver $nats $postgresBin @profile --mixed-rules --require-pass --report .cache/mixed-2000.json
python tools/release_sbom.py $syft .cache/sentinelx.cdx.json
```

Syft 1.57.2의 Windows amd64 아카이브는 매니페스트의 SHA-256으로 검증했다. SBOM은 164개 구성 요소를 담았으며 공식 CycloneDX 1.7 JSON 스키마와 내부 의존성 참조를 대조했다. 라이브러리 인벤토리의 범위는 지정한 잠금 파일과 .NET 빌드 매니페스트다. [Syft 릴리스](https://github.com/anchore/syft/releases/tag/v1.57.2) · [CycloneDX 스키마](https://github.com/CycloneDX/specification/tree/1.7.2/schema)

공개용 운영 배포, 실제 Windows VM 센서 검증, 5,000 EPS 30분 검증, 릴리스 전자서명은 이 로컬 기준점의 범위 밖이다.
