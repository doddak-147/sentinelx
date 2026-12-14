import { useState } from "react";
import { createRoot } from "react-dom/client";
import defaultReport from "./example.json";
import { readReport, type Report } from "./report";
import "./style.css";

const actionNames: Record<string, string> = {
  "process.start": "프로세스 시작", "file.create": "파일 생성", "network.connect": "네트워크 연결",
  spawned: "부모·자식", created: "파일 생성", "connected-to": "네트워크 연결",
};
const statusNames: Record<string, string> = {
  matched: "탐지", "insufficient-coverage": "관측 부족", "no-match": "일치 없음", "budget-exceeded": "평가 한도",
  confirmed: "식별 일치", inferred: "추론", medium: "중간", low: "낮음", high: "높음",
  "missing-process-evidence": "프로세스 정보 없음", "no-active-lifetime": "유효한 프로세스 정보 없음",
  "ambiguous-pid": "가능한 프로세스가 여러 개", "unlinked-exit": "종료 대상 미확정",
};
const ruleNames: Record<string, string> = { "SX-R09": "실행 후 파일 생성 및 연결" };
const modeNames: Record<Report["data_class"], string> = {
  synthetic: "합성 이벤트 재생", "evtx-replay": "EVTX 기록 재생", "approved-device": "수집 장치 기록 재생",
};
const healthNames: Record<string, string> = {
  available: "읽기 성공", "source-gap": "수집 공백", "permission-denied": "읽기 권한 부족",
  unsupported: "미지원 이벤트", unavailable: "수집 상태 확인 불가",
  "bookmark-lost": "북마크 유실", "channel-access": "채널 접근 거부", "channel-missing": "채널 없음",
  "operator-resume": "운영자 승인 후 수집 재개",
  "read-failed": "채널 조회 실패", "event-shape": "미지원 형식 또는 버전", "boot-unconfirmed": "부팅 경계 미확인",
};

function App() {
  const [report, setReport] = useState<Report>(() => readReport(defaultReport));
  const [source, setSource] = useState("기본 재생 기록");
  const [filter, setFilter] = useState("all");
  const [focused, setFocused] = useState("");
  const [error, setError] = useState("");
  const alerts = report.alerts.filter(item => filter === "all" || filter === item.rule);
  const active = alerts.find(item => item.id === focused) ?? alerts[0];
  const nodes = new Map(report.graph.nodes.map(node => [node.id, node.pid == null ? node.label : "PID " + node.pid]));
  const ids = new Set(active?.evidence.map(event => event.event_id));
  const edges = report.graph.edges.filter(edge => ids.has(edge.event_id));
  const label = (map: Record<string, string>, key: string) => Object.hasOwn(map, key) ? map[key] : key;

  async function load(file: File | undefined) {
    if (!file) return;
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error("2 MiB 이하의 보고서를 선택하세요.");
      setReport(readReport(JSON.parse(await file.text())));
      setSource(file.name);
      setFocused("");
      setFilter("all");
      setError("");
    } catch (reason) {
      setError(reason instanceof SyntaxError ? "JSON 보고서를 읽을 수 없습니다." :
        reason instanceof Error ? reason.message : "보고서를 여는 중 오류가 발생했습니다.");
    }
  }

  return (
    <>
      <header className="top">
        <a className="brand" href="#overview" aria-label="SentinelX 개요"><span className="mark">S</span> SentinelX</a>
        <nav aria-label="재생 화면"><a href="#overview">탐지</a><a href="#coverage">규칙 상태</a></nav>
        <label className="upload">보고서 열기<input type="file" accept=".json,application/json"
          onChange={event => { void load(event.target.files?.[0]); event.target.value = ""; }} /></label>
      </header>
      <main id="overview">
        <div className="intro">
          <div>
            <p className="mode"><span></span> {modeNames[report.data_class]}</p>
            <h1>탐지 기록</h1>
            <p>규칙에 일치한 행위와 프로세스 관계를 확인합니다.</p>
          </div>
          <div className="source"><span>{source}</span><strong>수집 순번 {report.as_of_sequence}까지</strong></div>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="stats" aria-label="보고서 요약">
          <div><span>탐지 결과</span><strong>{report.alerts.length}<small>건</small></strong></div>
          <div><span>관측 부족 규칙</span><strong>{report.rules.filter(rule => rule.status === "insufficient-coverage").length}<small>개</small></strong></div>
          <div><span>미확정 관계</span><strong>{report.graph.unresolved.length}<small>건</small></strong></div>
        </div>
        <div className="workspace">
          <section className="panel list" aria-labelledby="alerts-title">
            <div className="panel-head"><h2 id="alerts-title">탐지 목록</h2>
              <label>규칙 <select value={filter} onChange={event => setFilter(event.target.value)}>
                <option value="all">전체</option>
                {report.rules.map(rule => <option value={rule.id} key={rule.id}>{rule.id}</option>)}
              </select></label>
            </div>
            {alerts.length === 0 && <p className="empty">이 조건의 탐지 결과가 없습니다.</p>}
            {alerts.map(alert => <button type="button" key={alert.id} className="finding"
              aria-pressed={active?.id === alert.id} onClick={() => setFocused(alert.id)}>
              <span className="finding-top"><code>{alert.rule}</code><span className={"badge " + alert.severity}>{label(statusNames, alert.severity)}</span></span>
              <strong>{ruleNames[alert.rule] ?? "규칙에 일치한 관측"}</strong>
              <span>{alert.evidence.length}개 근거 · {alert.evidence.at(-1)?.event_time.replace("T", " ")}</span>
            </button>)}
          </section>
          <section className="panel detail" aria-labelledby="detail-title">
            <div className="panel-head"><h2 id="detail-title">탐지 근거</h2>{active && <code>{active.rule} · v{active.version}</code>}</div>
            {active ? <>
              <ol className="timeline">
                {active.evidence.map(event => <li key={event.event_id}>
                  <div><time dateTime={event.event_time}>{event.event_time.slice(11)}</time>
                    <span className="badge">{label(statusNames, event.process_confidence ?? "미확정")}</span></div>
                  <strong>{label(actionNames, event.event_type)}</strong>
                  <small>수집 순번 {event.sequence}</small>
                  <details><summary>이벤트 ID</summary><code>{event.event_id}</code></details>
                </li>)}
              </ol>
              <div className="relations">
                <h3>연결된 관계</h3>
                {edges.length ? edges.map(edge => <div className="relation" key={edge.event_id}>
                  <span>{nodes.get(edge.actor_id)}</span><span className="connector">{label(actionNames, edge.type)} →</span>
                  <span>{nodes.get(edge.target_id)}</span><span className="badge">{label(statusNames, edge.confidence)}</span>
                </div>) : <p className="empty">이 탐지에 표시할 관계가 없습니다.</p>}
              </div>
            </> : <p className="empty">탐지를 선택하면 근거를 표시합니다.</p>}
          </section>
        </div>
        <section className="panel coverage" id="coverage" aria-labelledby="coverage-title">
          <div className="panel-head"><h2 id="coverage-title">규칙별 관측 상태</h2><code>pack {report.rule_pack_sha256.slice(0, 12)}</code></div>
          <div className="table-wrap"><table>
            <thead><tr><th>규칙</th><th>판정</th><th>탐지</th><th>미확정 관측</th><th>부족한 근거</th></tr></thead>
            <tbody>{report.rules.map(rule => <tr key={rule.id}><td><code>{rule.id} · v{rule.version}</code></td>
              <td>{label(statusNames, rule.status)}</td><td>{rule.matches}</td><td>{rule.unknown_events}</td>
              <td>{[...rule.missing_sources, ...(rule.missing_event_types ?? []).map(type => label(actionNames, type))]
                .join(", ") || "—"}</td></tr>)}</tbody>
          </table></div>
          {report.source_health && report.source_health.length > 0 && <details className="unknown" open>
            <summary>수집 상태 이력</summary>
            <ul>{[...report.source_health].reverse().map(entry => <li key={entry.event_id}>
              순번 {entry.sequence} · {label(healthNames, entry.status)} · {label(healthNames, entry.reason)}
              {entry.gap_sequence && <span> · 복구 대상 공백 {entry.gap_sequence} · 이전 원본 ID {entry.previous_record_id}</span>}
            </li>)}</ul>
          </details>}
          {report.graph.unresolved.length > 0 && <details className="unknown">
            <summary>미확정 관계 {report.graph.unresolved.length}건 보기</summary>
            <ul>{report.graph.unresolved.map(item => <li key={item.event_id}>
              순번 {item.sequence} · {label(actionNames, item.type)} · {label(statusNames, item.reason)}
            </li>)}</ul>
          </details>}
        </section>
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
