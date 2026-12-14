export type Evidence = {
  sequence: number; event_id: string; event_type: string; event_time: string; process_confidence?: string;
};
export type Alert = { id: string; rule: string; version: string; severity: string; evidence: Evidence[] };
type Rule = {
  id: string; version: string; status: string; matches: number; unknown_events: number;
  missing_sources: string[]; missing_event_types?: string[];
};
type Node = { id: string; type: string; label: string; pid?: number };
type Edge = { sequence: number; event_id: string; type: string; actor_id: string; target_id: string; confidence: string };
type Unresolved = { sequence: number; event_id: string; type: string; reason: string };
type SourceHealth = {
  sequence: number; event_id: string; observed_at: string; status: string; reason: string;
  channel_epoch?: string; previous_epoch?: string; previous_record_id?: string; gap_sequence?: string;
};
export type Report = {
  mode: "event-time-replay"; data_class: "synthetic" | "evtx-replay" | "approved-device";
  as_of_sequence: number; rule_pack_sha256: string;
  rules: Rule[]; alerts: Alert[];
  source_health?: SourceHealth[];
  graph: { nodes: Node[]; edges: Edge[]; unresolved: Unresolved[]; omitted_nodes: number; omitted_edges: number };
};

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function text(value: unknown): value is string {
  return typeof value === "string" && value.length <= 512;
}
function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function items<T>(value: unknown, max: number, predicate: (item: unknown) => item is T): value is T[] {
  return Array.isArray(value) && value.length <= max && value.every(predicate);
}
function isEvidence(v: unknown): v is Evidence {
  return object(v) && count(v.sequence) && text(v.event_id) && text(v.event_type) && text(v.event_time) &&
    (v.process_confidence === undefined || text(v.process_confidence));
}
function isAlert(v: unknown): v is Alert {
  return object(v) && text(v.id) && text(v.rule) && text(v.version) && text(v.severity) &&
    items(v.evidence, 32, isEvidence) && v.evidence.length > 0;
}
function isRule(v: unknown): v is Rule {
  return object(v) && text(v.id) && text(v.version) && text(v.status) && count(v.matches) &&
    count(v.unknown_events) && items(v.missing_sources, 8, text) &&
    (v.missing_event_types === undefined || items(v.missing_event_types, 5, text));
}
function isNode(v: unknown): v is Node {
  return object(v) && text(v.id) && text(v.type) && text(v.label) && (v.pid === undefined || count(v.pid));
}
function isEdge(v: unknown): v is Edge {
  return object(v) && count(v.sequence) && text(v.event_id) && text(v.type) &&
    text(v.actor_id) && text(v.target_id) && text(v.confidence);
}
function isUnresolved(v: unknown): v is Unresolved {
  return object(v) && count(v.sequence) && text(v.event_id) && text(v.type) && text(v.reason);
}
function isSourceHealth(v: unknown): v is SourceHealth {
  return object(v) && count(v.sequence) && text(v.event_id) && text(v.observed_at) &&
    text(v.status) && text(v.reason) && ["channel_epoch", "previous_epoch", "previous_record_id", "gap_sequence"]
      .every(key => v[key] === undefined || text(v[key]));
}

export function readReport(value: unknown): Report {
  if (!object(value) || value.mode !== "event-time-replay" ||
      (value.data_class !== "synthetic" && value.data_class !== "evtx-replay" && value.data_class !== "approved-device") ||
      !count(value.as_of_sequence) || !text(value.rule_pack_sha256) || !/^[a-f0-9]{64}$/.test(value.rule_pack_sha256) ||
      !items(value.rules, 32, isRule) || !items(value.alerts, 2048, isAlert) || !object(value.graph) ||
      (value.source_health !== undefined && !items(value.source_health, 100, isSourceHealth)) ||
      (value.graph.data_class !== value.data_class &&
        !(value.data_class === "synthetic" && value.graph.data_class === undefined)) ||
      !items(value.graph.nodes, 200, isNode) || !items(value.graph.edges, 500, isEdge) ||
      !items(value.graph.unresolved, 500, isUnresolved) || !count(value.graph.omitted_nodes) ||
      !count(value.graph.omitted_edges)) throw new Error("SentinelX 재생 보고서 형식이 아닙니다.");
  const nodes = new Set(value.graph.nodes.map(node => node.id));
  if (nodes.size !== value.graph.nodes.length || new Set(value.alerts.map(alert => alert.id)).size !== value.alerts.length ||
      value.graph.edges.some(edge => !nodes.has(edge.actor_id) || !nodes.has(edge.target_id)))
    throw new Error("보고서에 중복 식별자 또는 누락된 관계 대상이 있습니다.");
  return value as Report;
}
