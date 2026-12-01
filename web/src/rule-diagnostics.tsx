import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { Alert, Button, Modal, Pagination, Segmented, Select, Spin, Tag } from "antd";
import { Activity, ChevronLeft, ChevronRight, Clock3, Crosshair, GitBranch, Radar, RadioTower, RefreshCw, Route, Server } from "lucide-react";
import { api } from "./api";
import type { Group, Rule } from "./api";
import DismissibleTooltip from "./dismissible-tooltip";
import { diagnosticEvents } from "./diagnostic-events";
import { NodeFlag, nodeDisplayName } from "./node-location";
import { probeLatency } from "./probe-latency";
import { relayModeLabel } from "./relay-protocols";
import TrafficRatio from "./traffic-ratio";

type Step = { groupId?: number; transport?: string; overlayMode?: string; status: string; phase?: string; latencyMs: number; latencyUs?: number; timedOut?: boolean };
type Trace = { steps: Step[]; target?: string; total?: Step; exit?: number; exitName?: string };
type Link = { network: string; lane: string; measuresTarget: boolean; traces: Trace[] | null };
type Exit = { id: number; name: string; backup?: boolean };
type LegacyRoute = { status: string; latencyMs: number; trace?: { reached: number; hops: number } };
type Entry = { number: number; historySource?: string; id?: number; name: string; region?: string; countryCode?: string; online: boolean; status: string; applyError?: string; links?: Link[]; primary?: LegacyRoute; backup?: LegacyRoute;
  recentRoutes?: { network: string; at: number; backup: boolean }[]; exits?: Exit[] };
type Diagnostic = {
  entry: string;
  nodes: Entry[];
  page: number;
  pageSize: number;
  total: number;
  enabled: boolean;
  compiled: boolean;
  primaryPath: number[] | null;
  backupPath: number[] | null;
};

type ProbeStage = "waiting" | "probing";

async function streamDiagnostic(path: string, signal: AbortSignal, onProgress: (stage: ProbeStage) => void): Promise<Diagnostic> {
  for await (const event of diagnosticEvents<Diagnostic | { stage?: ProbeStage; result?: Diagnostic }>(path, signal)) {
    if ("nodes" in event) return event;
    if (event.result) return event.result;
    if (event.stage) onProgress(event.stage);
  }
  throw new Error("探测连接已中断，请重试");
}

type Stats = { attempts: number; failed: number; totalMs: number; subMsUs?: number };
type Point = Stats & { at: number; samples: number; expected: number; recorded: number; status: string };
type Segment = Stats & { index: number; groupId: number; transport: string; target: boolean; points: Point[] };
type LaneChoice = { network: string; lane: string; measurement?: string };
type Lane = Stats & LaneChoice & { points: Point[]; segments: Segment[] | null };
type History = { lanes: Lane[]; points: Point[]; latest: number; interval: number; sampledBuckets: number; completeBuckets: number;
  current: { at: number; status: string } };
type TimeRange = "live" | "1d" | "3d" | "7d";

const ranges: { label: string; value: TimeRange }[] = [{ label: "实时", value: "live" }, { label: "最近 1 天", value: "1d" },
  { label: "最近 3 天", value: "3d" }, { label: "最近 7 天", value: "7d" }];

const states: Record<string, [string, string]> = {
  paused: ["已暂停", "default"],
  offline: ["入口离线", "default"],
  revoked: ["需要重新接入", "warning"],
  failed: ["配置应用失败", "error"],
  syncing: ["等待同步", "processing"],
  inactive: ["规则未下发", "warning"],
  upgrade: ["节点需要更新", "warning"],
  busy: ["节点繁忙", "warning"],
  delivery_timeout: ["节点未接收探测", "warning"],
  timeout: ["节点回报超时", "error"],
  running: ["规则已加载", "success"],
  connected: ["目标可达", "success"],
  unreachable: ["连接失败", "error"],
  unavailable: ["暂无可用路径", "warning"],
};

const phaseLabels: Record<string, string> = {
  handshake: "传输握手", relay_connect: "连接中继", tcp_connect: "TCPing", target_connect: "打开目标连接", udp_echo: "UDP Echo", target_policy: "目标地址受限",
  line_rtt: "链路往返", hop_dial: "TCP 建连", exit_dial: "TCP 建连", exit_echo: "UDP 回包", forward_connect: "经中继连接目标",
  direct_policy: "等待确认直连，探测已跳过",
  route_unavailable: "线路暂不可用", exit_connect: "连接出口",
};

const laneKey = (link: LaneChoice) => [link.network, link.lane].join("-");
const laneLabel = (link: LaneChoice) => link.network.toUpperCase() + (link.lane === "backup" ? " · 备用" : " · 主链路");
const segmentKey = (step: Segment) => [step.index, step.groupId, step.transport, step.target].join("-");
const clock = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit" });
const calendar = new Intl.DateTimeFormat("zh-CN", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" });
const timestamp = (at: number) => calendar.format(at * 1000);
const loss = (stats: Stats) => stats.attempts ? (stats.failed / stats.attempts * 100).toFixed(1).replace(/\.0$/, "") + "%" : "—";
const totalLatency = (stats: Stats) => stats.totalMs + (stats.subMsUs ?? 0) / 1000;
const average = (stats: Stats) => stats.attempts > stats.failed ? probeLatency(totalLatency(stats) / (stats.attempts - stats.failed)) : "—";
const periodLabels: Record<string, string> = {
  pending: "等待采样",
  awaiting: "等待回报",
  sampled: "已收到样本",
  unmeasured: "已回报，无测量结果",
  offline: "入口离线",
  no_entry: "暂无入口设备",
  timeout: "等待入口回报超时",
  unclaimed: "未确认任务送达",
  backlog: "探测任务排队超时",
  busy: "入口繁忙",
  not_ready: "入口配置尚未就绪",
  upgrade: "入口版本不支持定时采样",
  other_cadence: "当时使用另一采样间隔",
  unreported: "没有记录到样本",
  other_entry: "旧样本来自其他入口",
  unknown_entry: "旧样本未记录入口",
  mixed: "采样状态不一致",
  paused: "规则已暂停",
  unsupported: "此规则类型不支持定时采样",
};

function pointLabel(point: Point) {
  const coverage = point.expected > 1 ? ` · 样本 ${point.recorded} / ${point.expected}` : "";
  if (point.attempts) return `${point.attempts} 次 · 丢包 ${loss(point)} · ${average(point)}${coverage}`;
  if (point.samples) return "已采样，无测量结果" + coverage;
  if (point.status === "sampled") return "此链路无测量结果" + coverage;
  return (periodLabels[point.status] ?? periodLabels.unreported) + coverage;
}
const transportLabel = (transport?: string) => transport === "dtls" ? "DTLS" : transport === "reverse" ? "反向 TLS" : transport ? relayModeLabel(transport) : "";
const overlayModeLabel: Record<string, string> = { direct: "Tailscale 直连", "peer-relay": "Tailscale Peer Relay", derp: "Tailscale DERP" };
const entryDisplayName = (node: Entry) => nodeDisplayName(node, `入口 ${node.number}`);
const exitLabel = (exit: Exit) => `${exit.name || `出口 #${exit.id}`}${exit.backup ? " · 备用" : ""}`;
const probeValue = (step: Step) => step.status === "ok" ? probeLatency(step.latencyMs, step.latencyUs)
  : step.status === "failed" ? step.timedOut ? "超时" : "失败" : step.status === "skipped" ? "未到达" : "未测量";

function Status({ status }: { status: string }) {
  const [label, color] = states[status] ?? ["等待探测", "default"];
  return <Tag color={color} className="diagnostic-tag">{label}</Tag>;
}

function HistoryChart({ points, range, label }: {
  points: Point[];
  range: TimeRange;
  label: string;
}) {
  const [selection, setSelection] = useState<number>();
  const selectedIndex = points.findIndex(item => item.at === selection);
  const index = selectedIndex >= 0 ? selectedIndex : points.length - 1;
  const point = points[index];
  const maxLatency = Math.max(1, ...points.map(p => totalLatency(p) / Math.max(1, p.attempts - p.failed)));
  const axis = range === "live" ? clock : calendar;
  return (
    <div className="diagnostic-chart" aria-label={label + "时间线"}>
      <div className="diagnostic-chart-head">
        <strong>{label}</strong>
        <div className="diagnostic-point-controls">
          <Button type="text" size="small" icon={<ChevronLeft size={15} />} aria-label="上一时段" disabled={index === 0}
            onClick={() => setSelection(points[index - 1].at)} />
          <span aria-live="polite">{timestamp(point.at)} · {pointLabel(point)}</span>
          <Button type="text" size="small" icon={<ChevronRight size={15} />} aria-label="下一时段" disabled={index === points.length - 1}
            onClick={() => setSelection(points[index + 1].at)} />
        </div>
      </div>
      <div className="diagnostic-bars">
        {points.map(item => {
          const latency = totalLatency(item) / Math.max(1, item.attempts - item.failed);
          const color = !item.attempts ? "empty" : item.failed === item.attempts ? "down" : item.failed > 0 ? "degraded" : "up";
          return (
            <DismissibleTooltip key={item.at} title={timestamp(item.at) + " · " + pointLabel(item)}>
              <button type="button" className="diagnostic-bar" data-state={color} aria-pressed={item.at === point?.at}
                aria-label={timestamp(item.at) + " " + pointLabel(item)}
                onClick={() => setSelection(item.at)}>
                <span style={{ height: (color === "empty" ? 13 : Math.max(25, latency / maxLatency * 92)) + "%" }} />
              </button>
            </DismissibleTooltip>
          );
        })}
      </div>
      <div className="diagnostic-axis">
        <span>{axis.format(points[0].at * 1000)}</span>
        <span>{axis.format(points[Math.floor(points.length / 2)].at * 1000)}</span>
        <span>{axis.format(points[points.length - 1].at * 1000)}</span>
      </div>
      <div className="diagnostic-legend" aria-label="时间线图例">
        <span data-state="up">正常</span><span data-state="degraded">部分失败</span>
        <span data-state="down">失败</span><span data-state="empty">无测量结果</span>
      </div>
    </div>
  );
}

export default function RuleDiagnostics({ rule, entryGroup, describePath, renderPath, onClose, onProbeLatency, showTransport }: {
  rule: Rule;
  entryGroup?: Group;
  showTransport: boolean;
  describePath: (path: number[] | null) => string;
  renderPath: (path: number[] | null) => ReactNode;
  onClose: () => void;
  onProbeLatency: () => void;
}) {
  const [snapshot, setSnapshot] = useState<{ key: string; revision: number; data: Diagnostic }>();
  const [probed, setProbed] = useState<{ number: number; source?: string; exit?: number; revision: number; data: Diagnostic; at: number }>();
  const [historyResponse, setHistoryResponse] = useState<{ key: string; data: History }>();
  const [range, setRange] = useState<TimeRange>("live");
  const [page, setPage] = useState(1);
  const [revision, setRevision] = useState(0);
  const [probeStage, setProbeStage] = useState<ProbeStage>();
  const [historyBusy, setHistoryBusy] = useState(true);
  const [liveError, setLiveError] = useState("");
  const [historyFailure, setHistoryFailure] = useState<{ key: string; message: string }>();
  const [selectedEntry, setSelectedEntry] = useState<string>();
  const [selectedExit, setSelectedExit] = useState<number>();
  const [selectedLane, setSelectedLane] = useState<string>();
  const [selectedSegment, setSelectedSegment] = useState<string>();
  const [attempt, setAttempt] = useState(0);
  const statusKey = `${rule.id}/${rule.entry}/${page}`;
  const status = snapshot?.key === statusKey ? snapshot.data : undefined;
  const selected = status?.nodes.find(node => node.historySource === selectedEntry && selectedEntry !== undefined) ??
    status?.nodes.find(node => node.status === "running") ?? status?.nodes[0];
  const selectedNumber = selected?.number;
  const historySource = selected?.historySource;
  const historyKey = `${rule.id}/${rule.entry}/${range}/${historySource ?? ""}`;
  const history = historyResponse?.key === historyKey ? historyResponse.data : undefined;
  const historyError = historyFailure?.key === historyKey ? historyFailure.message : "";
  const waitingHistory = !!historySource && (historyBusy || !history && !historyError);
  const exit = selected?.exits?.some(item => item.id === selectedExit) ? selectedExit : undefined;
  const currentProbe = probed && probed.number === selectedNumber && probed.source === historySource && probed.exit === exit && probed.revision === snapshot?.revision &&
    probed.data.page === status?.page ? probed : undefined;
  const result = currentProbe?.data ?? status;
  const entry = result?.nodes.find(node => node.number === selectedNumber);
  const checkedAt = currentProbe?.at ?? 0;
  const statusBusy = (!status || snapshot?.revision !== revision) && !liveError;
  const liveRange = range === "live";
  const busy = liveRange && (statusBusy || !!probeStage);
  const network = rule.effectiveNetwork || rule.protocol;
  const udpEnabled = !!rule.udpProbe && (network === "udp" || network === "both");
  const noProbe = network === "udp" && !udpEnabled;

  useEffect(() => {
    const request = new AbortController();
    setLiveError("");
    api<Diagnostic>(`/rules/${rule.id}/diagnose?status=1&page=${page}`, "POST", undefined, request.signal)
      .then(data => {
        if (!request.signal.aborted) {
          setSnapshot({ key: statusKey, revision, data });
          setSelectedEntry(current => current && data.nodes.some(node => node.historySource === current) ? current
            : (data.nodes.find(node => node.status === "running") ?? data.nodes[0])?.historySource);
        }
      })
      .catch((error: Error) => { if (!request.signal.aborted) setLiveError(error.message); });
    return () => request.abort();
  }, [rule.id, page, revision, statusKey]);

  useEffect(() => {
    if (noProbe || !liveRange || !selectedNumber || selected?.status !== "running" || snapshot?.revision !== revision) {
      setProbeStage(undefined);
      return;
    }
    const request = new AbortController();
    setProbeStage("waiting");
    setLiveError("");
    const params = new URLSearchParams({ detail: "1", page: String(status?.page ?? page), node: String(selectedNumber) });
    if (historySource) params.set("source", historySource);
    if (exit) params.set("exit", String(exit));
    if (historySource) params.set("stream", "1");
    streamDiagnostic(`/rules/${rule.id}/diagnose?${params}`, request.signal, stage => {
      if (!request.signal.aborted) setProbeStage(stage);
    })
      .then(data => {
        if (!request.signal.aborted && data.nodes.some(node => node.number === selectedNumber && node.historySource === historySource)) {
          setProbed({ number: selectedNumber, source: historySource, exit, revision, data, at: Math.floor(Date.now() / 1000) });
        }
      })
      .catch((error: Error) => { if (!request.signal.aborted) setLiveError(error.message); })
      .finally(() => { if (!request.signal.aborted) setProbeStage(undefined); });
    return () => request.abort();
  }, [rule.id, page, revision, status?.page, snapshot, selectedNumber, historySource, selected?.status, liveRange, exit, noProbe]);

  useEffect(() => {
    if (!historySource || noProbe) {
      setHistoryBusy(false);
      return;
    }
    const request = new AbortController();
    const params = new URLSearchParams({ range, source: historySource });
    let timer: number | undefined;
    async function load() {
      let delay = 30_000;
      try {
        const data = await api<History>(`/rules/${rule.id}/diagnose/history?${params}`, "GET", undefined, request.signal);
        if (request.signal.aborted) return;
        setHistoryResponse({ key: historyKey, data });
        setHistoryFailure(undefined);
        if (data.points.at(-1)?.status === "awaiting") {
          delay = 6_000;
        }
      } catch (error) {
        if (!request.signal.aborted) setHistoryFailure({ key: historyKey, message: (error as Error).message });
      } finally {
        if (!request.signal.aborted) {
          setHistoryBusy(false);
          if (range === "live") timer = window.setTimeout(load, delay);
        }
      }
    }
    setHistoryBusy(true);
    setHistoryFailure(undefined);
    void load();
    return () => {
      request.abort();
      window.clearTimeout(timer);
    };
  }, [rule.id, range, historySource, historyKey, liveRange ? checkedAt : 0, noProbe]);

  const managedLine = entryGroup?.kind === "overlay";
  const liveLinks = (entry?.links ?? []).filter(link => {
    return (link.network !== "udp" || udpEnabled && link.measuresTarget) && (!exit || !!link.traces?.length);
  });
  const lanes = new Map<string, LaneChoice>();
  const historyLanes = new Map<string, Lane>();
  for (const link of history?.lanes ?? []) {
    if (link.measurement === "legacy" || link.network === "udp" && !udpEnabled) continue;
    const key = laneKey(link);
    const previous = historyLanes.get(key);
    if (!previous || !previous.measurement && link.measurement || previous.measurement && link.measurement && link.attempts > previous.attempts) {
      historyLanes.set(key, link);
    }
  }
  for (const link of [...liveLinks, ...historyLanes.values()]) lanes.set(laneKey(link), link);
  const activeLane = selectedLane && lanes.has(selectedLane) ? selectedLane
    : liveLinks.length && liveRange ? laneKey(liveLinks[0]) : lanes.keys().next().value;
  const live = liveLinks.find(link => laneKey(link) === activeLane);
  const summary = activeLane ? historyLanes.get(activeLane) : undefined;
  const segment = summary?.segments?.find(item => segmentKey(item) === selectedSegment);
  const traces = live?.traces ?? [];
  const trace = traces[attempt] ?? traces[0];
  const stats = segment ?? summary;
  const points = segment?.points ?? summary?.points ?? history?.points;
  const entryName = result?.entry || entryGroup?.name;
  const showPathDetails = showTransport || !managedLine;
  const probeNetwork = noProbe ? "" : network === "both" ? udpEnabled ? "TCP + UDP" : "TCP" : network.toUpperCase();
  const header = [rule.tlsSharedPort || rule.port, probeNetwork].filter(Boolean).join(" · ");
  const nameFor = (step: { groupId?: number }, index: number, target: boolean) => target ? "目标地址"
    : !showPathDetails ? "出口" : step.groupId ? describePath([step.groupId]) : "第 " + (index + 1) + " 跳";
  const activeChoice = activeLane ? lanes.get(activeLane) : undefined;
  const backup = activeChoice?.lane === "backup";
  const isUDP = activeChoice?.network === "udp";
  const totalLabel = isUDP ? "全程回包耗时" : "全程建连耗时";
  const timingNote = isUDP ? "全程耗时从入口发起探测计时，包含传输握手、转发和目标回包。"
    : "全程耗时从入口发起连接计时，包含中继建连、传输握手和连接目标。各段独立测量。";
  const historyLabel = ["line", "split", "chain"].includes(summary?.measurement ?? "") ? totalLabel : "端到端";
  const segmentName = (item: Segment) => summary?.measurement === "line"
    ? item.target ? "出口到目标" : "端内延迟"
    : summary?.measurement === "split" ? item.target ? "出口到目标" : "入口到出口"
    : summary?.measurement === "chain" ? item.target ? "出口到目标" : `第 ${item.index + 1} 跳 · ${nameFor(item, item.index, false)}`
    : nameFor(item, item.index, item.target);
  const currentPath = backup ? result?.backupPath : result?.primaryPath;
  const configuredPath = backup ? rule.backupPath : rule.path;
  const path = managedLine ? entryName : !backup && activeChoice?.network === "tcp" && rule.protocol.startsWith("haproxy-")
    ? "HAProxy 直连" : renderPath(configuredPath?.length ? configuredPath : currentPath ?? null);
  const lastStep = trace?.total ?? trace?.steps.at(-1);
  const checkedRoute = backup ? entry?.backup : entry?.primary;
  const failedStep = lastStep?.status === "failed" || trace?.steps.some(step => step.status === "failed");
  const timedOut = trace?.steps.at(-1)?.timedOut ? "目标探测超时"
    : lastStep?.timedOut || trace?.steps.some(step => step.timedOut) ? "链路探测超时" : "";
  const routeStatus = !trace ? states[checkedRoute?.status ?? entry?.status ?? ""]?.[0] :
    failedStep ? timedOut || "链路未接通" : lastStep?.status === "unknown" ? "目标未测量" : lastStep?.status === "ok" ? "链路已接通"
      : trace.steps[0]?.phase === "direct_policy" || trace.steps[0]?.phase === "route_unavailable" ? "线路暂不可用" : "暂无探测结果";
  const actualExit = trace?.exit && selected?.exits?.find(item => item.id === trace.exit);
  const pathGroups = configuredPath?.length ? configuredPath : currentPath;
  const lastGroup = pathGroups?.at(-1);
  const routed = !!trace && trace.steps.length > 1;
  const exitName = routed ? trace.exitName || (actualExit ? actualExit.name : "") ||
    (managedLine ? "出口" : lastGroup ? describePath([lastGroup]) : nameFor(trace.steps.at(-2)!, trace.steps.length - 2, false)) : "";
  const split = trace?.total && trace.steps.length === 2;
  const lineMetrics = split && trace?.total ? [
    { label: managedLine ? "端内延迟" : "入口到出口",
      description: ["链路往返", showPathDetails && (overlayModeLabel[trace.steps[0].overlayMode ?? ""] || transportLabel(trace.steps[0].transport))].filter(Boolean).join(" · "), step: trace.steps[0] },
    { label: "出口到目标", description: isUDP ? "UDP 回包" : "TCP 建连", step: trace.steps[1] },
    { label: totalLabel, description: "实际连接计时", step: trace.total },
  ] : [];

  return (
    <Modal open title={<span className="diagnostic-title"><span className="dialog-title-icon"><Activity size={19} aria-hidden="true" /></span>规则诊断</span>} width={840}
      className="rule-diagnostics" onCancel={onClose}
      footer={<><Button onClick={onClose}>关闭</Button>
        <Button icon={<Radar size={15} aria-hidden="true" />} disabled={noProbe} onClick={onProbeLatency}>延迟探测</Button></>}>
      <div className="diagnostic-heading">
        <div><h2>{rule.name}</h2><p className="rule-group-label">
          {entryName && <span className="rule-group-label">{entryName}<TrafficRatio ratio={entryGroup?.ratio} /></span>}
          <span>{header}</span>
        </p></div>
        <Button type="primary" icon={<RefreshCw size={15} />} loading={busy} disabled={noProbe} onClick={() => {
          setRange("live");
          setAttempt(0);
          setRevision(value => value + 1);
        }}><span aria-live="polite">{busy ? "探测中" : "立即探测"}</span></Button>
      </div>

      {!noProbe && <div className="diagnostic-toolbar">
        <Segmented<TimeRange> aria-label="诊断时间范围" options={ranges} value={range} onChange={setRange} />
        <div className="diagnostic-sampling">
          {!!history?.interval && <span><Clock3 size={14} aria-hidden="true" />{history.interval / 60} 分钟采样间隔</span>}
          {history?.latest ? <span>上次收到样本 {timestamp(history.latest)}</span> : null}
        </div>
      </div>}

      {liveError && range === "live" && <Alert type="error" showIcon message={liveError} />}
      {historyError && <Alert type="warning" showIcon message={historyError} />}

        <section className="diagnostic-section diagnostic-live" aria-label="入口设备">
          <div className="diagnostic-section-head">
            <h3><RadioTower size={17} />{liveRange ? "入口与链路" : "入口"}</h3>
            {statusBusy || busy ? <span className="diagnostic-progress" role="status"><Spin size="small" />{statusBusy ? "读取入口状态" : probeStage === "probing" ? "正在探测" : "等待节点接收"}</span>
              : liveRange && checkedAt > 0 && <time className="muted" dateTime={new Date(checkedAt * 1000).toISOString()}>最近探测 {clock.format(checkedAt * 1000)}</time>}
          </div>
          {!!result?.nodes.length && <div className="diagnostic-entry-list" role="group" aria-label="入口设备">
            {result.nodes.map(node => {
              const identity = <><span className="diagnostic-node-name"><NodeFlag node={node} />{entryDisplayName(node)}</span><Status status={node.status} /></>;
              return result.nodes.length === 1 ? <div key={node.number} className="diagnostic-entry-choice">{identity}</div> :
                <button key={node.number} type="button" className="diagnostic-entry-choice"
                  aria-pressed={entry?.number === node.number} onClick={() => {
                    setSelectedEntry(node.historySource);
                    setSelectedExit(undefined);
                    setSelectedLane(undefined);
                    setSelectedSegment(undefined);
                    setAttempt(0);
                  }}>
                  {identity}<ChevronRight size={14} aria-hidden="true" />
                </button>;
            })}
          </div>}
          {result && result.total > result.pageSize && <div className="diagnostic-entry">
            <Pagination simple size="small" current={result.page} pageSize={result.pageSize}
              total={result.total} onChange={value => { setPage(value); setSelectedEntry(undefined); setSelectedExit(undefined); setSelectedLane(undefined); setSelectedSegment(undefined); setAttempt(0); }} disabled={busy} />
          </div>}
          {liveRange && showTransport && !!selected?.exits?.length && <div className="diagnostic-exit-select">
            <Select<number> aria-label="选择探测出口" size="small" allowClear showSearch optionFilterProp="label"
              placeholder="自动选择出口" value={exit} disabled={busy}
              options={selected.exits.map(item => ({ value: item.id, label: exitLabel(item) }))} onChange={value => {
                setSelectedExit(value);
                setSelectedLane(undefined);
                setSelectedSegment(undefined);
                setAttempt(0);
              }} />
          </div>}
          {liveRange && entry && <dl className="diagnostic-link-summary">
            <div><dt>节点心跳</dt><dd><span className={entry.online ? "diagnostic-dot online" : "diagnostic-dot"} />{entry.online ? "在线" : "离线"}</dd></div>
            {trace || checkedRoute || !busy && entry.status !== "running" ? <div><dt>{live?.lane === "backup" ? "备用链路" : "链路探测"}</dt><dd>{busy ? "探测中" : routeStatus}</dd></div> : null}
          </dl>}
          {liveRange && !!result?.backupPath?.length && entry?.status === "running" && <div className="diagnostic-recent-routes">
            <span>最近实际转发</span>
            {entry.recentRoutes?.some(route => route.network !== "udp" || udpEnabled) ? entry.recentRoutes.filter(route => route.network !== "udp" || udpEnabled).map(route => <Tag key={route.network}>
              {route.network.toUpperCase()} · {route.backup ? "备用链路" : "主链路"} · {timestamp(route.at)}
            </Tag>) : <span className="muted">暂无连接记录</span>}
          </div>}
          {liveRange && entry?.applyError && <Alert type="error" showIcon message={entry.applyError} />}
          {result && !entry && <p className="diagnostic-empty">入口组尚未接入设备</p>}
          {liveRange && entry?.status === "running" && !busy && !entry.links?.length && <p className="diagnostic-empty">
            {noProbe ? "当前规则未启用可用的探测方式。" : entry.primary ? <><Status status={entry.primary.status} />{probeLatency(entry.primary.latencyMs)}</>
              : !rule.enabled ? "启用规则后可探测链路。" : rule.tlsShared ? "共享 TLS 的目标链路在各 SNI 子规则中查看。" : "等待入口发回逐跳探测结果。"}
          </p>}
        </section>

      {lanes.size > 1 && <div className="diagnostic-lanes">
        {Array.from(lanes, ([key, lane]) => (
          <Button key={key} type={key === activeLane ? "primary" : "default"} size="small" aria-pressed={key === activeLane}
            onClick={() => { setSelectedLane(key); setSelectedSegment(undefined); setAttempt(0); }}>
            {laneLabel(lane)}
          </Button>
        ))}
      </div>}

      {range === "live" && live && (
        <section className="diagnostic-section" aria-label={split ? "分段探测" : "逐跳探测"}>
          <div className="diagnostic-section-head">
            <h3><Route size={17} />{split ? "分段探测" : "逐跳探测"}</h3><span className="muted">{path}</span>
          </div>
          {traces.length > 1 && <div className="diagnostic-attempts">
            {traces.map((sample, index) => (
              <Button key={index} size="small" type={(traces[attempt] ?? traces[0]) === sample ? "primary" : "text"}
                onClick={() => setAttempt(index)}>第 {index + 1} 次</Button>
            ))}
          </div>}
          {trace && entry && <dl className="diagnostic-route-identity">
            <div><dt>入口</dt><dd className="diagnostic-node-name"><NodeFlag node={entry} />{entryDisplayName(entry)}</dd></div>
            {exitName && <div><dt>出口</dt><dd>{exitName}</dd></div>}
            {trace.target && <div><dt>目标</dt><dd className="mono">{trace.target}</dd></div>}
          </dl>}
          {split ? <>
            <div className="diagnostic-metrics diagnostic-line-metrics">
              {lineMetrics.map(({ label, description, step }) => (
                <div key={label} data-state={step.status}>
                  <span>{label}</span><strong>{probeValue(step)}</strong><small>{description}</small>
                </div>
              ))}
            </div>
            <p className="diagnostic-caption">{timingNote}</p>
          </> : trace && entry ? <><ol className="diagnostic-steps">
            <li data-state="ok">
              <span className="diagnostic-step-icon"><Server size={16} /></span>
              <div><strong className="diagnostic-node-name"><NodeFlag node={entry} />{entryDisplayName(entry)}</strong><small>探测起点</small></div>
            </li>
            {trace.steps.map((step, index) => {
              const target = index === trace.steps.length - 1;
              const destination = target && trace.target ? trace.target : nameFor(step, index, target);
              const source = index > 0 ? nameFor(trace.steps[index - 1], index - 1, false) : entryDisplayName(entry);
              return <li key={index} data-state={step.status}>
                <span className="diagnostic-step-icon">{target ? <Crosshair size={16} /> : <GitBranch size={16} />}</span>
                <div><strong>{trace.total ? `${source} → ${destination}` : destination}</strong>
                  <small>{[showPathDetails && ((step.overlayMode && overlayModeLabel[step.overlayMode]) || transportLabel(step.transport)),
                    phaseLabels[!showPathDetails && step.phase === "direct_policy" ? "route_unavailable" : step.phase ?? ""]].filter(Boolean).join(" · ") ||
                    (step.status === "unknown" ? "未取得独立测量" : "等待上游链路")}</small></div>
                <span className="diagnostic-step-result">
                  {probeValue(step)}
                </span>
              </li>;
            })}
          </ol>{trace.total && <div className="diagnostic-total">
            <div className="diagnostic-section-head"><span>{totalLabel}</span><strong>{probeValue(trace.total)}</strong></div>
            <p className="diagnostic-caption">{timingNote}</p>
          </div>}
          </> : <p className="diagnostic-empty">当前没有可探测的出站路径。</p>}
        </section>
      )}

      {!noProbe && <section className="diagnostic-section diagnostic-history" aria-label="历史时间线">
        <div className="diagnostic-section-head">
          <h3><Activity size={17} />{range === "live" ? "最近 1 小时" : "历史时间线"}</h3>
          <div className="diagnostic-history-scope">
            {selected && <span>{entryDisplayName(selected)}</span>}
            {waitingHistory ? <Spin size="small" /> : history &&
              <span>{history.sampledBuckets} / {history.completeBuckets} 个时段已采样</span>}
          </div>
        </div>
        {liveRange && history?.current && <div className="diagnostic-current">
          <Clock3 size={14} aria-hidden="true" />
          <span>当前时段 {clock.format(history.current.at * 1000)}–{clock.format((history.current.at + history.interval) * 1000)}</span>
          <Tag color={history.current.status === "sampled" ? "success" : "default"} className="diagnostic-tag">{periodLabels[history.current.status]}</Tag>
        </div>}
        {history && !!points?.length ? <>
          {stats && <div className="diagnostic-metrics">
            <div><span>探测丢包率</span><strong>{loss(stats)}</strong></div>
            <div><span>{segment ? "历史单跳均值" : "历史全链路均值"}</span><strong>{average(stats)}</strong></div>
            <div><span>失败 / 探测</span><strong>{stats.failed} / {stats.attempts}</strong></div>
          </div>}
          <HistoryChart key={historyKey + activeLane + selectedSegment} points={points} range={range}
            label={segment ? segmentName(segment) : historyLabel} />
          {!!summary?.segments?.length && <div className="diagnostic-segments">
            <button type="button" className="diagnostic-segment" aria-pressed={!segment} onClick={() => setSelectedSegment(undefined)}>
              <span>{historyLabel}</span><strong>{loss(summary)}</strong><span>{average(summary)}</span><ChevronRight size={14} />
            </button>
            {summary.segments.map(item => (
              <button type="button" key={segmentKey(item)} className="diagnostic-segment" aria-pressed={segment === item}
                onClick={() => setSelectedSegment(segmentKey(item))}>
                <span>{segmentName(item)}{showPathDetails && item.transport && <small>{transportLabel(item.transport)}</small>}</span>
                <strong>{loss(item)}</strong><span>{average(item)}</span><ChevronRight size={14} />
              </button>
            ))}
          </div>}
          {!stats && !waitingHistory && <p className="diagnostic-empty">该入口在这个时间范围暂无探测样本。</p>}
        </> : !historyError && <p className="diagnostic-empty">{waitingHistory ? "正在读取样本" : "这个时间范围暂无探测样本。"}</p>}
        <p className="diagnostic-caption">样本保留 7 天。丢包率按有测量结果的探测统计。{(status?.total ?? 0) > 1 && "每台入口按同一间隔独立采样。"}
          {(selected?.exits?.length ?? 0) > 1 && "历史按入口统计，包含该入口采样时使用的各个出口。"}</p>
      </section>}
    </Modal>
  );
}
