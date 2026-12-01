import { memo, useEffect, useState } from "react";
import { Alert, Button, Modal, Spin } from "antd";
import { Crosshair, Radar, RadioTower, RefreshCw } from "lucide-react";
import type { Group, Rule } from "./api";
import { diagnosticEvents } from "./diagnostic-events";
import { NodeFlag, namedNode, nodeDisplayName } from "./node-location";
import { probeLatency } from "./probe-latency";

type Measurement = {
  network: "tcp" | "udp";
  lane: "primary" | "backup";
  target: number;
  path?: number;
  exitName?: string;
  status: string;
  latencyMs: number;
  latencyUs?: number;
};

type OverviewNode = {
  number: number;
  name: string;
  region?: string;
  countryCode?: string;
  status: string;
  measurements?: Measurement[];
  omitted?: number;
};

type Event = { nodes?: OverviewNode[]; targets?: string[]; lineName?: string; node?: OverviewNode; done?: boolean };

const statusLabel: Record<string, string> = {
  pending: "探测中",
  offline: "离线",
  failed: "连接失败",
  timeout: "超时",
  busy: "节点繁忙",
  syncing: "等待同步",
  inactive: "规则未下发",
  paused: "规则已暂停",
  revoked: "需要重新接入",
  upgrade: "节点需要更新",
  delivery_timeout: "节点未接收",
  unavailable: "路径不可用",
  unmeasured: "未测量",
  restricted: "目标受限",
  not_run: "未完成",
  unsupported: "共享 TLS 请探测对应子规则",
  no_probe: "当前规则未启用可用的探测方式",
};

const measurementTone = (status: string) => status === "ok" ? "ok"
  : ["timeout", "failed", "unavailable", "restricted"].includes(status) ? "error" : "muted";

function TargetLatency({ measurements, nodeStatus, routeLabel, networkLabel }: {
  measurements: Measurement[]; nodeStatus: string; routeLabel: (item: Measurement) => string; networkLabel: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  if (!measurements.length) {
    return <span className="probe-overview-reading">
      {nodeStatus === "measured" || nodeStatus === "partial_legacy" ? "未测量" : "—"}
    </span>;
  }
  const ordered = [...measurements].sort((a, b) => Number(b.status !== "ok") - Number(a.status !== "ok"));
  const showCount = 4;
  return <div className="probe-overview-values">
    <ul className="probe-overview-measurements">
      {(expanded ? ordered : ordered.slice(0, showCount)).map(item => {
        return <li key={`${item.network}/${item.lane}/${item.path ?? 0}`}>
          <span className="probe-overview-path">
            {routeLabel(item)}
            {(networkLabel || item.lane === "backup" || !!item.path) && <small>
              {[networkLabel && item.network.toUpperCase(), item.lane === "backup" && "备用", item.path && `路径 ${item.path}`]
                .filter(Boolean).join(" · ")}
            </small>}
          </span>
          <span className="probe-overview-reading" data-tone={measurementTone(item.status)}>
            {item.status === "ok" ? probeLatency(item.latencyMs, item.latencyUs ?? item.latencyMs * 1000) : statusLabel[item.status] || "未测量"}
          </span>
        </li>;
      })}
    </ul>
    {ordered.length > showCount && <button type="button" className="button-link probe-overview-expand" aria-expanded={expanded}
      onClick={() => setExpanded(value => !value)}>{expanded ? "收起线路" : `另有 ${ordered.length - showCount} 条结果`}</button>}
  </div>;
}

type RouteLabels = { primary: string; backup: string; lineName?: string; haProxy: boolean; udp: boolean };

const NodeProbeRows = memo(function NodeProbeRows({ node, targets, labels }: { node: OverviewNode; targets: string[]; labels: RouteLabels }) {
  const byTarget = new Map<number, Measurement[]>();
  for (const measurement of node.measurements ?? []) {
    if (measurement.network === "udp" && !labels.udp) continue;
    const existing = byTarget.get(measurement.target);
    if (labels.lineName && existing?.some(item => item.network === measurement.network && item.lane === measurement.lane)) continue;
    const item = labels.lineName && measurement.path ? { ...measurement, path: undefined } : measurement;
    if (existing) existing.push(item);
    else byTarget.set(measurement.target, [item]);
  }
  const hasResults = node.status === "measured" || node.status === "partial_legacy";
  const addresses = hasResults ? targets : [];
  const status = node.status === "measured" ? ""
    : node.status === "partial_legacy" ? "部分结果"
      : node.status === "failed" ? "配置应用失败"
        : node.status === "timeout" ? "节点回报超时" : statusLabel[node.status] || "未测量";
  const routeLabel = (item: Measurement) => {
    if (labels.lineName) return labels.lineName;
    if (item.network === "tcp" && labels.haProxy && item.lane === "primary") return "直出";
    const exit = namedNode(item.exitName);
    const path = item.lane === "backup" ? labels.backup : labels.primary;
    return exit && exit !== path ? `${path} · ${exit}` : path;
  };
  return <section className="probe-overview-node">
    <header className="probe-overview-entry">
      <span className="probe-overview-entry-name"><RadioTower size={15} aria-hidden="true" />
        <span className="probe-overview-entry-label">入口</span><NodeFlag node={node} />{nodeDisplayName(node, `入口 ${node.number}`)}</span>
      <div className="probe-overview-entry-status">
        {status && <span data-tone={measurementTone(node.status)}>{status}</span>}
        {!!node.omitted && <span>{node.omitted} 项未测量</span>}
      </div>
    </header>
    {!!addresses.length && <ul className="probe-overview-targets">
      {addresses.map((address, index) => <li key={index}>
        <div className="probe-overview-target"><Crosshair size={14} aria-hidden="true" />
          <code className="probe-overview-address">{address}</code></div>
        <TargetLatency measurements={byTarget.get(index) ?? []} nodeStatus={node.status} routeLabel={routeLabel} networkLabel={labels.udp} />
      </li>)}
    </ul>}
  </section>;
});

export default function RuleProbeOverview({ rule, entryGroup, describePath, onClose }: {
  rule: Rule; entryGroup?: Group; describePath: (path: number[] | null) => string; onClose: () => void;
}) {
  const [attempt, setAttempt] = useState(0);
  const [nodes, setNodes] = useState<OverviewNode[]>();
  const [targets, setTargets] = useState<string[]>([]);
  const [lineName, setLineName] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const network = rule.effectiveNetwork || rule.protocol;
  const noProbe = network === "udp" && !rule.udpProbe;

  useEffect(() => {
    if (noProbe) {
      setLoading(false);
      return;
    }
    const request = new AbortController();
    setLoading(true);
    setNodes(undefined);
    setError("");
    async function run() {
      try {
        for await (const event of diagnosticEvents<Event>(`/rules/${rule.id}/diagnose?all=1`, request.signal)) {
          if (request.signal.aborted) return;
          if (event.nodes) {
            setNodes(event.nodes);
            setTargets(event.targets ?? []);
            setLineName(event.lineName);
          }
          if (event.node) {
            const update = event.node;
            setNodes(current => current?.map(node => node.number === update.number ? update : node));
          }
          if (event.done) return;
        }
        throw new Error("探测连接已中断");
      } catch (cause) {
        if (!request.signal.aborted) setError((cause as Error).message);
      } finally {
        if (!request.signal.aborted) {
          setLoading(false);
          setNodes(current => current?.map(node => node.status === "pending" ? { ...node, status: "not_run" } : node));
        }
      }
    }
    void run();
    return () => request.abort();
  }, [rule.id, attempt, noProbe]);

  const done = nodes?.filter(node => node.status !== "pending").length ?? 0;
  const labels = {
    primary: describePath(rule.path),
    backup: describePath(rule.backupPath ?? null),
    lineName: lineName || (entryGroup?.kind === "overlay" ? entryGroup.name : undefined),
    haProxy: rule.protocol.startsWith("haproxy-"),
    udp: !!rule.udpProbe && (network === "udp" || network === "both" || network === "inherit"),
  };
  return <Modal open centered width={760} className="rule-probe-overview" onCancel={onClose}
    title={<span className="diagnostic-title"><span className="dialog-title-icon"><Radar size={18} aria-hidden="true" /></span>延迟探测</span>}
    footer={<>
      <Button onClick={onClose}>关闭</Button>
      <Button type="primary" icon={<RefreshCw size={14} />} onClick={() => setAttempt(value => value + 1)} disabled={loading || noProbe}>重新探测</Button>
    </>}>
    <div className="rule-probe-overview-head">
      <strong>{rule.name || (rule.displayId ? `规则 #${rule.displayId}` : "未命名规则")}</strong>
      {!!nodes?.length && <span role="status">{loading
        ? `${done} / ${nodes.length} 台已完成`
        : [`${nodes.length} 台入口`, targets.length && `${targets.length} 个目标`].filter(Boolean).join(" · ")}</span>}
    </div>
    {error && <Alert type="warning" showIcon message={error} />}
    {noProbe && <div className="rule-probe-overview-empty">当前规则未启用可用的探测方式。</div>}
    {!noProbe && !nodes && loading && <div className="rule-probe-overview-empty" role="status"><Spin size="small" />读取入口设备</div>}
    {nodes?.length === 0 && <div className="rule-probe-overview-empty">暂无入口设备</div>}
    {!!nodes?.length && <>
      <div className="probe-overview-columns" aria-hidden="true">
        <span>目标地址和端口</span><span>{labels.lineName ? "线路" : "出口线路"}</span><span>全程延迟</span>
      </div>
      <div className="probe-overview-list">
        {nodes.map(node => <NodeProbeRows key={node.number} node={node} targets={targets} labels={labels} />)}
      </div>
    </>}
  </Modal>;
}
