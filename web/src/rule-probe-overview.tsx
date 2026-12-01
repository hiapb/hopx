import { memo, useEffect, useState } from "react";
import { Alert, Button, Modal, Spin } from "antd";
import { Radar, RefreshCw } from "lucide-react";
import type { Rule } from "./api";
import { diagnosticEvents } from "./diagnostic-events";
import { NodeFlag, nodeDisplayName } from "./node-location";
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

type Event = { nodes?: OverviewNode[]; targets?: string[]; node?: OverviewNode; done?: boolean };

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
};

const measurementTone = (status: string) => status === "ok" ? "ok"
  : ["timeout", "failed", "unavailable", "restricted"].includes(status) ? "error" : "muted";

function TargetLatency({ measurements, nodeStatus }: { measurements: Measurement[]; nodeStatus: string }) {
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
        const path = item.exitName || (item.path ? `路径 ${item.path}` : "");
        const showRoute = measurements.length > 1 || item.lane === "backup" || Boolean(path);
        const label = [item.network.toUpperCase(), item.lane === "backup" ? "备用" : "主链路", path].filter(Boolean).join(" · ");
        return <li key={`${item.network}/${item.lane}/${item.path ?? 0}`}>
          {showRoute && <span className="probe-overview-path">{label}</span>}
          <span className="probe-overview-reading" data-tone={measurementTone(item.status)}>
            {item.status === "ok" ? probeLatency(item.latencyMs, item.latencyUs) : statusLabel[item.status] || "未测量"}
          </span>
        </li>;
      })}
    </ul>
    {ordered.length > showCount && <button type="button" className="button-link probe-overview-expand" aria-expanded={expanded}
      onClick={() => setExpanded(value => !value)}>{expanded ? "收起线路" : `另有 ${ordered.length - showCount} 条结果`}</button>}
  </div>;
}

const NodeProbeRows = memo(function NodeProbeRows({ node, targets }: { node: OverviewNode; targets: string[] }) {
  const byTarget = new Map<number, Measurement[]>();
  for (const measurement of node.measurements ?? []) {
    const existing = byTarget.get(measurement.target);
    if (existing) existing.push(measurement);
    else byTarget.set(measurement.target, [measurement]);
  }
  const hasResults = node.status === "measured" || node.status === "partial_legacy";
  const addresses = hasResults || targets.length <= 1 ? targets : [];
  const status = node.status === "measured" ? ""
    : node.status === "partial_legacy" ? "旧节点，部分结果"
      : node.status === "failed" ? "配置应用失败"
        : node.status === "timeout" ? "节点回报超时" : statusLabel[node.status] || "未测量";
  return <tbody>
    {(addresses.length ? addresses : [null]).map((address, index) => <tr key={index}>
      {index === 0 && <th scope="rowgroup" rowSpan={Math.max(1, addresses.length)} className="probe-overview-entry">
        <span className="probe-overview-entry-name"><NodeFlag node={node} />{nodeDisplayName(node, `入口 ${node.number}`)}</span>
        {status && <small data-tone={measurementTone(node.status)}>{status}</small>}
        {!!node.omitted && <small>{node.omitted} 项未测量</small>}
      </th>}
      <td>{address ? <code className="probe-overview-address">{address}</code>
        : <span className="muted">{targets.length ? `${targets.length} 个目标` : "—"}</span>}</td>
      <td><TargetLatency measurements={byTarget.get(index) ?? []} nodeStatus={node.status} /></td>
    </tr>)}
  </tbody>;
});

export default function RuleProbeOverview({ rule, onClose }: { rule: Rule; onClose: () => void }) {
  const [attempt, setAttempt] = useState(0);
  const [nodes, setNodes] = useState<OverviewNode[]>();
  const [targets, setTargets] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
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
  }, [rule.id, attempt]);

  const done = nodes?.filter(node => node.status !== "pending").length ?? 0;
  return <Modal open centered width={720} className="rule-probe-overview" onCancel={onClose}
    title={<span className="diagnostic-title"><span className="dialog-title-icon"><Radar size={18} aria-hidden="true" /></span>延迟探测</span>}
    footer={<>
      <Button onClick={onClose}>关闭</Button>
      <Button type="primary" icon={<RefreshCw size={14} />} onClick={() => setAttempt(value => value + 1)} disabled={loading}>重新探测</Button>
    </>}>
    <div className="rule-probe-overview-head">
      <strong>{rule.name || `规则 #${rule.id}`}</strong>
      {!!nodes?.length && <span role="status">{loading
        ? `${done} / ${nodes.length} 台已完成`
        : [`${nodes.length} 台入口`, targets.length && `${targets.length} 个目标`].filter(Boolean).join(" · ")}</span>}
    </div>
    {error && <Alert type="warning" showIcon message={error} />}
    {!nodes && loading && <div className="rule-probe-overview-empty" role="status"><Spin size="small" />读取入口设备</div>}
    {nodes?.length === 0 && <div className="rule-probe-overview-empty">暂无入口设备</div>}
    {!!nodes?.length && <div className="rule-probe-overview-table">
      <table>
        <thead><tr><th scope="col">入口</th><th scope="col">目标地址和端口</th><th scope="col">延迟</th></tr></thead>
        {nodes.map(node => <NodeProbeRows key={node.number} node={node} targets={targets} />)}
      </table>
    </div>}
  </Modal>;
}
