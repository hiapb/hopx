import { useEffect, useState } from "react";
import { Alert, Button, Modal, Spin } from "antd";
import { Activity, RefreshCw } from "lucide-react";
import type { Rule } from "./api";
import { diagnosticEvents } from "./diagnostic-events";
import { NodeFlag, nodeDisplayName } from "./node-location";

type Measurement = {
  network: "tcp" | "udp";
  lane: "primary" | "backup";
  target: number;
  path?: number;
  exitName?: string;
  status: string;
  latencyMs: number;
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

function NodeLatency({ node, targets }: { node: OverviewNode; targets: string[] }) {
  const [expanded, setExpanded] = useState(false);
  const measurements = node.measurements ?? [];
  const multiple = measurements.length > 1 || targets.length > 1 || !!node.omitted;
  const ordered = multiple ? [...measurements].sort((a, b) =>
    Number(b.status !== "ok") - Number(a.status !== "ok") || a.target - b.target) : measurements;
  const showCount = 6;
  return <div className="probe-overview-values">
    {node.status === "pending" && <span className="diagnostic-progress"><Spin size="small" />探测中</span>}
    {!!ordered.length && <ul className="probe-overview-measurements">
      {(expanded ? ordered : ordered.slice(0, showCount)).map(item => {
        const showName = multiple || item.lane === "backup" || Boolean(item.exitName);
        const path = item.exitName || (item.path ? `路径 ${item.path}` : "");
        const label = [item.network.toUpperCase(), item.lane === "backup" ? "备用" : "主链路", path,
          targets.length > 1 ? targets[item.target] : ""].filter(Boolean).join(" · ");
        return <li key={`${item.network}/${item.lane}/${item.target}/${item.path ?? 0}`}>
          {showName && <span className="probe-overview-path">{label}</span>}
          <span className="probe-overview-reading" data-tone={measurementTone(item.status)}>
            {item.status === "ok" ? (item.latencyMs ? `${item.latencyMs} ms` : "< 1 ms") : statusLabel[item.status] || "未测量"}
          </span>
        </li>;
      })}
    </ul>}
    {ordered.length > showCount && <button type="button" className="button-link probe-overview-expand" aria-expanded={expanded}
      onClick={() => setExpanded(value => !value)}>{expanded ? "收起" : `展开全部 ${ordered.length} 项`}</button>}
    {node.status === "partial_legacy" ? <small>节点版本较旧，结果覆盖不完整</small>
      : node.status === "measured" && !ordered.length ? <small>没有收到有效测量值</small>
        : node.status !== "measured" && node.status !== "pending" &&
          <span className="probe-overview-reading" data-tone={measurementTone(node.status)}>
            {node.status === "failed" ? "配置应用失败" : node.status === "timeout" ? "节点回报超时" : statusLabel[node.status] || "未测量"}
          </span>}
    {!!node.omitted && <small>另有 {node.omitted} 项未测量</small>}
  </div>;
}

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
  return <Modal open centered width={660} className="rule-probe-overview" onCancel={onClose}
    title={<span className="diagnostic-title"><span className="dialog-title-icon"><Activity size={18} aria-hidden="true" /></span>探测全部</span>}
    footer={<>
      <Button onClick={onClose}>关闭</Button>
      <Button type="primary" icon={<RefreshCw size={14} />} onClick={() => setAttempt(value => value + 1)} disabled={loading}>重新探测</Button>
    </>}>
    <div className="rule-probe-overview-head">
      <strong>{rule.name || `规则 #${rule.id}`}</strong>
      {!!nodes?.length && <span role="status">{done} / {nodes.length} 台已完成</span>}
    </div>
    {error && <Alert type="warning" showIcon message={error} />}
    {!nodes && loading && <div className="rule-probe-overview-empty" role="status"><Spin size="small" />读取入口设备</div>}
    {nodes?.length === 0 && <div className="rule-probe-overview-empty">暂无入口设备</div>}
    {!!nodes?.length && <div className="rule-probe-overview-table">
      <table>
        <thead><tr><th scope="col">入口</th><th scope="col">实时延迟</th></tr></thead>
        <tbody>{nodes.map(node => <tr key={node.number}>
          <th scope="row"><span className="diagnostic-node-name"><NodeFlag node={node} />{nodeDisplayName(node, `入口 ${node.number}`)}</span></th>
          <td><NodeLatency node={node} targets={targets} /></td>
        </tr>)}</tbody>
      </table>
    </div>}
  </Modal>;
}
