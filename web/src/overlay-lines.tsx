import { useState } from "react";
import { Alert, App, Button, Checkbox, Empty, Form, Input, InputNumber, Modal, Popover, Select, Space, Switch, Tag, Tooltip } from "antd";
import { Activity, ArrowRight, Cable, GitBranch, Network, Plus, Server } from "lucide-react";
import { api, useData } from "./api";
import { useConfirmAction } from "./confirm-action";
import MultiSelect from "./multi-select";
import RefreshButton from "./refresh-button";
import TrafficRatio from "./traffic-ratio";

type Device = { id: number; name: string; online: boolean; address?: string; tailnet?: string; exitReady: boolean; error?: string; peers?: Record<string, string> };
type Member = { device: number; role: "entry" | "primary" | "backup"; weight: number };
type Line = { id: number; name: string; ratio: number; enabled: boolean; strategy: "fixed" | "failover" | "weighted";
  directOnly: boolean; userGroups: number[]; connectHost?: string; members: Member[]; rules: number };
type LineFields = Omit<Line, "id" | "members" | "rules"> & { entries: number[]; exits: number[]; backups: number[]; weights?: Record<number, number> };

const strategies = [
  { value: "fixed", label: "固定出口" },
  { value: "failover", label: "主备切换" },
  { value: "weighted", label: "按权重分流" },
];

const pathLabels: Record<string, string> = { direct: "直连", "peer-relay": "Peer Relay", derp: "DERP" };

export default function OverlayLines() {
  const catalog = useData<{ lines: Line[]; devices: Device[] }>("/admin/overlay-lines", { lines: [], devices: [] });
  const groups = useData<{ id: number; name: string }[]>("/admin/user-groups", []);
  const [editor, setEditor] = useState<Line | null>();
  const [pending, setPending] = useState(false);
  const [linkEntries, setLinkEntries] = useState<Record<number, number>>({});
  const [error, setError] = useState("");
  const [form] = Form.useForm<LineFields>();
  const strategy = Form.useWatch("strategy", form);
  const entries = Form.useWatch("entries", form) ?? [];
  const exits = Form.useWatch("exits", form) ?? [];
  const backups = Form.useWatch("backups", form) ?? [];
  const { message } = App.useApp();
  const confirm = useConfirmAction();
  const devices = new Map(catalog.value.devices.map(device => [device.id, device]));
  const options = (excluded: number[]) => catalog.value.devices.filter(device => !excluded.includes(device.id))
    .map(device => ({ value: device.id, label: device.name + (device.address ? " · " + device.address : " · 待组网") }));
  const ready = catalog.value.devices.filter(device => device.online && device.address).length;
  const members = (line: Line, role: Member["role"]) => line.members.filter(member => member.role === role);
  const name = (id: number) => devices.get(id)?.name ?? "#" + id;

  function linePaths(line: Line) {
    const exits = line.members.filter(member => member.role !== "entry");
    const entryOptions = members(line, "entry").map(({ device }) => ({ value: device, label: name(device) }));
    const entry = entryOptions.find(option => option.value === linkEntries[line.id])?.value ?? entryOptions[0]?.value;
    return <div className="overlay-paths">
      {entryOptions.length > 1 && <Select aria-label="查看入口链路" showSearch optionFilterProp="label" size="small"
        options={entryOptions} value={entry} onChange={value => setLinkEntries(current => ({ ...current, [line.id]: value }))} />}
      {entry === undefined || !exits.length ? <span className="muted">等待配置入口和出口</span> : exits.map(({ device: exit }) => {
        const from = devices.get(entry);
        const to = devices.get(exit);
        const mode = from?.online && to?.online && to.address ? from.peers?.[to.address] : undefined;
        return <div className="overlay-path" key={entry + "/" + exit}>
          <span>{name(entry)} <ArrowRight size={13} /> {name(exit)}</span>
          <Tag color={mode === "direct" ? "success" : mode ? "processing" : "default"}>
            {mode ? pathLabels[mode] : !from?.online || !to?.online ? "离线" : "待采样"}
          </Tag>
        </div>;
      })}
    </div>;
  }

  function edit(line: Line | null) {
    form.resetFields();
    form.setFieldsValue({
      name: line?.name ?? "", enabled: line?.enabled ?? true, ratio: (line?.ratio ?? 1000) / 1000,
      strategy: line?.strategy ?? "failover", directOnly: line?.directOnly ?? false,
      userGroups: line?.userGroups ?? [], connectHost: line?.connectHost,
      entries: line ? members(line, "entry").map(member => member.device) : [],
      exits: line ? members(line, "primary").map(member => member.device) : [],
      backups: line ? members(line, "backup").map(member => member.device) : [],
      weights: Object.fromEntries((line?.members ?? []).map(member => [member.device, member.weight])),
    });
    setError("");
    setEditor(line);
  }

  async function save(fields: LineFields) {
    setPending(true);
    setError("");
    try {
      const { entries, exits, backups, weights, ...settings } = fields;
      const members: Member[] = [
        ...entries.map(device => ({ device, role: "entry" as const, weight: 1 })),
        ...exits.map(device => ({ device, role: "primary" as const, weight: weights?.[device] ?? 1 })),
        ...(fields.strategy === "fixed" ? [] : backups ?? []).map(device => ({ device, role: "backup" as const, weight: 1 })),
      ];
      await api("/admin/overlay-lines" + (editor ? "/" + editor.id : ""), editor ? "PUT" : "POST",
        { ...settings, ratio: Math.round(fields.ratio * 1000), members });
      setEditor(undefined);
      await catalog.reload();
      message.success("线路已保存");
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setPending(false);
    }
  }

  return <section className="panel-table overlay-page">
    <header className="page-head">
      <div><h1>组网线路</h1><p>Tailscale 已连接 {ready} / {catalog.value.devices.length} 台节点</p></div>
      <Space className="overlay-actions" size={6}>
        <RefreshButton reload={[catalog.reload]} />
        <Button type="primary" icon={<Plus size={15} />} onClick={() => edit(null)}>添加线路</Button>
      </Space>
    </header>
    {(catalog.error || groups.error) && <Alert className="alert-gap" showIcon type="error" message={catalog.error || groups.error} />}
    <div className="overlay-line-grid">
      {catalog.value.lines.map(line => <article key={line.id} className="overlay-line">
        <header>
          <span className="overlay-line-icon"><Network size={19} aria-hidden="true" /></span>
          <div><h2>{line.name}</h2><span className="muted">{strategies.find(item => item.value === line.strategy)?.label} · {line.rules} 条规则</span></div>
          <Tag color={line.enabled ? "success" : "default"}>{line.enabled ? "已启用" : "已暂停"}</Tag>
        </header>
        <dl className="overlay-branches">
          {([["entry", "入口", Cable], ["primary", "主用出口", Server], ["backup", "备用出口", GitBranch]] as const)
            .filter(([role]) => role !== "backup" || members(line, role).length > 0)
            .map(([role, label, Icon]) => <div key={role}>
              <dt><Icon size={14} aria-hidden="true" />{label}</dt>
              <dd>{members(line, role).map(member => {
                const device = devices.get(member.device);
                const ok = device?.online && device.address && (role === "entry" || device.exitReady);
                const status = !device?.online ? "离线" : device.error || (ok ? "已组网" : "等待组网");
                return <Tooltip key={member.device} title={status}>
                  <Tag color={ok ? "processing" : "default"}>
                    {name(member.device)}{role === "primary" && line.strategy === "weighted" ? " · " + member.weight : ""}
                  </Tag>
                </Tooltip>;
              })}</dd>
            </div>)}
        </dl>
        <footer>
          <Space wrap size={6}>
            <TrafficRatio ratio={line.ratio} />
            <span className="muted">{line.directOnly ? "仅直连" : "允许中继"} · {line.userGroups.length ? line.userGroups.length + " 个用户组" : "仅管理员"}</span>
          </Space>
          <Space size={6}>
            <Popover content={() => linePaths(line)} title="组网链路" trigger="click" destroyOnHidden>
              <Button size="small" icon={<Activity size={13} />}>链路</Button>
            </Popover>
            <Button size="small" onClick={() => edit(line)}>编辑</Button>
            <Button size="small" danger disabled={line.rules > 0} onClick={() => confirm({
              title: "删除 " + line.name + "？",
              okButtonProps: { danger: true },
              onOk: async () => {
                try {
                  await api("/admin/overlay-lines/" + line.id, "DELETE");
                  await catalog.reload();
                  return true;
                } catch (error) {
                  message.error((error as Error).message);
                  return false;
                }
              },
            })}>删除</Button>
          </Space>
        </footer>
      </article>)}
    </div>
    {!catalog.busy && !catalog.value.lines.length && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无组网线路" />}
    <Modal title={editor ? "编辑组网线路" : "添加组网线路"} open={editor !== undefined} forceRender centered width={600}
      confirmLoading={pending} okText="保存" onOk={() => form.submit()} onCancel={() => { if (!pending) setEditor(undefined); }}>
      <Form form={form} layout="vertical" onFinish={save} disabled={pending}>
        {error && <Alert className="alert-gap" showIcon type="error" message={error} />}
        <div className="details-grid">
          <Form.Item name="name" label="线路名称" rules={[{ required: true }]}><Input maxLength={80} placeholder="例如 香港专线" /></Form.Item>
          <Form.Item name="ratio" label="线路倍率" rules={[{ required: true }]}><InputNumber min={0} max={100} step={0.5} addonAfter="×" style={{ width: "100%" }} /></Form.Item>
        </div>
        <Form.Item name="entries" label="入口节点" rules={[{ required: true }]}><MultiSelect showSearch options={options([...exits, ...backups])} placeholder="选择用户连接的节点" /></Form.Item>
        <Form.Item name="strategy" label="出口策略" rules={[{ required: true }]}><Select options={strategies} onChange={value => {
          if (value !== "weighted" && exits.length > 1) form.setFieldValue("exits", exits.slice(0, 1));
          if (value === "fixed") form.setFieldValue("backups", []);
        }} /></Form.Item>
        <Form.Item name="exits" label="主用出口" rules={[{ required: true }]}>
          <MultiSelect showSearch maxCount={strategy === "weighted" ? undefined : 1} options={options([...entries, ...backups])} placeholder="选择主用出口" />
        </Form.Item>
        {strategy === "weighted" && !!exits.length && <div className="overlay-weight-list">
          {exits.map(id => <Form.Item key={id} name={["weights", id]} label={name(id)} initialValue={1}><InputNumber min={1} max={100} precision={0} /></Form.Item>)}
        </div>}
        {strategy !== "fixed" && <Form.Item name="backups" label="备用出口"><MultiSelect showSearch options={options([...entries, ...exits])} placeholder="选择备用出口" /></Form.Item>}
        <Form.Item name="userGroups" label="可用用户组"><MultiSelect showSearch options={groups.value.filter(group => group.id > 0).map(group => ({ value: group.id, label: group.name }))} placeholder="留空时仅管理员可用" /></Form.Item>
        <Form.Item name="connectHost" label="统一接入地址"><Input allowClear placeholder="已有负载均衡域名时填写" /></Form.Item>
        <div className="overlay-options">
          <Form.Item name="enabled" label="启用线路" valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="directOnly" valuePropName="checked"><Checkbox>新连接仅选已确认直连的出口</Checkbox></Form.Item>
        </div>
      </Form>
    </Modal>
  </section>;
}
