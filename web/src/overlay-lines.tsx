import { useEffect, useState } from "react";
import { Alert, App, Button, Checkbox, Form, Input, InputNumber, Modal, Popover, Select, Space, Switch, Tag, Tooltip } from "antd";
import { Activity, ArrowRight, Cable, GitBranch, Network, Plus, Server, SlidersHorizontal } from "lucide-react";
import { api, useData } from "./api";
import { useConfirmAction } from "./confirm-action";
import MultiSelect from "./multi-select";
import RefreshButton from "./refresh-button";
import TrafficRatio from "./traffic-ratio";

type Device = { id: number; group: number; name: string; online: boolean; address?: string; tailnet?: string; exitReady: boolean; error?: string; peers?: Record<string, string> };
type Group = { id: number; name: string; kind: string; nodes: number; ready: number; exitReady: number };
type Member = { device: number; role: "entry" | "primary" | "backup"; weight: number };
type GroupMember = Omit<Member, "device"> & { group: number };
type Line = { id: number; name: string; ratio: number; enabled: boolean; strategy: "fixed" | "failover" | "weighted";
  directOnly: boolean; userGroups: number[]; connectHost?: string; members: Member[]; groups?: GroupMember[]; rules: number };
type LineFields = Omit<Line, "id" | "members" | "groups" | "rules"> & { entries: number[]; exits: number[]; backups: number[]; weights?: Record<number, number> };

const strategies = [
  { value: "fixed", label: "固定出口" },
  { value: "failover", label: "主备切换" },
  { value: "weighted", label: "按权重分流" },
];

const pathLabels: Record<string, string> = { direct: "直连", "peer-relay": "Peer Relay", derp: "DERP" };

export default function OverlayLines() {
  const catalog = useData<{ lines: Line[]; groups: Group[]; devices: Device[] }>("/admin/overlay-lines", { lines: [], groups: [], devices: [] });
  const groups = useData<{ id: number; name: string }[]>("/admin/user-groups", []);
  const [editor, setEditor] = useState<Line | null>();
  const [pending, setPending] = useState(false);
  const [advanced, setAdvanced] = useState(false);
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
  const deviceGroups = new Map(catalog.value.groups.map(group => [group.id, group]));
  const memberGroups = (line: Line): GroupMember[] => {
    if (line.groups?.length) return line.groups;
    const result = new Map<number, GroupMember>();
    for (const member of line.members) {
      const group = devices.get(member.device)?.group;
      if (group && !result.has(group)) result.set(group, { group, role: member.role, weight: member.weight });
    }
    return [...result.values()];
  };
  const options = (role: "entry" | "primary", excluded: number[]) => catalog.value.groups
    .filter(group => !excluded.includes(group.id) && (role === "entry"
      ? ["entry", "both"].includes(group.kind) : ["exit", "both", "relay", "monitor"].includes(group.kind)))
    .map(group => ({ value: group.id, label: group.name }));
  const groupName = (id: number) => deviceGroups.get(id)?.name ?? "设备组 " + id;
  const name = (id: number) => {
    const device = devices.get(id);
    if (!device) return "节点 " + id;
    return device.name.toLowerCase() === "localhost" ? groupName(device.group) + " · " + id : device.name;
  };
  const canCreate = !catalog.busy && options("entry", []).some(entry => options("primary", [entry.value]).length);
  const waiting = catalog.value.lines.some(line => line.enabled && line.groups?.some(({group, role}) => {
    const status = deviceGroups.get(group);
    return !status || !(role === "entry" ? status.ready : status.exitReady);
  }));
  useEffect(() => {
    if (!waiting || editor !== undefined) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void catalog.reload();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [waiting, editor, catalog.reload]);
  const members = (line: Line, role: Member["role"]) => line.members.filter(member => member.role === role);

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
            {mode ? pathLabels[mode] : !from?.online || !to?.online ? "离线" : !from.address || !to.exitReady ? "待准备" : "待采样"}
          </Tag>
        </div>;
      })}
    </div>;
  }

  function edit(line: Line | null) {
    form.resetFields();
    form.setFieldsValue({
      name: line?.name ?? "", enabled: line?.enabled ?? true, ratio: (line?.ratio ?? 1000) / 1000,
      strategy: line?.strategy ?? "fixed", directOnly: line?.directOnly ?? false,
      userGroups: line?.userGroups ?? [], connectHost: line?.connectHost,
      entries: line ? memberGroups(line).filter(member => member.role === "entry").map(member => member.group) : [],
      exits: line ? memberGroups(line).filter(member => member.role === "primary").map(member => member.group) : [],
      backups: line ? memberGroups(line).filter(member => member.role === "backup").map(member => member.group) : [],
      weights: Object.fromEntries((line ? memberGroups(line) : []).map(member => [member.group, member.weight])),
    });
    setError("");
    setAdvanced(!!line && (line.strategy !== "fixed" || line.directOnly || !!line.connectHost));
    setEditor(line);
  }

  async function save(fields: LineFields) {
    setPending(true);
    setError("");
    try {
      const { entries, exits, backups, weights, ...settings } = fields;
      const memberships: GroupMember[] = [
        ...entries.map(group => ({ group, role: "entry" as const, weight: 1 })),
        ...exits.map(group => ({ group, role: "primary" as const, weight: weights?.[group] ?? 1 })),
        ...(fields.strategy === "fixed" ? [] : backups ?? []).map(group => ({ group, role: "backup" as const, weight: 1 })),
      ];
      await api("/admin/overlay-lines" + (editor ? "/" + editor.id : ""), editor ? "PUT" : "POST",
        { ...settings, ratio: Math.round(fields.ratio * 1000), groups: memberships });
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
      <div><h1>组网线路</h1>{catalog.value.lines.length > 0 && <p>{catalog.value.lines.length} 条线路</p>}</div>
      <Space className="overlay-actions" size={6}>
        <RefreshButton reload={[catalog.reload]} />
        {catalog.value.lines.length > 0 && <Button type="primary" icon={<Plus size={15} />} disabled={!canCreate} onClick={() => edit(null)}>添加线路</Button>}
      </Space>
    </header>
    {(catalog.error || groups.error) && <Alert className="alert-gap" showIcon type="error" message={catalog.error || groups.error} />}
    {waiting && <Alert className="alert-gap overlay-readiness" showIcon type="info"
      message="部分设备组正在等待节点接入"
      action={<Button size="small" type="link" href="#/groups">设备组管理</Button>} />}
    <div className="overlay-line-grid">
      {catalog.value.lines.map(line => <article key={line.id} className="overlay-line">
        <header>
          <span className="overlay-line-icon"><Network size={19} aria-hidden="true" /></span>
          <div><h2>{line.name}</h2><span className="muted">{strategies.find(item => item.value === line.strategy)?.label} · {line.rules} 条规则</span></div>
          <Tag color={line.enabled ? "success" : "default"}>{line.enabled ? "已启用" : "已暂停"}</Tag>
        </header>
        <dl className="overlay-branches">
          {([["entry", "入口", Cable], ["primary", "主用出口", Server], ["backup", "备用出口", GitBranch]] as const)
            .filter(([role]) => role !== "backup" || memberGroups(line).some(member => member.role === role))
            .map(([role, label, Icon]) => <div key={role}>
              <dt><Icon size={14} aria-hidden="true" />{label}</dt>
              <dd>{memberGroups(line).filter(member => member.role === role).map(member => {
                const group = deviceGroups.get(member.group);
                const count = group && (role === "entry" ? group.ready : group.exitReady);
                return <span className="overlay-group-chip" key={member.group}>
                  <span>{groupName(member.group)}</span>
                  {line.enabled && <span className={count ? "is-ready" : "is-waiting"}>{count ? count + " 台就绪" : "待接入"}</span>}
                  {role === "primary" && line.strategy === "weighted" && <span>权重 {member.weight}</span>}
                </span>;
              })}</dd>
            </div>)}
        </dl>
        <footer>
          <Space wrap size={6}>
            <TrafficRatio ratio={line.ratio} />
            <span className="muted">{line.directOnly ? "仅直连" : "允许中继"} · {line.userGroups.length ? line.userGroups.map(id => groups.value.find(group => group.id === id)?.name ?? "用户组 " + id).join("、") : "仅管理员"}</span>
          </Space>
          <Space size={6}>
            <Popover content={() => linePaths(line)} title="组网链路" trigger="click" destroyOnHidden>
              <Button size="small" icon={<Activity size={13} />}>链路</Button>
            </Popover>
            <Button size="small" onClick={() => edit(line)}>编辑</Button>
            <Tooltip title={line.rules > 0 ? "请先迁移或删除该线路上的转发规则" : undefined}>
            <span><Button size="small" danger disabled={line.rules > 0} onClick={() => confirm({
              title: "删除 " + line.name + "？",
              content: "将解除线路的设备组关联。在线节点会自动释放该线路占用的私网中继。",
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
            })}>删除</Button></span>
            </Tooltip>
          </Space>
        </footer>
      </article>)}
    </div>
    {!catalog.busy && !catalog.error && !catalog.value.lines.length && <div className="overlay-empty">
      <div className="overlay-empty-card">
        <span className="overlay-empty-icon"><Network size={28} aria-hidden="true" /></span>
        <h2>还没有组网线路</h2>
        <p>{canCreate ? "选择入口和出口设备组，创建一条可授权给用户的线路。" : "先在设备组管理创建入口组和出口组，即可配置线路。"}</p>
        {canCreate ? <Button type="primary" icon={<Plus size={16} />} onClick={() => edit(null)}>添加线路</Button>
          : <Button href="#/groups">设备组管理</Button>}
      </div>
    </div>}
    <Modal className="overlay-dialog" title={editor ? "编辑线路" : "添加线路"} open={editor !== undefined} forceRender centered width={640}
      confirmLoading={pending} okText="保存" onOk={() => form.submit()} onCancel={() => { if (!pending) setEditor(undefined); }}>
      <Form form={form} layout="vertical" onFinish={save} disabled={pending}>
        {error && <Alert className="alert-gap" showIcon type="error" message={error} />}
        {editor && !editor.groups?.length && <Alert className="alert-gap" showIcon type="info" message="这条旧线路按单台节点配置。保存后会按所选设备组关联组内节点。" />}
        <div className="overlay-form-grid">
          <Form.Item name="name" label="线路名称" rules={[{ required: true }]}><Input maxLength={80} placeholder="例如 香港专线" /></Form.Item>
          <Form.Item name="ratio" label="线路倍率" rules={[{ required: true }]}><InputNumber min={0} max={100} step={0.5} addonAfter="×" style={{ width: "100%" }} /></Form.Item>
        </div>
        <div className="overlay-form-route">
          <Form.Item name="entries" label="入口设备组" rules={[{ required: true, message: "请选择入口设备组" }]}>
            <MultiSelect showSearch optionFilterProp="label" options={options("entry", [...exits, ...backups])} placeholder="选择入口设备组" />
          </Form.Item>
          <Form.Item name="exits" label="出口设备组" rules={[{ required: true, message: "请选择出口设备组" }]}>
            <MultiSelect showSearch optionFilterProp="label" maxCount={strategy === "weighted" ? undefined : 1}
              options={options("primary", [...entries, ...backups])} placeholder="选择出口设备组" />
          </Form.Item>
        </div>
        <Form.Item name="userGroups" label="授权用户组">
          <MultiSelect showSearch optionFilterProp="label" options={groups.value.filter(group => group.id > 0).map(group => ({ value: group.id, label: group.name }))}
            placeholder="留空时仅管理员可用" />
        </Form.Item>
        <details className="overlay-advanced" open={advanced} onToggle={event => setAdvanced(event.currentTarget.open)}>
          <summary><SlidersHorizontal size={15} aria-hidden="true" />高级设置</summary>
          <div className="overlay-advanced-fields">
            <Form.Item name="strategy" label="出口策略" rules={[{ required: true }]}><Select options={strategies} onChange={value => {
              if (value !== "weighted" && exits.length > 1) form.setFieldValue("exits", exits.slice(0, 1));
              if (value === "fixed") form.setFieldValue("backups", []);
            }} /></Form.Item>
            {strategy === "weighted" && !!exits.length && <div className="overlay-weight-list">
              {exits.map(id => <Form.Item key={id} name={["weights", id]} label={groupName(id)}><InputNumber min={1} max={100} precision={0} placeholder="1" /></Form.Item>)}
            </div>}
            {strategy !== "fixed" && <Form.Item name="backups" label="备用出口设备组">
              <MultiSelect showSearch optionFilterProp="label" options={options("primary", [...entries, ...exits])} placeholder="选择备用出口设备组" />
            </Form.Item>}
            <Form.Item name="connectHost" label="统一接入地址"><Input allowClear placeholder="可选，填写已有的公网接入域名" /></Form.Item>
            <Form.Item name="directOnly" valuePropName="checked"><Checkbox>新连接仅选已确认直连的出口</Checkbox></Form.Item>
          </div>
        </details>
        <div className="overlay-options"><Form.Item name="enabled" label="启用线路" valuePropName="checked"><Switch /></Form.Item></div>
      </Form>
    </Modal>
  </section>;
}
