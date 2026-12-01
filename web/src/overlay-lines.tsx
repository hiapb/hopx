import { useEffect, useState } from "react";
import { Alert, App, Button, Checkbox, Form, Input, InputNumber, Modal, Select, Space, Switch, Table, Tag } from "antd";
import { Activity, ArrowRight, Copy, Network, Pencil, Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import { api, useData } from "./api";
import { useConfirmAction } from "./confirm-action";
import IconAction from "./icon-action";
import MultiSelect from "./multi-select";
import { namedNode } from "./node-location";
import RefreshButton from "./refresh-button";
import TrafficRatio from "./traffic-ratio";

type Device = { id: number; group: number; name: string; online: boolean; address?: string; tailnet?: string; exitReady: boolean; error?: string; peers?: Record<string, string> };
type Group = { id: number; name: string; kind: string; nodes: number; online: number; ready: number; exitReady: number };
type Member = { device: number; role: "entry" | "primary" | "backup"; weight: number };
type GroupMember = Omit<Member, "device"> & { group: number };
type Binding = Omit<Member, "device"> & { id: number };
type Line = { id: number; name: string; ratio: number; enabled: boolean; strategy: "fixed" | "failover" | "weighted";
  directOnly: boolean; userGroups: number[]; connectHost?: string; members: Member[]; groups?: GroupMember[]; rules: number };
type LineFields = Omit<Line, "id" | "members" | "groups" | "rules"> & { entries: number[]; exits: number[]; backups: number[]; weights?: Record<number, number> };

const strategies = [
  { value: "fixed", label: "固定出口" },
  { value: "failover", label: "主备切换" },
  { value: "weighted", label: "按权重分流" },
];

const pathLabels: Record<string, string> = { direct: "直连", "peer-relay": "Peer Relay", derp: "DERP" };
const missingSystemComponent = "节点需补装系统组网组件";
const bindings = (line: Line): Binding[] => line.groups?.length
  ? line.groups.map(({ group, ...member }) => ({ ...member, id: group }))
  : line.members.map(({ device, ...member }) => ({ ...member, id: device }));

export default function OverlayLines() {
  const catalog = useData<{ lines: Line[]; groups: Group[]; devices: Device[]; autoJoin?: boolean }>("/admin/overlay-lines", { lines: [], groups: [], devices: [] });
  const groups = useData<{ id: number; name: string }[]>("/admin/user-groups", []);
  const [editor, setEditor] = useState<Line | null>();
  const [pending, setPending] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const [linkEntries, setLinkEntries] = useState<Record<number, number>>({});
  const [linkID, setLinkID] = useState<number>();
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
  const userGroups = new Map(groups.value.map(group => [group.id, group.name]));
  const linkLine = catalog.value.lines.find(line => line.id === linkID);
  const groupName = (id: number) => deviceGroups.get(id)?.name ?? "设备 " + id;
  const name = (id: number) => {
    const device = devices.get(id);
    if (!device) return "节点 " + id;
    return namedNode(device.name) || `${groupName(device.group)} · ${id}`;
  };
  const byDevice = !!editor && !editor.groups?.length;
  const editBindings = editor ? bindings(editor) : [];
  const options = (role: Member["role"], excluded: number[]) => {
    const kinds = role === "entry" ? ["entry", "both"] : ["exit", "both", "relay"];
    const eligible = (id: number, group?: Group) => !excluded.includes(id) && !!group &&
      (kinds.includes(group.kind) || role !== "entry" && group.kind === "monitor" &&
        editBindings.some(member => member.id === id && member.role === role));
    return byDevice
      ? catalog.value.devices.filter(device => eligible(device.id, deviceGroups.get(device.group)))
        .map(device => ({ value: device.id, label: name(device.id), status: device.online ? "在线" : "离线" }))
      : catalog.value.groups.filter(group => eligible(group.id, group))
        .map(group => ({ value: group.id, label: group.name, status: `${group.online} / ${group.nodes} 台在线` }));
  };
  const renderOption = (option: { data: { label: string; status: string } }) => <span className="overlay-device-option">
    <span>{option.data.label}</span><span className="muted">{option.data.status}</span>
  </span>;
  const machineCount = (ids: number[]) => ids.reduce((total, id) => total + (byDevice ? 1 : deviceGroups.get(id)?.nodes ?? 0), 0);
  const entryCount = machineCount(entries);
  const exitCount = machineCount([...exits, ...(strategy === "fixed" ? [] : backups)]);
  const waiting = catalog.value.lines.some(line => line.enabled && (
    line.groups?.some(({ group }) => !deviceGroups.get(group)?.nodes) || line.members.some(({ device, role }) => {
      const status = devices.get(device);
      return status?.online && (role === "entry" ? !status.address : !status.exitReady);
    })
  ));
  useEffect(() => {
    if ((!waiting && linkID === undefined) || editor !== undefined) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void catalog.reload();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [waiting, linkID, editor, catalog.reload]);
  const members = (line: Line, role: Member["role"]) => line.members.filter(member => member.role === role);

  function endpoints(line: Line, entrance: boolean) {
    const grouped = !!line.groups?.length;
    return <div className="rule-cell overlay-endpoints">
      {bindings(line).filter(member => (member.role === "entry") === entrance).map(({ id, role, weight }) => {
        const group = deviceGroups.get(id);
        const device = devices.get(id);
        const total = grouped ? group?.nodes ?? 0 : 1;
        const ready = grouped ? (entrance ? group?.ready : group?.exitReady) ?? 0
          : Number(!!device?.online && (entrance ? !!device.address : device.exitReady));
        const detail = [role === "backup" ? "备用" : role === "primary" && line.strategy === "weighted" ? `权重 ${weight}` : "",
          line.enabled ? total ? `${ready}/${total} 台就绪` : "待接入" : ""].filter(Boolean).join(" · ");
        return <div className="overlay-endpoint" key={id}>
          <span className="data-title">{grouped ? groupName(id) : name(id)}</span>
          {detail && <span className="data-secondary">{detail}</span>}
        </div>;
      })}
    </div>;
  }

  function lineStatus(line: Line) {
    if (!line.enabled) return <Tag>已暂停</Tag>;
    const expected = bindings(line).reduce((count, member) => count + (line.groups?.length ? deviceGroups.get(member.id)?.nodes || 1 : 1), 0);
    const ready = line.members.filter(member => {
      const device = devices.get(member.device);
      return device?.online && device.address && (member.role === "entry" || device.exitReady);
    }).length;
    return <Tag color={ready && ready === expected ? "success" : "warning"}>
      {ready && ready === expected ? "节点就绪" : ready ? "部分节点就绪" : "等待节点就绪"}
    </Tag>;
  }

  function linePaths(line: Line) {
    const exits = line.members.filter(member => member.role !== "entry");
    const entryOptions = members(line, "entry").map(({ device }) => ({ value: device, label: name(device) }));
    const entry = entryOptions.find(option => option.value === linkEntries[line.id])?.value ?? entryOptions[0]?.value;
    const needsLogin = line.enabled && line.members.some(({ device }) => {
      const status = devices.get(device);
      return status?.online && status.error === "Tailscale 尚未接入私网";
    });
    const needsControl = line.enabled && catalog.value.autoJoin === false && line.members.some(({ device, role }) => {
      const status = devices.get(device);
      return status?.online && (role === "entry" ? !status.address : !status.exitReady);
    });
    const needsSystemComponent = line.enabled && line.members.some(({ device }) => {
      const status = devices.get(device);
      return status?.online && status.error === missingSystemComponent;
    });
    const repairURL = new URL("/releases/node-install.sh", window.location.origin);
    const repairCommand = repairURL.protocol === "https:"
      ? `( tmp=$(mktemp) && trap 'rm -f -- "$tmp"' EXIT && curl --proto '=https' -fsS -o "$tmp" '${repairURL.href.replaceAll("'", "'\\''")}' && sudo bash "$tmp" refresh-system )`
      : "";
    return <div className="overlay-paths">
      {needsControl && <Alert type="warning" showIcon message="自动入网控制服务未启用"
        description={<a href="#/settings?section=mesh">前往站点设置配置组网控制域名</a>} />}
      {needsSystemComponent && <Alert type="warning" showIcon message="部分节点缺少系统组网组件"
        description={<div className="overlay-repair">
          <p>请在提示补装的节点机器上执行一次。同一台机器有多个实例也只需执行一次。</p>
          {repairCommand ? <details>
            <summary>查看补装命令</summary>
            <pre tabIndex={0}><code>{repairCommand}</code></pre>
            <Button size="small" icon={<Copy size={14} />} onClick={async () => {
              try {
                await navigator.clipboard.writeText(repairCommand);
                message.success("补装命令已复制");
              } catch {
                message.error("请选择命令文本手动复制");
              }
            }}>复制补装命令</Button>
          </details> : <p>请用面板的公网 HTTPS 地址打开本页以获取补装命令。</p>}
        </div>} />}
      {needsLogin && !catalog.value.autoJoin && <Alert type="info" showIcon message="请将待授权节点加入同一个 Tailscale 私网" />}
      {entryOptions.length > 1 && <label className="overlay-path-source"><span>入口机器</span><Select aria-label="查看入口链路" showSearch optionFilterProp="label"
        options={entryOptions} value={entry} onChange={value => setLinkEntries(current => ({ ...current, [line.id]: value }))} /></label>}
      {entry === undefined || !exits.length ? <span className="muted">等待配置入口和出口</span> : exits.map(({ device: exit }) => {
        const from = devices.get(entry);
        const to = devices.get(exit);
        const online = from?.online && to?.online;
        const differentTailnet = from?.tailnet && to?.tailnet && from.tailnet !== to.tailnet;
        const sameAddress = from?.address && from.address === to?.address;
        const ready = from?.address && to?.address && to.exitReady;
        const mode = online && ready && to.address && !differentTailnet && !sameAddress ? from.peers?.[to.address] : undefined;
        const status = !line.enabled ? "已暂停" : !online ? "离线" : differentTailnet ? "私网不同" : sameAddress ? "同一私网地址"
          : !ready ? "待准备" : pathLabels[mode ?? ""] ?? "待采样";
        const errors = status === "待准备" ? [
          !from?.address && from?.error ? `${name(entry)} · ${from.error}` : "",
          !to?.exitReady && to?.error ? `${name(exit)} · ${to.error}` : "",
        ].filter(Boolean) : [];
        return <div className="overlay-path-details" key={entry + "/" + exit}>
          <div className="overlay-path">
            <span>{name(entry)} <ArrowRight size={13} /> {name(exit)}</span>
            <Tag color={!line.enabled ? "default" : status === "直连" ? "success" : mode ? "processing" : "default"}>{status}</Tag>
          </div>
          {errors.map(error => <small className="muted" key={error}>{error}</small>)}
        </div>;
      })}
    </div>;
  }

  function remove(line: Line) {
    confirm({
      title: "删除 " + line.name + "？",
      content: "节点同步后会释放这条线路的私网中继。机器上的最后一条线路移除后，HopX 自动安装的 Tailscale 也会清理。",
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
    });
  }

  function edit(line: Line | null) {
    const selected = line ? bindings(line) : [];
    form.resetFields();
    form.setFieldsValue({
      name: line?.name ?? "", enabled: line?.enabled ?? true, ratio: (line?.ratio ?? 1000) / 1000,
      strategy: line?.strategy ?? "weighted", directOnly: line?.directOnly ?? false,
      userGroups: line?.userGroups ?? [], connectHost: line?.connectHost,
      entries: selected.filter(member => member.role === "entry").map(member => member.id),
      exits: selected.filter(member => member.role === "primary").map(member => member.id),
      backups: selected.filter(member => member.role === "backup").map(member => member.id),
      weights: Object.fromEntries(selected.map(member => [member.id, member.weight])),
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
      const memberships: Binding[] = [
        ...entries.map(id => ({ id, role: "entry" as const, weight: 1 })),
        ...exits.map(id => ({ id, role: "primary" as const, weight: weights?.[id] ?? 1 })),
        ...(fields.strategy === "fixed" ? [] : backups ?? []).map(id => ({ id, role: "backup" as const, weight: 1 })),
      ];
      const topology = byDevice
        ? { members: memberships.map(({ id, ...member }) => ({ ...member, device: id })) }
        : { groups: memberships.map(({ id, ...member }) => ({ ...member, group: id })) };
      await api("/admin/overlay-lines" + (editor ? "/" + editor.id : ""), editor ? "PUT" : "POST",
        { ...settings, ratio: Math.round(fields.ratio * 1000), ...topology });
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
        {(catalog.busy || catalog.error || catalog.value.lines.length > 0) && <Button type="primary" icon={<Plus size={15} />} onClick={() => edit(null)}>添加线路</Button>}
      </Space>
    </header>
    {(catalog.error || groups.error) && <Alert className="alert-gap" showIcon type="error" message={catalog.error || groups.error} />}
    {(catalog.busy || catalog.value.lines.length > 0) && <Table<Line>
      className="overlay-table"
      size="middle"
      loading={catalog.busy && !catalog.value.lines.length}
      rowKey="id"
      dataSource={catalog.value.lines}
      pagination={false}
      tableLayout="fixed"
      scroll={{ x: 1018 }}
      columns={[
        { title: "线路名称", key: "name", width: 174, render: (_, line) => <div className="rule-cell">
          <button type="button" className="button-link rule-name" onClick={() => setLinkID(line.id)}>{line.name}</button>
          <span className="data-secondary">{strategies.find(item => item.value === line.strategy)?.label} · {line.directOnly ? "仅直连" : "允许中继"}</span>
        </div> },
        { title: "入口", key: "entry", render: (_, line) => endpoints(line, true) },
        { title: "出口", key: "exit", render: (_, line) => endpoints(line, false) },
        { title: "倍率", key: "ratio", width: 78, render: (_, line) => <TrafficRatio ratio={line.ratio} /> },
        { title: "授权用户组", key: "userGroups", width: 144, render: (_, line) => <span className="overlay-user-groups">
          {line.userGroups?.length ? line.userGroups.map(id => userGroups.get(id) ?? "用户组 " + id).join("、") : "仅管理员"}
        </span> },
        { title: "规则数", dataIndex: "rules", width: 76, align: "right" },
        { title: "状态", key: "status", width: 116, render: (_, line) => lineStatus(line) },
        { title: "操作", key: "actions", width: 126, render: (_, line) => <Space className="row-actions" size={2}>
          <IconAction label="查看链路" icon={<Activity size={15} />} onClick={() => setLinkID(line.id)} />
          <IconAction label="编辑" icon={<Pencil size={15} />} onClick={() => edit(line)} />
          <IconAction danger label={line.rules > 0 ? "请先迁移或删除该线路上的转发规则" : "删除"}
            icon={<Trash2 size={15} />} disabled={line.rules > 0} onClick={() => remove(line)} />
        </Space> },
      ]}
    />}
    {!catalog.busy && !catalog.error && !catalog.value.lines.length && <div className="overlay-empty">
      <div className="overlay-empty-card">
        <span className="overlay-empty-icon"><Network size={28} aria-hidden="true" /></span>
        <h2>还没有组网线路</h2>
        <Button type="primary" icon={<Plus size={16} />} onClick={() => edit(null)}>添加线路</Button>
      </div>
    </div>}
    <Modal title={linkLine ? linkLine.name + " · 链路状态" : "链路状态"} open={Boolean(linkLine)} centered destroyOnHidden width={530}
      footer={<Button onClick={() => setLinkID(undefined)}>关闭</Button>} onCancel={() => setLinkID(undefined)}>
      {linkLine && linePaths(linkLine)}
    </Modal>
    <Modal className="overlay-dialog" title={editor ? "编辑线路" : "添加线路"} open={editor !== undefined} forceRender centered width={640}
      confirmLoading={pending} okText="保存" onOk={() => form.submit()} onCancel={() => { if (!pending) setEditor(undefined); }}>
      <Form form={form} layout="vertical" onFinish={save} disabled={pending}>
        {error && <Alert className="alert-gap" showIcon type="error" message={error} />}
        <div className="overlay-form-grid">
          <Form.Item name="name" label="线路名称" rules={[{ required: true }]}><Input maxLength={80} placeholder="例如 香港专线" /></Form.Item>
          <Form.Item name="ratio" label="线路倍率" rules={[{ required: true }]}><InputNumber min={0} max={100} step={0.5} addonAfter="×" style={{ width: "100%" }} /></Form.Item>
        </div>
        <div className="overlay-form-route">
          <Form.Item name="entries" label={byDevice ? "入口机器" : "入口设备"} rules={[{ required: true, message: "请选择入口" }]}>
            <MultiSelect showSearch optionFilterProp="label" optionRender={renderOption}
              options={options("entry", [...exits, ...backups])} placeholder="选择入口" notFoundContent="暂无可选入口" />
          </Form.Item>
          <Form.Item name="exits" label={byDevice ? "出口机器" : "出口设备"} rules={[{ required: true, message: "请选择出口" },
            { validator: (_, value: number[] | undefined) => form.getFieldValue("strategy") === "weighted" || !value || value.length <= 1
              ? Promise.resolve() : Promise.reject(new Error("当前策略请选择一个主用出口")) }]}
            dependencies={["strategy"]}>
            <MultiSelect showSearch optionFilterProp="label" maxCount={strategy === "weighted" ? undefined : 1} optionRender={renderOption}
              options={options("primary", [...entries, ...backups])} placeholder="选择出口" notFoundContent="暂无可选出口" />
          </Form.Item>
        </div>
        {entries.length > 0 && exits.length > 0 && <div className="overlay-route-summary muted">
          {entryCount > 0 && exitCount > 0 && <span><Network size={14} aria-hidden="true" />{entryCount} 台入口机器 × {exitCount} 台出口机器</span>}
          <p>{catalog.value.autoJoin ? "启用后，节点会自动准备 Tailscale 并加入 HopX 私网。"
            : "启用后，节点会按需准备 Tailscale。加入同一私网后，线路自动生效。"}</p>
        </div>}
        <Form.Item name="userGroups" label="授权用户组">
          <MultiSelect showSearch optionFilterProp="label" options={groups.value.filter(group => group.id > 0).map(group => ({ value: group.id, label: group.name }))}
            placeholder="留空时仅管理员可用" />
        </Form.Item>
        <details className="overlay-advanced" open={advanced} onToggle={event => setAdvanced(event.currentTarget.open)}>
          <summary><SlidersHorizontal size={15} aria-hidden="true" />高级设置</summary>
          <div className="overlay-advanced-fields">
            <Form.Item name="strategy" label="出口策略" rules={[{ required: true }]}><Select options={strategies} onChange={value => {
              if (value === "fixed") form.setFieldValue("backups", []);
            }} /></Form.Item>
            {strategy === "weighted" && !!exits.length && <div className="overlay-weight-list">
              {exits.map(id => <Form.Item key={id} name={["weights", id]} label={byDevice ? name(id) : groupName(id)}><InputNumber min={1} max={100} precision={0} placeholder="1" /></Form.Item>)}
            </div>}
            {strategy !== "fixed" && <Form.Item name="backups" label="备用出口">
              <MultiSelect showSearch optionFilterProp="label" optionRender={renderOption}
                options={options("backup", [...entries, ...exits])} placeholder="选择备用出口" notFoundContent="暂无可选出口" />
            </Form.Item>}
            <Form.Item name="connectHost" label="统一接入地址" extra="留空时隐藏连接地址。">
              <Input allowClear placeholder="填写供用户连接的公网域名或 IP" />
            </Form.Item>
            <Form.Item name="directOnly" valuePropName="checked"><Checkbox>Tailscale 仅使用已确认直连的出口</Checkbox></Form.Item>
          </div>
        </details>
        <div className="overlay-options"><Form.Item name="enabled" label="启用线路" valuePropName="checked"><Switch /></Form.Item></div>
      </Form>
    </Modal>
  </section>;
}
