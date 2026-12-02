import { useState } from "react";
import { Alert, App, Button, Form, Grid, Input, InputNumber, Modal, Select, Space, Switch, Table, Tag } from "antd";
import { CreditCard } from "lucide-react";
import { api, useData } from "./api";
import { useConfirmAction } from "./confirm-action";

export const paymentKinds: Record<string, string> = {
  epay: "易支付",
  epusdt: "EPUSDT",
  tokenpay: "TokenPay",
  cryptomus: "Cryptomus",
};

export const epayMethodLabels: Record<string, string> = {
  alipay: "支付宝",
  wxpay: "微信支付",
  qqpay: "QQ 钱包",
};

export type PaymentOption = { id: string; kind: string; name?: string; fee: number; methods?: string[] };

type PaymentChannel = {
  id: string;
  revision?: string;
  kind: string;
  name: string;
  enabled: boolean;
  fee: number;
  callback: string;
  methods?: string[];
  endpoint: string;
  merchant: string;
  secret: string;
  network: string;
  currency: string;
  sha256: boolean;
};

export default function PaymentChannels() {
  const narrow = Grid.useBreakpoint().md === false;
  const channels = useData<PaymentChannel[]>("/admin/payment-channels", []);
  const { message } = App.useApp();
  const confirmAction = useConfirmAction();
  const [editor, setEditor] = useState<Partial<PaymentChannel>>();
  const [editorError, setEditorError] = useState("");
  const [json, setJSON] = useState<string>();
  const [jsonError, setJSONError] = useState("");
  const [working, setWorking] = useState(false);

  function openEditor(channel?: PaymentChannel) {
    setJSON(undefined);
    setEditorError("");
    setEditor(channel ? { ...channel, fee: channel.fee / 100 } : { kind: "epay", enabled: false, fee: 0 });
  }

  async function save(values: PaymentChannel) {
    setWorking(true);
    setEditorError("");
    try {
      const id = editor?.id;
      await api("/admin/payment-channels" + (id ? "/" + id : ""), id ? "PUT" : "POST", {
        ...editor, ...values, fee: Math.round((values.fee || 0) * 100),
      });
      setEditor(undefined);
      await channels.reload();
      message.success("支付通道已保存");
    } catch (error) {
      setEditorError((error as Error).message);
    } finally {
      setWorking(false);
    }
  }

  async function saveJSON() {
    setWorking(true);
    setJSONError("");
    try {
      const parsed: unknown = JSON.parse(json ?? "");
      if (!Array.isArray(parsed) || parsed.some(row => !row || typeof row !== "object" || Array.isArray(row))) {
        throw new Error("请输入支付通道的 JSON 数组");
      }
      await api("/admin/payment-channels", "PUT", { channels: parsed });
      setJSON(undefined);
      await channels.reload();
      message.success("支付通道已保存");
    } catch (error) {
      setJSONError(error instanceof SyntaxError ? "JSON 格式有误，请检查标点和括号" : (error as Error).message);
    } finally {
      setWorking(false);
    }
  }

  function archive(row: PaymentChannel) {
    confirmAction({
      title: "归档支付通道",
      content: row.name + " 将从收银台移除，已有订单仍可完成支付。",
      okText: "归档",
      onOk: async () => {
        try {
          await api("/admin/payment-channels/" + row.id, "DELETE");
          if (editor?.id === row.id) setEditor(undefined);
          await channels.reload();
          return true;
        } catch (error) {
          message.error((error as Error).message);
          return false;
        }
      },
    });
  }

  return <>
    {channels.error && <Alert className="alert-gap" type="error" showIcon message={channels.error} />}
    <Space wrap={!narrow} className="list-toolbar">
      <Button type="primary" disabled={working} onClick={() => openEditor()}>添加支付通道</Button>
      <Button disabled={channels.busy || working || !!channels.error} onClick={() => {
        setEditor(undefined);
        setJSONError("");
        setJSON(JSON.stringify(channels.value, null, 2));
      }}>编辑支付设置 JSON</Button>
    </Space>
    <Table<PaymentChannel>
      rowKey="id"
      size="middle"
      dataSource={channels.value}
      loading={channels.busy}
      pagination={false}
      scroll={narrow && channels.value.length ? { x: 480 } : undefined}
      columns={[
        { title: "名称", dataIndex: "name" },
        { title: "类型", dataIndex: "kind", render: (kind: string) => paymentKinds[kind] || kind },
        { title: "费率", dataIndex: "fee", render: (fee: number) => (fee / 100) + "%" },
        { title: "状态", dataIndex: "enabled", render: (enabled: boolean) => <Tag color={enabled ? "success" : "default"}>{enabled ? "启用" : "停用"}</Tag> },
        { title: "操作", key: "action", render: (_, row) => <Space wrap={!narrow}>
          <Button size="small" disabled={json !== undefined || working} onClick={() => openEditor(row)}>编辑</Button>
          <Button size="small" disabled={json !== undefined || working} onClick={() => archive(row)}>归档</Button>
        </Space> },
      ]}
    />
    {json !== undefined && <section className="channels-editor" aria-label="支付设置 JSON">
      <h3>编辑支付设置 JSON</h3>
      <p className="muted alert-gap">调整数组顺序可调整通道顺序。fee 以基点填写，100 表示 1%。通道移除使用归档操作。</p>
      {jsonError && <Alert className="alert-gap" type="error" showIcon message={jsonError} />}
      <Input.TextArea className="mono alert-gap" aria-label="支付通道 JSON" rows={14} spellCheck={false} value={json}
        onChange={event => setJSON(event.target.value)} disabled={working} />
      <Space>
        <Button type="primary" loading={working} onClick={() => void saveJSON()}>保存 JSON</Button>
        <Button disabled={working} onClick={() => setJSON(undefined)}>取消</Button>
      </Space>
    </section>}
    <Modal className="payment-channel-modal" open={editor !== undefined} centered destroyOnHidden width={630}
      title={<span className="payment-channel-title">
        <span className="dialog-title-icon"><CreditCard size={20} aria-hidden="true" /></span>
        {editor?.id ? "编辑支付通道" : "添加支付通道"}
      </span>}
      confirmLoading={working} closable={!working} keyboard={!working} maskClosable={false}
      okText="保存通道" cancelText="取消"
      okButtonProps={{ htmlType: "submit", form: "payment-channel-editor" }} cancelButtonProps={{ disabled: working }}
      onCancel={() => { if (!working) setEditor(undefined); }}>
      <Form<PaymentChannel> key={editor?.id || "new"} id="payment-channel-editor" name="payment-channel-editor"
        layout="vertical" initialValues={editor} onFinish={save} scrollToFirstError={{ focus: true }} disabled={working}>
        {editorError && <Alert className="alert-gap" type="error" showIcon message={editorError} />}
        <div className="settings-fields payment-channel-fields">
          <Form.Item name="name" label="通道名称" rules={[{ required: true, max: 100 }]}><Input /></Form.Item>
          <Form.Item name="kind" label="支付类型" rules={[{ required: true }]}>
            <Select disabled={working || !!editor?.id} options={Object.entries(paymentKinds).map(([value, label]) => ({ value, label }))} />
          </Form.Item>
          <Form.Item name="endpoint" label="HTTPS 网关" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="callback" label="HTTPS 回调站点"><Input placeholder="默认使用面板站点地址" /></Form.Item>
          <Form.Item name="merchant" label="商户号"><Input /></Form.Item>
          <Form.Item name="secret" label="密钥" rules={[{ required: true }]}><Input.Password autoComplete="new-password" /></Form.Item>
          <Form.Item name="fee" label="充值手续费率"><InputNumber min={0} max={100} precision={2} suffix="%" style={{ width: "100%" }} /></Form.Item>
          <Form.Item noStyle shouldUpdate={(before, after) => before.kind !== after.kind}>
            {({ getFieldValue }) => getFieldValue("kind") === "epay" ? (
              <Form.Item name="methods" label="可用支付方式" extra="留空时沿用网关地址的 type 参数。地址未指定时默认支付宝。">
                <Select mode="multiple" options={Object.entries(epayMethodLabels).map(([value, label]) => ({ value, label }))} />
              </Form.Item>
            ) : <>
              <Form.Item name="currency" label="币种"><Input /></Form.Item>
              <Form.Item name="network" label="网络"><Input /></Form.Item>
              {getFieldValue("kind") !== "cryptomus" && <Form.Item name="sha256" label="HMAC-SHA256 签名" valuePropName="checked"><Switch /></Form.Item>}
            </>}
          </Form.Item>
          <Form.Item className="field-wide payment-channel-enabled" name="enabled" label="启用通道" valuePropName="checked">
            <Switch aria-label="启用通道" />
          </Form.Item>
        </div>
      </Form>
    </Modal>
  </>;
}
