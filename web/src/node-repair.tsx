import { App, Button } from "antd";
import { Copy } from "lucide-react";

export default function NodeRepair({ action }: { action: "repair-ping" | "refresh-system" }) {
  const { message } = App.useApp();
  const ping = action === "repair-ping";
  const label = ping ? "修复命令" : "补装命令";
  const url = new URL("/releases/node-install.sh", window.location.origin);
  const command = `( tmp=$(mktemp) && trap 'rm -f -- "$tmp"' EXIT && curl --proto '=https' -fsS -o "$tmp" '${url.href.replaceAll("'", "'\\''")}' && sudo bash "$tmp" ${action} )`;
  return <div className="overlay-repair">
    <p>{ping ? "请在节点机器上执行一次，检查本机所有实例。新增权限在服务下次启动时生效，脚本不会重启转发。"
      : "请在提示补装的节点机器上执行一次。同一台机器有多个实例也只需执行一次。"}</p>
    {url.protocol === "https:" ? <details>
      <summary>查看{label}</summary>
      <pre tabIndex={0}><code>{command}</code></pre>
      <Button size="small" icon={<Copy size={14} />} onClick={async () => {
        try {
          await navigator.clipboard.writeText(command);
          message.success(label + "已复制");
        } catch {
          message.error("请选择命令文本手动复制");
        }
      }}>复制{label}</Button>
    </details> : <p>请用面板的公网 HTTPS 地址打开本页以获取{label}。</p>}
  </div>;
}
