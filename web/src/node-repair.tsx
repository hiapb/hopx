import { App, Button } from "antd";
import { Copy } from "lucide-react";

export default function NodeRepair({ action, instance }: { action: "repair-ping" | "refresh-system"; instance?: string }) {
  const { message } = App.useApp();
  const ping = action === "repair-ping";
  const label = ping ? "修复命令" : "补装命令";
  const apply = ping && instance && /^[a-z][a-z0-9-]{0,19}$/.test(instance) ? " --apply " + instance : "";
  const url = new URL("/releases/node-install.sh", window.location.origin);
  const command = `( tmp=$(mktemp) && trap 'rm -f -- "$tmp"' EXIT && curl --proto '=https' -fsS -o "$tmp" '${url.href.replaceAll("'", "'\\''")}' && sudo bash "$tmp" ${action}${apply} )`;
  return <div className="overlay-repair">
    <p>{ping ? (apply ? "仅在此实例缺少权限时执行一次。若需加载新权限，脚本会自动重启该实例，现有连接可能短暂中断。"
      : "已配置权限的节点会在自动升级后生效。未配置的旧机器需执行一次修复命令，权限在下次启动时加载。")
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
