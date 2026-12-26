#!/usr/bin/env bash
set -euo pipefail
umask 077

green='' yellow='' red='' reset=''
if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR:-} ]]; then
  green=$'\e[32m' yellow=$'\e[33m' red=$'\e[31m' reset=$'\e[0m'
fi
heading() { printf '\nHopX · %s\n────────────────────────────────\n' "$1"; }
ok() { printf '  %s✓%s  %-12s %s\n' "$green" "$reset" "$1" "${2:-}"; }
notice() { printf '  %s·%s  %s\n' "$yellow" "$reset" "$*"; }
die() { printf '  %s×%s  %s\n' "$red" "$reset" "$*" >&2; exit 1; }

instance_paths() {
  service=hopx-node
  account=hopx-node
  if [[ $instance != default ]]; then
    service="hopx-node-$instance"
    account="hx-node-$instance"
  fi
  dir="/opt/$service"
  config="/etc/$service"
  runner="/usr/local/lib/$service/runner"
  unit="/etc/systemd/system/$service.service"
}

lock_instance() {
  install -d -m 0700 /run/hopx-node
  exec 9>"/run/hopx-node/$service.lock"
  flock -n 9 || die '该节点实例正在安装或卸载，请稍后再试。'
}

lock_node_registry() {
  install -d -m 0700 /run/hopx-node
  exec 7>/run/hopx-node/registry.lock
  flock -w 30 7 || die '本机正在安装或卸载 HopX 节点，请稍后重试。'
}

managed_tailscale=/var/lib/hopx-tailscale
tailscale_repo_files=(
  /etc/apt/sources.list.d/tailscale.list
  /usr/share/keyrings/tailscale-archive-keyring.gpg
  /etc/yum.repos.d/tailscale.repo
  /etc/zypp/repos.d/tailscale.repo
)

lock_tailscale() {
  install -d -m 0700 /run/hopx-node
  exec 8>/run/hopx-node/tailscale.lock
  flock -w 30 8
}

has_tailscale_demand() {
  local unit state
  for unit in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ -f $unit ]] || continue
    state=${unit##*/}
    [[ ! -f /opt/${state%.service}/state/tailscale.install ]] || return 0
  done
  return 1
}

can_idle_tailscale() {
  local action=$1
  local unit state
  [[ -d $managed_tailscale ]] || return 1
  for unit in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ -f $unit ]] || continue
    state=${unit##*/}
    state=/opt/${state%.service}/state
    [[ ! -e $state/tailscale.install && ! -L $state/tailscale.install ]] || return 1
    # A paused line can resume with its saved identity. Unknown instances may still be using the host service.
    if [[ -f $state/tailscale.paused ]]; then
      [[ $action == stop ]] || return 1
    elif [[ ! -f $state/tailscale.inactive ]]; then
      return 1
    fi
  done
  return 0
}

record_tailscale_ownership() {
  local file key
  [[ ! -d $managed_tailscale ]] || return 0
  if command -v tailscaled >/dev/null || [[ -e /var/lib/tailscale || -L /var/lib/tailscale || -e /etc/default/tailscaled ||
      -d /etc/systemd/system/tailscaled.service.d ]] ||
      systemctl cat tailscaled.service >/dev/null 2>&1; then return 0; fi
  if command -v dpkg-query >/dev/null && dpkg-query -W tailscale >/dev/null 2>&1; then return 0; fi
  if command -v rpm >/dev/null && rpm -q tailscale >/dev/null 2>&1; then return 0; fi
  if command -v pacman >/dev/null && pacman -Q tailscale >/dev/null 2>&1; then return 0; fi
  install -d -m 0700 "$managed_tailscale"
  for file in "${tailscale_repo_files[@]}"; do
    key=${file//\//_}
    if [[ ! -e $file && ! -L $file ]]; then touch "$managed_tailscale/$key.owned"; fi
  done
  if command -v dpkg-query >/dev/null && ! dpkg-query -W tailscale-archive-keyring >/dev/null 2>&1; then
    touch "$managed_tailscale/keyring.owned"
  fi
}

join_managed_tailscale() (
  [[ -d $managed_tailscale ]] || return 0
  local unit name account state control origin target previous key last=0 now keyfile
  local -a reauth=()
  for unit in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ -f $unit ]] || continue
    name=${unit##*/}
    name=${name%.service}
    account=hopx-node
    if [[ $name != hopx-node ]]; then
      [[ $name =~ ^hopx-node-[a-z][a-z0-9-]{0,19}$ ]] || continue
      account=hx-node-${name#hopx-node-}
    fi
    state=/opt/$name/state
    control=/etc/$name/mesh-control
    [[ -f $state/tailscale.install && -f $state/tailscale.join && -s $control ]] || continue
    IFS= read -r origin < "$control"
    [[ $origin =~ ^https://([A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(:[0-9]{1,5})?$ ]] || continue
    key=$(runuser -u "$account" -- timeout 2s head -c 112 -- "$state/tailscale.join") || continue
    [[ $key =~ ^hskey-auth-[A-Za-z0-9_-]{32,100}$ ]] || continue
    if ! timeout 3s tailscale status --json --peers=false | grep -E '"BackendState"[[:space:]]*:[[:space:]]*"NeedsLogin"' >/dev/null; then return 0; fi
    previous=$(timeout 3s tailscale debug prefs | sed -n 's/^[[:space:]]*"ControlURL":[[:space:]]*"\([^"[:space:]]*\)".*$/\1/p') || return 0
    now=$(date +%s)
    if [[ -f /run/hopx-node/tailscale-join-attempt ]]; then
      IFS= read -r last < /run/hopx-node/tailscale-join-attempt || true
    fi
    if [[ $last =~ ^[0-9]+$ ]] && (( now >= last && now - last < 25 )); then return 0; fi
    [[ -f $state/tailscale.install ]] || continue
    printf '%s\n' "$now" > /run/hopx-node/tailscale-join-attempt
    target=$(curl --proto '=https' -fsS --max-time 5 --max-filesize 256 "$origin/api/mesh-control") || return 0
    [[ $target =~ ^https://([A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(:[0-9]{1,5})?$ ]] || return 0
    [[ -z $previous || $previous == "$origin" || $previous == "$target" ]] || continue
    if [[ -n $previous && $previous != "$target" ]]; then reauth=(--force-reauth); fi
    keyfile=$(mktemp)
    trap 'rm -f -- "$keyfile"' EXIT
    printf '%s' "$key" > "$keyfile"
    if ! tailscale up --login-server="$target" --auth-key="file:$keyfile" --accept-dns=false --accept-routes=false \
      --ssh=false --advertise-exit-node=false --timeout=20s ${reauth[@]+"${reauth[@]}"} >/dev/null 2>&1; then
      printf '%s\n' 'HopX 自动入网失败，请检查面板 HTTPS 地址和反代的 Tailscale 协议升级。' >&2
    fi
    return 0
  done
)

prepare_tailscale() (
  require_systemd
  lock_tailscale || return 0
  if ! has_tailscale_demand; then
    if can_idle_tailscale stop; then systemctl start --no-block hopx-tailscale-cleanup.timer; fi
    return 0
  fi
  systemctl stop --no-block hopx-tailscale-cleanup.timer
  if command -v tailscale >/dev/null; then
    if ! systemctl is-active --quiet tailscaled.service; then systemctl enable --now tailscaled.service; fi
    join_managed_tailscale
    return
  fi
  local now last=0
  now=$(date +%s)
  if [[ -f /run/hopx-node/tailscale-attempt ]]; then
    IFS= read -r last < /run/hopx-node/tailscale-attempt || true
  fi
  if [[ $last =~ ^[0-9]+$ ]] && (( now >= last && now - last < 120 )); then return; fi
  printf '%s\n' "$now" > /run/hopx-node/tailscale-attempt
  local installer result=0 file key
  installer=$(mktemp)
  trap 'rm -f -- "$installer"; if can_idle_tailscale stop; then systemctl start --no-block hopx-tailscale-cleanup.timer; fi' EXIT
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 30 https://tailscale.com/install.sh -o "$installer"
  record_tailscale_ownership
  bash "$installer" || result=$?
  for file in "${tailscale_repo_files[@]}"; do
    key=${file//\//_}
    if [[ -f $managed_tailscale/$key.owned && -f $file && ! -L $file ]]; then
      sha256sum -- "$file" > "$managed_tailscale/$key.sha256"
      rm -f -- "$managed_tailscale/$key.owned"
    fi
  done
  (( result == 0 )) || return "$result"
  systemctl enable --now tailscaled.service
  join_managed_tailscale
)

cleanup_tailscale() (
  require_systemd
  lock_tailscale || return 1
  if ! can_idle_tailscale stop; then
    systemctl stop --no-block hopx-tailscale-cleanup.timer
    return 0
  fi
  if systemctl cat tailscaled.service >/dev/null 2>&1; then
    systemctl disable --now tailscaled.service
  fi
  if ! can_idle_tailscale remove; then
    systemctl stop --no-block hopx-tailscale-cleanup.timer
    return 0
  fi
  if command -v dpkg-query >/dev/null && dpkg-query -W tailscale >/dev/null 2>&1; then
    dpkg --purge tailscale
  elif command -v rpm >/dev/null && rpm -q tailscale >/dev/null 2>&1; then
    rpm -e tailscale
  elif command -v pacman >/dev/null && pacman -Q tailscale >/dev/null 2>&1; then
    pacman -R --noconfirm tailscale
  elif command -v tailscale >/dev/null; then
    die '无法识别 HopX 安装的 Tailscale 软件包。'
  fi
  if [[ -f $managed_tailscale/keyring.owned ]] && dpkg-query -W tailscale-archive-keyring >/dev/null 2>&1; then
    dpkg --purge tailscale-archive-keyring
  fi
  local file digest
  for file in "${tailscale_repo_files[@]}"; do
    digest=$managed_tailscale/${file//\//_}.sha256
    if [[ -f $digest && -f $file && ! -L $file ]] && sha256sum --check --status "$digest"; then rm -f -- "$file"; fi
  done
  rm -rf --one-file-system -- /var/lib/tailscale "$managed_tailscale"
  rm -f -- /run/hopx-node/tailscale-attempt /run/hopx-node/tailscale-join-attempt
  systemctl daemon-reload
  systemctl stop --no-block hopx-tailscale-cleanup.timer
)

install_tailscale_units() {
  cat > "$tmp/hopx-tailscale.service" <<'UNIT'
[Unit]
Description=Prepare the host Tailscale service for HopX
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/hopx-node-manage prepare-tailscale
TimeoutStartSec=10min
PrivateTmp=yes
UNIT
  cat > "$tmp/hopx-tailscale@.path" <<'UNIT'
[Unit]
Description=Watch for Tailscale requests from %i

[Path]
PathChanged=/opt/%i/state/tailscale.install
PathChanged=/opt/%i/state/tailscale.inactive
PathChanged=/opt/%i/state/tailscale.paused
PathChanged=/opt/%i/state/tailscale.join
Unit=hopx-tailscale.service

[Install]
WantedBy=multi-user.target
UNIT
  cat > "$tmp/hopx-tailscale-cleanup.service" <<'UNIT'
[Unit]
Description=Remove unused HopX-managed Tailscale dependencies

[Service]
Type=oneshot
ExecStart=/usr/local/bin/hopx-node-manage cleanup-tailscale
TimeoutStartSec=5min
Restart=on-failure
RestartSec=5min
PrivateTmp=yes
UNIT
  cat > "$tmp/hopx-tailscale-cleanup.timer" <<'UNIT'
[Unit]
Description=Wait for HopX instances to settle before removing Tailscale
ConditionPathIsDirectory=/var/lib/hopx-tailscale

[Timer]
OnActiveSec=60s
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT
  local name staged
  for name in hopx-tailscale.service hopx-tailscale@.path hopx-tailscale-cleanup.service hopx-tailscale-cleanup.timer; do
    staged=$(mktemp /etc/systemd/system/.hopx-tailscale.XXXXXX)
    install -m 0644 -- "$tmp/$name" "$staged"
    mv -fT -- "$staged" "/etc/systemd/system/$name"
  done
  systemctl daemon-reload
  systemctl enable hopx-tailscale-cleanup.timer >/dev/null
}

enable_tailscale_trigger() {
  systemctl enable "hopx-tailscale@$service.path" >/dev/null
  systemctl restart "hopx-tailscale@$service.path"
}

require_systemd() {
  [[ $EUID -eq 0 ]] || die '请使用 sudo 执行。'
  for name in systemctl flock; do
    command -v "$name" >/dev/null || die "系统缺少 $name。"
  done
}

# Linux datagram ICMP uses ping_group_range for both IPv4 and IPv6.
# Never grant CAP_NET_RAW to the forwarding process or widen a custom range.
ping_range=/proc/sys/net/ipv4/ping_group_range
ping_conf=/etc/sysctl.d/60-hopx-ping.conf

owns_ping_group() {
  [[ $1 =~ ^[1-9][0-9]*$ && -f $ping_conf && ! -L $ping_conf ]] &&
    [[ $(<"$ping_conf") == "# Managed by HopX"$'\n'"net.ipv4.ping_group_range = $1 $1" ]]
}

configure_node_ping() {
  local user=$1 name=$2 low high groups gid entry created=false
  if ! read -r low high < "$ping_range"; then
    notice "$name 无法读取系统 Ping 策略，转发不受影响。"
    return 1
  fi
  groups=$(id -G "$user") || return 1
  for gid in $groups; do
    if (( gid >= low && gid <= high )); then
      ok 'Ping 权限' "$name · 当前账户已在允许范围内"
      return 0
    fi
  done
  entry=$(getent group hopx-ping || true)
  gid=$(cut -d: -f3 <<< "$entry")
  if [[ $low == 1 && $high == 0 ]]; then
    if [[ -z $entry && ! -e $ping_conf && ! -L $ping_conf && -w $ping_range ]]; then
      if [[ ! -d /etc/sysctl.d ]]; then install -d -m 0755 /etc/sysctl.d || return 1; fi
      groupadd --system hopx-ping || return 1
      gid=$(getent group hopx-ping | cut -d: -f3)
      if [[ ! $gid =~ ^[1-9][0-9]*$ ]] ||
          ! (set -C; printf '# Managed by HopX\nnet.ipv4.ping_group_range = %s %s\n' "$gid" "$gid" > "$ping_conf"); then
        groupdel hopx-ping || true
        return 1
      fi
      created=true
    fi
    if ! owns_ping_group "$gid"; then
      notice "$name 系统禁止 Ping，请检查系统策略或容器权限。"
      return 1
    fi
    if ! printf '%s %s\n' "$gid" "$gid" > "$ping_range"; then
      if $created; then cleanup_node_ping || notice '未能清理 Ping 专用组。'; fi
      notice "$name 系统拒绝调整 Ping 权限。"
      return 1
    fi
  elif [[ $low != "$gid" || $high != "$gid" ]] || ! owns_ping_group "$gid"; then
    notice "$name 账户不在系统允许的 Ping 组范围 $low–$high 内，已保留原策略。"
    return 1
  fi
  if [[ " $groups " != *" $gid "* ]] && ! usermod -aG hopx-ping "$user"; then
    if $created; then cleanup_node_ping || notice '未能清理 Ping 专用组。'; fi
    return 1
  fi
  ok 'Ping 权限' "$name · 已配置专用组"
}

# id -G sees newly assigned groups immediately. The running process keeps
# its old credentials until systemd launches the next node version.
ping_process_status() {
  local pid=$1 uid=$2 gid=$3
  [[ $pid =~ ^[1-9][0-9]*$ && -r /proc/$pid/status ]] || return 2
  awk -v uid="$uid" -v gid="$gid" '
    $1 == "Uid:" { owner = ($3 == uid) }
    $1 == "Gid:" { primary = ($3 == gid) }
    $1 == "Groups:" {
      known = 1
      for (i = 2; i <= NF; i++) if ($i == gid) member = 1
    }
    END { if (!owner || !known) exit 2; if (!primary && !member) exit 3 }
  ' "/proc/$pid/status"
}

activate_node_ping() {
  local user=$1 name=$2 apply=$3 low high uid pid status next attempt
  read -r low high < "$ping_range" || return 1
  [[ $low == "$high" ]] && owns_ping_group "$low" || return 0
  systemctl is-active --quiet "$name.service" || return 0
  uid=$(id -u "$user") || return 1
  pid=$(systemctl show --property=MainPID --value "$name.service") || return 1
  if ping_process_status "$pid" "$uid" "$low"; then
    ok 'Ping 权限' "$name · 运行中已生效"
    return 0
  else
    status=$?
  fi
  if [[ $status != 3 ]]; then
    notice "$name 无法确认当前进程的权限，已保留运行状态。"
    return 1
  fi
  if [[ $apply != --apply || -e /opt/$name/state/update.pending ]]; then
    notice "$name 将在节点自动升级或下次启动时加载权限。"
    return 0
  fi
  # Only the explicit repair command can restart a stale instance. Never
  # revive an inactive service or restart an instance already rolling out.
  next=$(systemctl show --property=MainPID --value "$name.service") || return 1
  [[ $next == "$pid" ]] || return 0
  notice "$name 正在重新加载服务，现有连接可能短暂中断。"
  systemctl try-restart "$name.service" || return 1
  # Type=simple may become active before systemd has switched the UID.
  for ((attempt=0; attempt<20; attempt++)); do
    next=$(systemctl show --property=MainPID --value "$name.service") || return 1
    if [[ $next != "$pid" ]] && ping_process_status "$next" "$uid" "$low"; then
      ok 'Ping 权限' "$name · 已自动加载"
      return 0
    fi
    sleep 0.1
  done
  notice "$name 尚未确认新进程的 Ping 权限。"
  return 1
}

repair_node_ping() {
  require_systemd
  lock_node_registry
  heading '节点 Ping 权限'
  local file name user target=${1:-} found=false failed=false
  if [[ $target == default ]]; then target=hopx-node; elif [[ -n $target ]]; then target=hopx-node-$target; fi
  for file in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ -f $file ]] || continue
    name=${file##*/}
    name=${name%.service}
    [[ -z $target || $target == "$name" ]] || continue
    user=hopx-node
    if [[ $name != hopx-node ]]; then
      [[ $name =~ ^hopx-node-[a-z][a-z0-9-]{0,19}$ ]] || continue
      user=hx-node-${name#hopx-node-}
    fi
    [[ -f /etc/$name/node.env ]] || continue
    if ! $found; then publish_node_manager; found=true; fi
    if ! configure_node_ping "$user" "$name" || ! activate_node_ping "$user" "$name" "${target:+--apply}"; then
      failed=true
    fi
  done
  if ! $found; then
    [[ -z $target ]] || die "本机没有找到 $target。"
    notice '本机没有已安装的 HopX 节点。'
  fi
  if $failed; then die '部分节点的 Ping 权限尚未确认，请检查对应服务状态和系统策略。'; fi
}

cleanup_node_ping() {
  local low high gid
  [[ -f $ping_conf ]] || return 0
  gid=$(getent group hopx-ping | cut -d: -f3) || return 0
  owns_ping_group "$gid" || return 0
  read -r low high < "$ping_range" || return 1
  if [[ $low == "$gid" && $high == "$gid" ]]; then
    printf '1 0\n' > "$ping_range" || return 1
  fi
  rm -f -- "$ping_conf" || return 1
  groupdel hopx-ping
}

configure_mesh_node() {
  local origin=${1%/}
  if [[ $origin =~ ^https://([A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(:[0-9]{1,5})?$ ]]; then
    printf '%s\n' "$origin" > "$tmp/mesh-control"
    install -m 0644 -- "$tmp/mesh-control" "$config/mesh-control"
  fi
}

configured_panel_origin() {
  local line origin=''
  while IFS= read -r line || [[ -n $line ]]; do
    case "$line" in
      HOPX_PANEL=*) origin=${line#HOPX_PANEL=} ;;
    esac
  done < "$1"
  case "$origin" in
    \"*\") origin=${origin:1:${#origin}-2} ;;
    \'*\') origin=${origin:1:${#origin}-2} ;;
  esac
  printf '%s\n' "$origin"
}

publish_node_manager() (
  install -d -m 0755 /usr/local/bin
  local manager
  manager=$(mktemp /usr/local/bin/.hopx-node-manage.XXXXXX)
  trap 'rm -f -- "$manager"' EXIT
  install -m 0755 -- "${BASH_SOURCE[0]}" "$manager"
  mv -fT -- "$manager" /usr/local/bin/hopx-node-manage
)

refresh_node_system() (
  require_systemd
  local tmp unit service config origin
  local found=false
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  heading '系统组网组件'
  lock_tailscale || die '系统组网组件正在准备，请稍后重试。'
  for unit in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ -f $unit ]] || continue
    service=${unit##*/}
    service=${service%.service}
    [[ $service == hopx-node || $service =~ ^hopx-node-[a-z][a-z0-9-]{0,19}$ ]] || continue
    config=/etc/$service
    [[ -f $config/node.env && -d /opt/$service/state ]] || continue
    origin=$(configured_panel_origin "$config/node.env")
    if ! $found; then
      publish_node_manager
      install_tailscale_units
      found=true
    fi
    configure_mesh_node "$origin"
    enable_tailscale_trigger
    if [[ ! -s $config/mesh-control ]]; then
      notice "$service 需使用面板的 HTTPS 地址才能自动入网。"
    else
      ok '组件已就绪' "$service"
    fi
  done
  if ! $found; then
    notice '本机没有已安装的 HopX 节点。'
  elif has_tailscale_demand; then
    systemctl start --no-block hopx-tailscale.service
  fi
)

has_node_instances() {
  local file
  for file in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ ! -f $file ]] || return 0
  done
  return 1
}

remove_instance() {
  local target=$1 file
  instance=$target
  instance_paths
  [[ -f $unit ]] || die "找不到已安装的实例 $instance。"
  lock_instance
  [[ -f $unit ]] || die "实例 $instance 已卸载。"
  systemctl disable --now "$service.service" >/dev/null 2>&1 || die "停止或禁用 $service.service 失败，请检查 systemd。"
  if [[ -f /etc/systemd/system/hopx-tailscale@.path ]]; then
    systemctl disable --now "hopx-tailscale@$service.path" >/dev/null 2>&1 || true
  fi
  ok '停止服务' "$service.service"
  for file in "$dir" "$config" "${runner%/*}"; do
    [[ ! -e $file && ! -L $file ]] || find "$file" -xdev -depth -delete
  done
  rm -f -- "$unit"
  if id "$account" >/dev/null 2>&1; then
    userdel "$account" >/dev/null 2>&1 || die "节点文件已删除，但服务账户 $account 未能清理。"
  fi
  ok '清理实例' "$instance"
}

cleanup_shared_node_files() {
  has_node_instances && return 0
  cleanup_node_ping || notice '请检查本机 HopX Ping 专用组和系统配置。'
  if [[ -d $managed_tailscale ]]; then cleanup_tailscale; fi
  local unit
  for unit in hopx-tailscale.service hopx-tailscale@.path hopx-tailscale-cleanup.service hopx-tailscale-cleanup.timer; do
    systemctl disable --now "$unit" >/dev/null 2>&1 || true
    rm -f -- "/etc/systemd/system/$unit"
  done
  rm -f -- /usr/local/bin/hopx-node-manage
  systemctl daemon-reload
  rmdir /run/hopx-node 2>/dev/null || true
}

manage() {
  local operation=$1 file name response group state choice instance_name all=false
  shift
  instance=''
  if (( $# > 0 )); then
    [[ $operation == uninstall ]] || die '用法：hopx-node-manage list | uninstall [--instance 实例名 | --all]'
    if [[ $# == 2 && $1 == --instance && $2 =~ ^[a-z][a-z0-9-]{0,19}$ ]]; then
      instance=$2
    elif [[ $# == 1 && $1 == --all ]]; then
      all=true
    else
      die '用法：hopx-node-manage uninstall [--instance 实例名 | --all]'
    fi
  fi
  require_systemd
  [[ $operation != uninstall ]] || lock_node_registry
  heading '本机节点'
  local -a installed=()
  for file in /etc/systemd/system/hopx-node{,-*}.service; do
    [[ -f $file ]] || continue
    name=${file##*/}
    instance_name=${name%.service}
    instance_name=${instance_name#hopx-node}
    instance_name=${instance_name#-}
    instance_name=${instance_name:-default}
    [[ $instance_name =~ ^[a-z][a-z0-9-]{0,19}$ ]] || continue
    if systemctl is-active --quiet "$name"; then state='运行中'; else state='已停止'; fi
    group='设备组未记录'
    if [[ -s /etc/${name%.service}/group ]]; then
      IFS= read -r group < "/etc/${name%.service}/group" || true
    fi
    installed+=("$instance_name")
    printf '  %d) %-20s %s · %s\n' "${#installed[@]}" "$instance_name" "$state" "$group"
  done
  if (( ${#installed[@]} == 0 )); then
    if [[ $operation == uninstall ]] && $all; then
      notice '本机没有节点实例，将检查并清理遗留的 HopX 组网组件。'
      read -r -p '  输入“全部”确认清理： ' response || return 0
      [[ $response == '全部' ]] || { notice '已取消清理。'; return; }
      cleanup_shared_node_files
      ok '清理完成' 'HopX 共享管理组件已清理'
      return
    fi
    notice '本机没有已安装的 HopX 节点。'
    return
  fi
  [[ $operation == uninstall ]] || return 0
  if $all; then
    notice '将卸载本机全部 HopX 节点实例及其组网组件。'
    read -r -p '  输入“全部”确认卸载： ' response || return 0
    [[ $response == '全部' ]] || { notice '已取消卸载。'; return; }
    for instance in "${installed[@]}"; do
      remove_instance "$instance"
    done
    systemctl daemon-reload
    cleanup_shared_node_files
    ok '卸载完成' '本机全部 HopX 节点及不再使用的组网组件已清理'
    notice '面板中的节点记录会保留为离线状态。'
    return
  fi
  if [[ -z $instance ]]; then
    read -r -p '  选择要卸载的实例编号（0 取消）：' choice || return 0
    [[ $choice =~ ^[0-9]{1,5}$ ]] || die '请输入列表中的编号。'
    (( 10#$choice != 0 )) || return 0
    (( 10#$choice <= ${#installed[@]} )) || die '请输入列表中的编号。'
    instance=${installed[10#$choice-1]}
  fi
  if ! [[ " ${installed[*]} " == *" $instance "* ]]; then
    die "本机没有实例 $instance。"
  fi
  notice "将仅卸载实例 $instance，不影响本机其他 HopX 节点。"
  read -r -p "  输入实例名 $instance 确认卸载： " response || return 0
  if [[ $response != "$instance" ]]; then notice '已取消卸载。'; return; fi
  remove_instance "$instance"
  systemctl daemon-reload
  if has_node_instances; then
    if [[ -d $managed_tailscale ]]; then systemctl start --no-block hopx-tailscale-cleanup.timer; fi
  else
    cleanup_shared_node_files
  fi
  ok '卸载完成' "$instance"
  notice '面板中的节点记录会保留为离线状态。'
}

case "${1:-}" in
  repair-ping)
    [[ $# == 1 || ( $# == 3 && $2 == --apply && $3 =~ ^[a-z][a-z0-9-]{0,19}$ ) ]] || die '用法：node-install.sh repair-ping [--apply 实例名]'
    repair_node_ping "${3:-}"
    exit ;;
  prepare-tailscale) lock_node_registry; prepare_tailscale; exit ;;
  cleanup-tailscale) lock_node_registry; cleanup_tailscale; exit ;;
  refresh-system) [[ $# == 1 ]] || die '用法：node-install.sh refresh-system'; refresh_node_system; exit ;;
  list|uninstall) manage "$@"; exit ;;
  --help|-h)
    heading '节点管理'
    printf '  repair-ping [--apply 实例名]  修复 Ping 权限，--apply 仅在指定运行实例尚未加载新组时重启它\n'
    printf '  list                          查看本机实例\n  uninstall --instance 名称    卸载单个节点\n  uninstall --all               卸载本机全部 HopX 节点\n  refresh-system                补装本机组网组件\n  PANEL_URL TOKEN [安装选项]    接入节点\n\n'
    printf '  --tailscale                   启用 Tailscale 组网\n  --tailscale-port 端口         私网中继端口，默认 38473\n  --tailscale-auth-file 路径    从本机文件读取 Tailscale 短期密钥\n'
    printf '  --relay-auto                  自动识别出口公网 IP，优先监听 46666\n  --relay-port 端口             指定本机中继监听端口\n  --relay-address 主机:端口     自定义出口连接地址\n'
    exit ;;
esac

panel=${1:-}
token=${2:-}
if [[ $# -lt 2 || ! $panel =~ ^https?://[^[:space:]]+$ || -z $token ]]; then
  printf '%s\n' '用法: node-install.sh PANEL_URL TOKEN [--instance NAME] [--name NAME] [--bind IP] [--relay-auto [--relay-port PORT] | --relay-address HOST:PORT] [--tailscale] [--tailscale-port PORT] [--tailscale-auth-file PATH]' >&2
  exit 2
fi
shift 2
require_systemd
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) printf '%s\n' '当前架构不受支持' >&2; exit 1 ;;
esac
for name in curl openssl; do
  command -v "$name" >/dev/null || { printf '缺少 %s\n' "$name" >&2; exit 1; }
done
base=${panel%/}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
write_environment() {
  local key=$1 value=$2
  [[ $value != *$'\n'* && $value != *$'\r'* ]] || { echo '环境参数不能含换行' >&2; return 1; }
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  printf '%s="%s"\n' "$key" "$value"
}

instance=default
group_name=''
group_id=''
node_name=''
relay_address=''
relay_listen=''
relay_auto=false
relay_port=''
tailscale_port=''
tailscale_auth=''
{
  write_environment HOPX_PANEL "$panel"
  write_environment HOPX_TOKEN "$token"
  while (( $# > 0 )); do
    case "$1" in
      --udp-smart-bind) write_environment HOPX_UDP_SMART_BIND true; shift; continue ;;
      --reverse-only) write_environment HOPX_REVERSE_ONLY true; shift; continue ;;
      --relay-auto|--prompt-relay-address) relay_auto=true; shift; continue ;;
      --tailscale) tailscale_port=${tailscale_port:-38473}; shift; continue ;;
    esac
    [[ $# -ge 2 ]] || { echo '节点参数缺少值' >&2; exit 2; }
    case "$1" in
      --instance) instance=$2; shift 2; continue ;;
      --name) node_name=$2; shift 2; continue ;;
      --group-name) group_name=$2; shift 2; continue ;;
      --group-id) group_id=$2; shift 2; continue ;;
      --region) key=HOPX_REGION ;;
      --address) key=HOPX_ADDRESS ;;
      --ipv4) key=HOPX_IPV4 ;;
      --ipv6) key=HOPX_IPV6 ;;
      --bind) key=HOPX_BIND ;;
      --interface) key=HOPX_INTERFACE ;;
      --reverse-address) key=HOPX_REVERSE_ADDRESS ;;
      --reverse-listen) key=HOPX_REVERSE_LISTEN ;;
      --relay-listen) relay_listen=$2; shift 2; continue ;;
      --relay-address) relay_address=$2; shift 2; continue ;;
      --relay-port) relay_port=$2; relay_auto=true; shift 2; continue ;;
      --relay-transport) key=HOPX_RELAY_TRANSPORT ;;
      --tailscale-port) tailscale_port=$2; shift 2; continue ;;
      --tailscale-auth-file) tailscale_auth=$2; tailscale_port=${tailscale_port:-38473}; shift 2; continue ;;
      *) printf '未知参数 %s\n' "$1" >&2; exit 2 ;;
    esac
    write_environment "$key" "$2"
    shift 2
  done
  [[ $instance =~ ^[a-z][a-z0-9-]{0,19}$ ]] || { echo '实例名称须以小写字母开头，最多 20 位，可用小写字母、数字和连字符' >&2; exit 2; }
  [[ -z $group_id || $group_id =~ ^[1-9][0-9]{0,18}$ ]] || die '设备组编号无效。'
  if [[ $instance != default ]]; then
    node_name=${node_name:-$instance}
  fi
  if [[ -n $node_name ]]; then
    write_environment HOPX_NAME "$node_name"
  fi
  if [[ -n $tailscale_port ]]; then
    [[ $tailscale_port =~ ^[0-9]{1,5}$ ]] && (( 10#$tailscale_port > 0 && 10#$tailscale_port <= 65535 )) || die 'Tailscale 私网端口无效。'
    tailscale_port=$((10#$tailscale_port))
    write_environment HOPX_TAILSCALE_PORT "$tailscale_port"
  fi
} > "$tmp/node.env"

instance_paths
heading "节点接入 · $instance"
lock_node_registry
ok '系统检查' "Linux $arch · systemd"
lock_instance
group_name=$(printf '%s' "$group_name" | tr -d '[:cntrl:]')
already_registered=false
if [[ -f $dir/state/identity.json && ! -f $dir/state/revoked ]]; then
  [[ -f $unit ]] || die '实例注册文件仍存在，但服务文件缺失。'
  if [[ -s $config/group ]]; then
    IFS= read -r existing_group < "$config/group" || true
  fi
  if [[ -n $group_id && -s $config/group-id ]]; then
    IFS= read -r existing_group_id < "$config/group-id" || true
    [[ $group_id == "${existing_group_id:-}" ]] ||
      die "实例 $instance 已接入 ${existing_group:-其他设备组}。请在面板的接入选项中填写不同的节点实例名。"
  elif [[ -n $group_name && -n ${existing_group:-} && $group_name != "$existing_group" ]]; then
    die "实例 $instance 已接入 $existing_group。请在面板的接入选项中填写不同的节点实例名。"
  fi
  already_registered=true
fi
if [[ -n $tailscale_port ]]; then
  exec 8>/run/hopx-node/tailscale.lock
  flock -n 8 || die '其他节点实例正在配置 Tailscale，请稍后再试。'
  for env_file in /etc/hopx-node{,-*}/node.env; do
    [[ $env_file != "$config/node.env" && -f $env_file ]] || continue
    if grep -Fxq "HOPX_TAILSCALE_PORT=\"$tailscale_port\"" "$env_file"; then
      other_instance=${env_file%/node.env}
      die "Tailscale 私网端口 $tailscale_port 已由 ${other_instance##*/} 使用，请为当前实例选择其他端口。"
    fi
  done
  if ! command -v tailscale >/dev/null; then
    notice '正在从 Tailscale 官方源安装客户端…'
    curl --proto '=https' --tlsv1.2 -fsSL https://tailscale.com/install.sh -o "$tmp/tailscale-install.sh"
    bash "$tmp/tailscale-install.sh"
  fi
  systemctl enable --now tailscaled.service >/dev/null
  if ! tailscale ip -4 >/dev/null 2>&1 && ! tailscale ip -6 >/dev/null 2>&1; then
    if [[ -n $tailscale_auth ]]; then
      [[ -f $tailscale_auth && -r $tailscale_auth && $(stat -c '%a:%u' -- "$tailscale_auth") =~ ^(400|600):0$ ]] ||
        die '认证文件须由 root 持有，权限为 400 或 600。'
      tailscale up --auth-key="file:$tailscale_auth" --accept-routes=false --accept-dns=false >/dev/null ||
        die 'Tailscale 接入失败，请检查短期密钥和节点标签。'
    else
      notice 'Tailscale 已就绪，执行 sudo tailscale up --accept-routes=false --accept-dns=false 后节点会自动识别。'
    fi
  fi
  ok '组网服务' "仅绑定 Tailscale 私网 · TCP $tailscale_port"
fi
publish_node_manager
install_tailscale_units
write_environment HOPX_RELEASE_KEY "$config/release.pem" >> "$tmp/node.env"
if $already_registered; then
  configure_node_ping "$account" "$service" || notice 'Ping 暂不可用，不影响转发。'
  configure_mesh_node "$(configured_panel_origin "$config/node.env")"
  enable_tailscale_trigger
  if [[ -n $tailscale_port ]] && ! grep -Fxq "HOPX_TAILSCALE_PORT=\"$tailscale_port\"" "$config/node.env"; then
    node_env=$(mktemp "$config/.node.env.XXXXXX")
    sed '/^HOPX_TAILSCALE_PORT=/d' "$config/node.env" > "$node_env"
    write_environment HOPX_TAILSCALE_PORT "$tailscale_port" >> "$node_env"
    mv -fT -- "$node_env" "$config/node.env"
    systemctl restart "$service.service"
  fi
  ok '检查实例' '已注册 · 版本由面板自动管理'
  systemctl enable --now "$service.service" >/dev/null
fi

install_node() {
  if [[ -n $relay_port ]]; then
    [[ $relay_port =~ ^[0-9]{1,5}$ ]] && (( 10#$relay_port > 0 && 10#$relay_port <= 65535 )) || die '公网中继端口无效。'
    relay_port=$((10#$relay_port))
    relay_listen=${relay_listen:-:$relay_port}
  fi
  if [[ -n $relay_address ]]; then
    local address_pattern='^(\[[[:alnum:]_.%:-]+\]|[[:alnum:]_.%-]+):([0-9]{1,5})$'
    [[ $relay_address =~ $address_pattern ]] && (( 10#${BASH_REMATCH[2]} > 0 && 10#${BASH_REMATCH[2]} <= 65535 )) ||
      die '自定义连接地址须包含主机和端口（1–65535）。'
    write_environment HOPX_RELAY_ADDRESS "$relay_address" >> "$tmp/node.env"
    relay_listen=${relay_listen:-:${relay_address##*:}}
  elif $relay_auto; then
    relay_port=${relay_port:-46666}
    write_environment HOPX_RELAY_AUTO_PORT "$relay_port" >> "$tmp/node.env"
    if [[ -n $relay_listen ]]; then
      ok '公网中继' "自动识别公网 IP · 本机监听 $relay_listen"
    else
      ok '公网中继' "自动识别公网 IP · 优先 TCP $relay_port"
    fi
  fi
  if [[ -n $relay_listen ]]; then
    write_environment HOPX_RELAY_LISTEN "$relay_listen" >> "$tmp/node.env"
  fi

  url="$base/releases"
  if [[ -n ${HOPX_INSTALL_MIRROR:-} ]]; then
    [[ $HOPX_INSTALL_MIRROR =~ ^https://[^[:space:]/]+/?$ ]] || { echo '海外安装线路地址无效' >&2; exit 2; }
    url="${HOPX_INSTALL_MIRROR%/}/releases"
  fi
  fetch_release() {
    local path=$1 destination=$2
    if [[ -n ${HOPX_OFFLINE_DIR:-} ]]; then
      cp -- "${HOPX_OFFLINE_DIR%/}/$path" "$destination"
    else
      curl -fsS "$url/$path" -o "$destination"
    fi
  }
  notice '正在获取节点发行包…'
  fetch_release "install-$arch.txt" "$tmp/release" || die '获取发行信息失败，请检查面板、安装线路或离线包。'
  if [[ -n ${HOPX_INSTALL_MIRROR:-} && -z ${HOPX_OFFLINE_DIR:-} ]]; then
    curl -fsS "$base/releases/release.pem" -o "$tmp/release.pem"
  else
    fetch_release release.pem "$tmp/release.pem"
  fi
  mapfile -t release < "$tmp/release"
  if [[ ${#release[@]} -ne 4 ]]; then
    echo '节点发行信息格式无效' >&2
    exit 1
  fi
  version=${release[0]}
  artifact=${release[1]}
  checksum=${release[2]}
  signature=${release[3]}
  if [[ ! $version =~ ^[a-zA-Z0-9._-]{1,64}$ || $artifact != "/releases/$version/node-$arch" || ! $checksum =~ ^[0-9a-f]{64}$ ]]; then
    echo '节点发行信息字段无效' >&2
    exit 1
  fi
  printf '%s\nlinux-%s\n%s\n' "$version" "$arch" "$checksum" > "$tmp/message"
  printf '%s' "$signature" | openssl base64 -d -A > "$tmp/signature"
  if ! openssl pkeyutl -verify -pubin -inkey "$tmp/release.pem" -rawin -in "$tmp/message" -sigfile "$tmp/signature" > "$tmp/verify.log" 2>&1; then
    notice '正在使用 HopX 校验程序验证发行签名…'
    verifier="$version/verify-$arch"
    if [[ -n ${HOPX_OFFLINE_DIR:-} ]]; then
      cp -- "${HOPX_OFFLINE_DIR%/}/$verifier" "$tmp/verify" 2>/dev/null ||
        die "离线包缺少校验程序，请重新下载新版离线包。OpenSSL：$(head -n 1 "$tmp/verify.log")"
    elif [[ $base == https://* ]]; then
      curl --proto '=https' -fsS "$base/releases/$verifier" -o "$tmp/verify" ||
        die "面板未提供校验程序，请升级面板后重试。OpenSSL：$(head -n 1 "$tmp/verify.log")"
    else
      die "当前 OpenSSL 无法验签。请使用 HTTPS 面板地址或新版离线包。OpenSSL：$(head -n 1 "$tmp/verify.log")"
    fi
    chmod 0700 "$tmp/verify"
    "$tmp/verify" "$tmp/release.pem" "$tmp/release" ||
      die '节点发行未通过校验，请检查面板签名公钥与发行包。'
  fi
  fetch_release "${artifact#/releases/}" "$tmp/hopx-node"
  [[ $(sha256sum "$tmp/hopx-node" | cut -d ' ' -f1) == "$checksum" ]] || { echo '节点文件校验失败' >&2; exit 1; }
  fetch_release node-runner.sh "$tmp/node-runner.sh"
  ok '下载校验' "$version · 签名与文件校验通过"

  if [[ -f $unit ]]; then
    systemctl stop "$service.service"
  fi
  if [[ -f $dir/state/revoked ]]; then
    retired=$(mktemp -d "$dir/retired.XXXXXX")
    mv -- "$dir/state" "$retired/state"
  fi
  if ! id "$account" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir "$dir" --shell /usr/sbin/nologin "$account"
  fi
  configure_node_ping "$account" "$service" || notice 'Ping 暂不可用，不影响转发。'
  install -d -m 0755 "${runner%/*}"
  install -d -m 0755 "$config"
  configure_mesh_node "$base"
  install -d -o "$account" -g "$account" -m 0750 "$dir" "$dir/state"
  install -m 0444 "$tmp/release.pem" "$config/release.pem"
  install -m 0755 "$tmp/node-runner.sh" "$runner"
  install -o "$account" -g "$account" -m 0755 "$tmp/hopx-node" "$dir/hopx-node"
  install -m 0600 "$tmp/node.env" "$config/node.env"
  if [[ -n $group_name ]]; then printf '%s\n' "$group_name" > "$config/group"; fi
  if [[ -n $group_id ]]; then printf '%s\n' "$group_id" > "$config/group-id"; fi
  cat > "$unit" <<UNIT
[Unit]
Description=HopX forwarding node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$account
Group=$account
EnvironmentFile=$config/node.env
ExecStart=$runner $dir
Restart=on-failure
RestartSec=3
LimitNOFILE=32768
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$dir
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  enable_tailscale_trigger
  systemctl enable --now "$service.service" >/dev/null
}

if ! $already_registered; then install_node; fi

ok '启动服务' "$service.service"
notice '正在等待面板确认节点心跳…'
registered=false
online=false
status=''
for ((attempt=1; attempt<=25; attempt++)); do
  if [[ -f $dir/state/revoked ]]; then die '节点身份已撤销，请重新执行设备组的接入命令。'; fi
  if ! $registered && [[ -f $dir/state/identity.json ]]; then
    if [[ -f $config/node.env ]]; then sed -i '/^HOPX_TOKEN=/d' "$config/node.env"; fi
    ok '节点注册' "${group_name:-$instance}"
    registered=true
  fi
  if $registered && systemctl is-active --quiet "$service.service" && [[ -f $dir/state/startup.status && -s $dir/state/startup.status ]]; then
    read -r status listeners < "$dir/state/startup.status" || true
    if ! $online; then
      ok '面板心跳' '首次同步成功'
      online=true
    fi
    case "$status" in
      applied)
        ok '转发配置' "已应用 · ${listeners:-0} 个监听"
        notice '本机管理命令  sudo hopx-node-manage list'
        exit ;;
      failed)
        notice '规则配置应用失败，面板节点详情可查看具体端口和原因。'
        break ;;
    esac
  fi
  sleep 1
done
if ! $registered; then
  notice '节点尚未完成注册。'
elif ! $online; then
  notice '节点已注册，暂未确认面板心跳。旧版节点可在面板查看在线状态。'
elif [[ $status != failed ]]; then
  notice '面板已收到心跳，正在等待配置应用。'
fi
notice "查看本机日志  sudo journalctl -u $service.service -n 30 --no-pager"
$registered
