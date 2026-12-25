# -*- coding: utf-8 -*-
"""
双网卡路由分流工具
=======================
场景:网线(以太网)走内网,WiFi 走外网。

设计原则:
  1. 完全自定义:网卡、网关、内网网段、各自 IP 都能手动填,不自动覆盖用户输入。
  2. CIDR 正确解析:任意 /8 ~ /32 网段都能正确换算成子网掩码加路由。
  3. 真实反映系统路由:开启/关闭时扫描真实路由表,删除真正生效的路由。

以管理员身份运行。
"""

import csv
import ipaddress
import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, ttk

try:
    import sv_ttk  # 现代外观主题（可选依赖，缺失时自动退回系统默认外观）
except ImportError:
    sv_ttk = None

CFG_FILE = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "route_config.json")

# 首次运行时默认填入的私网网段（RFC 1918 三段）
DEFAULT_NETWORKS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

# 虚拟网卡（VPN、虚拟机、投屏等）的描述关键字，自动挑内网网卡时要排除
VIRTUAL_HINTS = ("virtual", "vmware", "virtualbox", "vbox", "tap-", "tap ", "vpn",
                 "openvpn", "wireguard", "tunnel", "hyper-v", "vmnet", "loopback",
                 "bluetooth", "wi-fi direct", "wan miniport", "pseudo")


# ---------------------------------------------------------------- 底层命令
def run(cmd, timeout=60):
    """执行命令,返回 (returncode, stdout, stderr)。字节读取 + 自适应当码。

    带超时保护：命令意外挂起时不会让后台任务永久卡住。
    """
    startupinfo = None
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    try:
        p = subprocess.run(cmd, capture_output=True, startupinfo=startupinfo, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 1, "", f"命令执行超时（{timeout} 秒）"
    except OSError as exc:
        return 1, "", str(exc)

    def _dec(data):
        if not data:
            return ""
        for enc in ("utf-8", "gbk"):
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return data.decode("utf-8", errors="replace")

    return p.returncode, _dec(p.stdout).strip(), _dec(p.stderr).strip()


def is_admin():
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


# ---------------------------------------------------------------- 网卡发现
def get_adapter_names():
    """列出 IPv4 网络适配器（包括未连接网线的接口），去重并排除回环。"""
    code, out, _ = run(["netsh", "interface", "ipv4", "show", "interfaces"])
    names = []
    if code != 0:
        return names
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) < 5 or not parts[0].isdigit():
            continue
        name = " ".join(parts[4:]).strip()
        low = name.lower()
        if "loopback" in low or "回环" in low:
            continue
        if name not in names:
            names.append(name)
    return names


def get_adapter_state(name):
    """返回接口状态文本：已连接、未连接或未知。"""
    code, out, _ = run(["netsh", "interface", "ipv4", "show", "interfaces"])
    if code != 0:
        return "未知"
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or not parts[0].isdigit():
            continue
        parsed_name = " ".join(parts[4:]).strip()
        if parsed_name.casefold() != name.strip().casefold():
            continue
        state = parts[3].casefold()
        if state in ("connected", "已连接"):
            return "已连接"
        if state in ("disconnected", "未连接"):
            return "未连接"
        return parts[3]
    return "未知"


def get_if_index(name):
    """根据网卡名称获取接口索引。"""
    code, out, _ = run(["netsh", "interface", "ipv4", "show", "interfaces"])
    if code != 0:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or not parts[0].isdigit():
            continue
        parsed_name = " ".join(parts[4:]).strip()
        if name and parsed_name.casefold() == name.strip().casefold():
            return int(parts[0])
    return None


def run_powershell(script):
    """运行 PowerShell，并强制使用 UTF-8 输出。"""
    prefix = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
    return run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", prefix + script])


def get_adapters():
    """枚举全部网卡（含已禁用、设备异常的），返回 [{name, status, if_index, desc, media, instance_id}]。

    netsh 只能看到"IPv4 层可见"的网卡，被禁用的物理网卡根本不在其中，
    所以这里用 Get-NetAdapter 枚举，用 pnputil 取设备错误码（比 Get-PnpDevice 快几十倍）。
    """
    script = (
        "$rows=@(Get-NetAdapter -ErrorAction Stop | ForEach-Object { "
        "[pscustomobject]@{name=[string]$_.Name; if_index=[int]$_.ifIndex; "
        "raw=[string]$_.Status; desc=[string]$_.InterfaceDescription; "
        "media=[string]$_.MediaType; "
        "mac=[string]$_.MacAddress; speed=[string]$_.LinkSpeed; "
        "instance_id=[string]$_.PnpDeviceID} }); "
        "ConvertTo-Json -InputObject $rows -Compress"
    )
    code, out, _ = run_powershell(script)
    adapters = []
    if code == 0 and out:
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            data = []
        if isinstance(data, dict):
            data = [data]
        pnp_map = _get_pnp_map()
        for item in data:
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            iid = str(item.get("instance_id") or "").strip()
            pnp_status, problem = pnp_map.get(iid.casefold(), ("", 0))
            status_item = dict(item)
            status_item.update({"pnp_status": pnp_status, "problem": problem})
            adapters.append({
                "name": name,
                "if_index": int(item.get("if_index") or 0),
                "desc": str(item.get("desc", "")),
                "media": str(item.get("media") or ""),
                "mac": str(item.get("mac") or ""),
                "speed": str(item.get("speed") or ""),
                "instance_id": iid,
                "status": _adapter_status(status_item),
            })
    if adapters:
        # 已连接的排前面，其余按名称排序，避免禁用/虚拟网卡挤在最上面
        adapters.sort(key=lambda a: (0 if a["status"] == "已连接" else 1, a["name"].casefold()))
        return adapters
    # PowerShell 不可用时退回 netsh：只能看到已启用且 IPv4 可达的网卡
    return [{"name": n, "if_index": get_if_index(n) or 0, "desc": "", "media": "",
             "mac": "", "speed": "",
             "instance_id": "", "status": get_adapter_state(n)}
            for n in get_adapter_names()]


def _get_pnp_map():
    """用 pnputil 的 CSV 输出快速取网卡设备的状态与错误码。"""
    code, out, _ = run(["pnputil", "/enum-devices", "/class", "Net", "/format", "csv"])
    result = {}
    if code == 0 and out:
        try:
            rows = list(csv.reader(out.splitlines()))
        except csv.Error:
            rows = []
        if len(rows) >= 2:
            header = [h.strip().casefold() for h in rows[0]]
            iid_col = header.index("instanceid") if "instanceid" in header else 0
            status_col = header.index("status") if "status" in header else 5
            problem_col = header.index("problemcode") if "problemcode" in header else 6
            for row in rows[1:]:
                if len(row) <= max(iid_col, status_col, problem_col):
                    continue
                iid = row[iid_col].strip()
                if not iid:
                    continue
                status = row[status_col].strip().casefold()
                try:
                    problem = int(row[problem_col].strip() or 0)
                except ValueError:
                    problem = 0
                result[iid.casefold()] = (status, problem)
    if result:
        return result
    return _get_pnp_map_ps()


def _get_pnp_map_ps():
    """pnputil 不可用时的兜底：用 Get-PnpDevice 取设备状态与错误码（较慢）。"""
    script = (
        "$rows=@(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | "
        "ForEach-Object { [pscustomobject]@{iid=[string]$_.InstanceId; "
        "status=[string]$_.Status; problem=[int]$_.Problem} }); "
        "ConvertTo-Json -InputObject $rows -Compress"
    )
    code, out, _ = run_powershell(script)
    if code != 0 or not out:
        return {}
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {}
    if isinstance(data, dict):
        data = [data]
    result = {}
    for item in data or []:
        iid = str(item.get("iid") or "").strip()
        if not iid:
            continue
        try:
            problem = int(item.get("problem") or 0)
        except (TypeError, ValueError):
            problem = 0
        result[iid.casefold()] = (str(item.get("status") or "").strip().casefold(), problem)
    return result


def _adapter_status(item):
    """把 Get-NetAdapter 与 PnP 的状态翻译成中文提示。"""
    raw = str(item.get("raw", "")).strip().casefold()
    problem = int(item.get("problem") or 0)
    pnp_status = str(item.get("pnp_status", "")).strip().casefold()
    if raw == "up":
        return "已连接"
    if raw == "disconnected":
        return "未连接"
    if raw == "disabled":
        return "已禁用"
    if raw in ("not present", "notpresent"):
        return "设备不在位"
    if problem:
        return f"设备异常 Code {problem}"
    if pnp_status == "error":
        return "设备异常"
    return "未知"


def is_virtual_adapter(adapter):
    """按描述判断是不是虚拟网卡（VPN、虚拟机、投屏适配器等）。"""
    desc = (adapter.get("desc") or "").lower()
    return any(hint in desc for hint in VIRTUAL_HINTS)


def detect_adapters():
    """猜测外网/内网网卡与内网网关，供「自动检测」使用。

    外网：用 Find-NetRoute 问系统“去外网走哪块网卡”。
    内网：另一块已连接的物理以太网卡，排除无线与虚拟网卡，
          优先选拿到真实 IP（不是 169.254）的那块。
    """
    adapters = get_adapters()
    by_name = {a["name"].casefold(): a for a in adapters}

    wifi = ""
    best = find_best_route("223.5.5.5")
    if best:
        alias = str(best.get("interface", "")).strip()
        if alias.casefold() in by_name:
            wifi = by_name[alias.casefold()]["name"]

    intra = ""
    intra_gw = ""
    best_score = None
    for adapter in adapters:
        if adapter["status"] != "已连接" or adapter["name"] == wifi:
            continue
        if adapter.get("media") == "Native 802.11":  # 无线网卡不当内网
            continue
        if is_virtual_adapter(adapter):
            continue
        info = get_if_info(adapter["name"])
        ip = info.get("ip", "")
        score = (0 if ip and not ip.startswith("169.254.") else 1,
                 0 if adapter.get("media") == "802.3" else 1)
        if best_score is None or score < best_score:
            best_score = score
            intra = adapter["name"]
            intra_gw = info.get("gw", "")
    return wifi, intra, intra_gw


def _ps_quote(text):
    """把字符串安全地放进 PowerShell 单引号里。"""
    return "'" + str(text).replace("'", "''") + "'"


def enable_adapter(name):
    """启用被禁用的网卡。"""
    script = (f"Enable-NetAdapter -Name {_ps_quote(name)} -Confirm:$false "
              "-ErrorAction Stop | Out-Null; 'ok'")
    return run_powershell(script)


def restart_adapter(name, instance_id=""):
    """重启网卡设备：先试 pnputil，失败再退回「禁用 → 启用」。"""
    if instance_id:
        code, out, err = run(["pnputil", "/restart-device", instance_id])
        if code == 0:
            return code, out, err
    script = (
        f"Disable-NetAdapter -Name {_ps_quote(name)} -Confirm:$false -ErrorAction Stop; "
        "Start-Sleep -Milliseconds 1000; "
        f"Enable-NetAdapter -Name {_ps_quote(name)} -Confirm:$false -ErrorAction Stop; 'ok'"
    )
    return run_powershell(script)


def get_interface_metric_state(if_index):
    """读取 IPv4 接口跃点设置，返回可用于恢复的字典。"""
    if if_index is None:
        return None
    script = (
        f"$x=Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex {int(if_index)} "
        "-ErrorAction Stop; "
        "[pscustomobject]@{automatic=[string]$x.AutomaticMetric;"
        "metric=[int]$x.InterfaceMetric}|ConvertTo-Json -Compress"
    )
    code, out, _ = run_powershell(script)
    if code != 0 or not out:
        return None
    try:
        data = json.loads(out)
        return {
            "if_index": int(if_index),
            "automatic": str(data["automatic"]),
            "metric": int(data["metric"]),
        }
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def set_interface_metric(if_index, metric):
    script = (
        f"Set-NetIPInterface -AddressFamily IPv4 -InterfaceIndex {int(if_index)} "
        f"-AutomaticMetric Disabled -InterfaceMetric {int(metric)} -ErrorAction Stop"
    )
    return run_powershell(script)


def restore_interface_metric(if_index, state):
    if if_index is None or not isinstance(state, dict):
        return (1, "", "没有可恢复的接口跃点记录")
    if str(state.get("automatic", "")).casefold() == "enabled":
        script = (
            f"Set-NetIPInterface -AddressFamily IPv4 -InterfaceIndex {int(if_index)} "
            "-AutomaticMetric Enabled -ErrorAction Stop"
        )
    else:
        metric = int(state.get("metric", 0))
        script = (
            f"Set-NetIPInterface -AddressFamily IPv4 -InterfaceIndex {int(if_index)} "
            f"-AutomaticMetric Disabled -InterfaceMetric {metric} -ErrorAction Stop"
        )
    return run_powershell(script)


def find_best_route(remote_ip):
    """查询 Windows 实际会为目标选择的接口、源 IP、网关和路由前缀。"""
    if not _looks_like_ip(remote_ip):
        return None
    script = (
        f"$items=@(Find-NetRoute -RemoteIPAddress '{remote_ip}' -ErrorAction Stop);"
        "$addr=$items|Where-Object {$null -ne $_.IPAddress}|Select-Object -First 1;"
        "$route=$items|Where-Object {$null -ne $_.DestinationPrefix}|Select-Object -First 1;"
        "[pscustomobject]@{interface=[string]$route.InterfaceAlias;"
        "if_index=[int]$route.InterfaceIndex;source=[string]$addr.IPAddress;"
        "gateway=[string]$route.NextHop;prefix=[string]$route.DestinationPrefix}|"
        "ConvertTo-Json -Compress"
    )
    code, out, _ = run_powershell(script)
    if code != 0 or not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def get_if_details(name):
    """一次 netsh 读取网卡的 IP/掩码/网关、DNS 和 DHCP 状态。

    返回 {"info": {ip, gw, mask}, "dns": "a, b", "dhcp": True/False/None}。
    """
    info = {"ip": "", "gw": "", "mask": ""}
    details = {"info": info, "dns": "", "dhcp": None}
    code, out, _ = run(["netsh", "interface", "ip", "show", "config", "name=" + name])
    if code != 0:
        return details
    dns = []
    collecting = False
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if details["dhcp"] is None and "dhcp" in low and ("启用" in s or "enabled" in low):
            if ":" in s:
                val = s.split(":", 1)[1].strip()
            else:
                parts = s.split()
                val = parts[-1] if parts else ""
            details["dhcp"] = val.lower() in ("是", "yes", "true", "1", "enabled")
        if "dns" in low and ("server" in low or "服务器" in s):
            collecting = True
            if ":" in s:
                for ip in s.split(":", 1)[1].strip().split():
                    if _looks_like_ip(ip):
                        dns.append(ip)
            continue
        if collecting:
            if _looks_like_ip(s):
                dns.append(s)
                continue
            collecting = False
        if not s or ("配置" in s and '"' in s):
            continue
        if ("ip 地址" in low or "ip address" in low or "ipv4 address" in low) and ":" in s:
            val = s.split(":", 1)[1].split("(")[0].strip()
            if _looks_like_ip(val):
                info["ip"] = val
        elif ("默认网关" in s or "default gateway" in low) and ":" in s:
            val = s.split(":", 1)[1].strip()
            if _looks_like_ip(val):
                info["gw"] = val
        elif "子网前缀" in s or "subnet prefix" in low:
            if "/" in s:
                seg = s[s.index("/"):].split()[0]
                try:
                    info["mask"] = str(ipaddress.ip_network("0.0.0.0" + seg, strict=False).netmask)
                except Exception:
                    pass
            elif ":" in s:
                val = s.split(":", 1)[1].split("(")[0].strip()
                if _looks_like_ip(val):
                    info["mask"] = val
    details["dns"] = ", ".join(dict.fromkeys(dns))
    return details


def get_if_info(name):
    """获取网卡的 IP / 网关 / 掩码,返回 dict。"""
    return get_if_details(name)["info"]


def _looks_like_ip(s):
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def normalize_mask(value):
    """将 /24、24 或点分掩码统一为点分掩码；无效时返回 None。"""
    text = value.strip()
    if text.startswith("/"):
        text = text[1:]
    try:
        if text.isdigit():
            prefix = int(text)
            if not 0 <= prefix <= 32:
                return None
            return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
        return str(ipaddress.IPv4Network(f"0.0.0.0/{text}").netmask)
    except ValueError:
        return None


def get_dhcp_enabled(name):
    """判断指定网卡的 IP 是否由 DHCP 自动获取。返回 True/False/None(未知)。"""
    return get_if_details(name)["dhcp"]


# ---------------------------------------------------------------- CIDR 处理
def cidr_to_mask(cidr):
    """把 '10.0.0.0/8' 转为 ('10.0.0.0', '255.0.0.0')。失败返回 None。"""
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        return str(net.network_address), str(net.netmask)
    except ValueError:
        return None


def describe_network(cidr):
    """解析网段,返回描述文本(只含客观数据,不做 A/B/C 分类)。失败返回错误提示。

    例: '192.168.232.115/24' -> '192.168.232.0 ~ 192.168.232.255  共 256 个 IP  |  /24  掩码 255.255.255.0'
    """
    s = cidr.strip()
    if not s:
        return ""
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return f"✗ 无效网段: {s}"
    start = str(net.network_address)
    end = str(net.broadcast_address)
    count = net.num_addresses
    prefix = net.prefixlen
    mask = str(net.netmask)
    return f"{start} ~ {end}  共 {count} 个 IP  |  /{prefix}  掩码 {mask}"


# ---------------------------------------------------------------- 路由操作
def add_route(cidr, gateway, if_index=None):
    """按 CIDR 添加路由(正确换算掩码)。"""
    parsed = cidr_to_mask(cidr)
    if not parsed:
        return (1, "", f"无效网段: {cidr}")
    network, mask = parsed
    cmd = ["route", "add", network, "mask", mask, gateway]
    if if_index is not None:
        cmd += ["if", str(if_index)]
    return run(cmd)


def del_route(cidr, gateway=None, if_index=None):
    """按网络、掩码、网关和接口精确删除路由，避免误删同目标路由。"""
    parsed = cidr_to_mask(cidr)
    if not parsed:
        return (1, "", f"无效网段: {cidr}")
    network, mask = parsed
    cmd = ["route", "delete", network, "mask", mask]
    if gateway:
        cmd.append(gateway)
    if if_index is not None:
        cmd += ["if", str(if_index)]
    return run(cmd)


def list_routes():
    """解析 'route print' 的 IPv4 活动路由,返回列表 dict。

    每条: {dest, mask, gateway, interface, metric, cidr}
    """
    code, out, _ = run(["route", "print"])
    routes = []
    if code != 0:
        return routes
    lines = out.splitlines()
    in_ipv4 = False
    in_active = False
    for line in lines:
        s = line.strip()
        low = s.lower()
        if "ipv4" in low and ("路由表" in s or "route table" in low):
            in_ipv4 = True
            in_active = False
            continue
        if in_ipv4 and (s.startswith("活动路由") or low.startswith("active routes")):
            in_active = True
            continue
        if in_active and (s.startswith("永久路由") or low.startswith("persistent routes")):
            break
        if in_active and s.startswith("====") and routes:
            break
        if not (in_ipv4 and in_active):
            continue
        # 数据行: 目标  掩码  网关  接口  跃点数
        parts = s.split()
        if len(parts) < 4:
            continue
        if not _looks_like_ip(parts[0]):
            continue
        mask = parts[1]
        if not _looks_like_ip(mask):
            continue
        gateway = parts[2]
        interface = parts[3]
        metric = parts[4] if len(parts) >= 5 else ""
        try:
            cidr = str(ipaddress.ip_network(f"{parts[0]}/{mask}", strict=False))
        except ValueError:
            cidr = parts[0]
        routes.append({
            "dest": parts[0], "mask": mask, "gateway": gateway,
            "interface": interface, "metric": metric, "cidr": cidr,
        })
    return routes


def route_exists(cidr, gateway=None):
    """判断活动路由表中是否已经存在相同目标、掩码和可选网关。"""
    parsed = cidr_to_mask(cidr)
    if not parsed:
        return False
    network, mask = parsed
    for item in list_routes():
        if item["dest"] != network or item["mask"] != mask:
            continue
        if gateway is None or item["gateway"] == gateway:
            return True
    return False


def get_intra_routes(intra_gw):
    """筛出「走内网网关」的路由(即通过网线出去的内网网段)。"""
    result = []
    for r in list_routes():
        if r["gateway"] == intra_gw and r["dest"] != "0.0.0.0":
            result.append(r)
    return result


# ---------------------------------------------------------------- 配置读写
def load_cfg():
    if os.path.exists(CFG_FILE):
        try:
            with open(CFG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_cfg(cfg):
    try:
        with open(CFG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except Exception as e:
        messagebox.showwarning("提示", f"保存配置失败:\n{e}")


# ---------------------------------------------------------------- 界面
class App:
    def __init__(self, root):
        self.root = root
        root.title("双网卡路由分流工具")
        root.geometry("1320x930")
        root.minsize(1120, 700)

        self.wifi_name = tk.StringVar()
        self.intra_name = tk.StringVar()
        self.wifi_gw = tk.StringVar()
        self.intra_gw = tk.StringVar()
        self.wifi_ip = tk.StringVar()
        self.intra_ip = tk.StringVar()
        self.wifi_mask = tk.StringVar()
        self.intra_mask = tk.StringVar()
        self.wifi_dns = tk.StringVar()
        self.intra_dns = tk.StringVar()
        self.wifi_link_state = tk.StringVar(value="未选择")
        self.intra_link_state = tk.StringVar(value="未选择")
        self.status_var = tk.StringVar(value="未开启")
        # 先套主题再建控件，ttk 控件才会用新样式
        if sv_ttk is not None:
            try:
                sv_ttk.set_theme("light", self.root)
            except Exception:
                pass
        # 记录本工具管理的路由(开启时写入),用于关闭时准确删除
        self.managed_routes = []
        self.wifi_metric_state = None
        self._save_job = None
        # 网卡枚举结果：真实名 -> 信息；下拉显示名 -> 真实名
        self.adapter_info = {}
        self.adapter_map = {}
        # 详情区用的实时数据：真实名 -> {ip, mask, gw, dns}
        self.adapter_view = {}
        # 缓存每块网卡的 DHCP 状态，避免界面操作时再同步执行 netsh
        self.dhcp_cache = {}
        # 忙碌时保存输入框原来的状态（normal/readonly/disabled），结束后还原
        self._busy_saved_states = {}
        # 本次运行已经自动修复过的网卡，避免反复重启造成循环
        self._auto_repaired = set()
        # 已经提示过“没拿到 DHCP”的网卡，避免每次刷新都重复刷屏
        self._apipa_warned = set()
        # 点「手动」后的待填写状态：None=跟随系统，manual=手动可编辑、等待点「应用」
        self.ip_modes = {"wifi": None, "intra": None}
        # 后台任务：界面线程只做 UI，耗时的命令放到线程里，结果经队列回到界面线程
        self._ui_queue = queue.Queue()
        self._task_running = False
        self._closing = False
        self._refresh_pending = False
        self._refresh_pending_repair = False
        self.busy_var = tk.StringVar(value="")

        self.build_ui()
        self._busy_widgets = self._collect_busy_widgets(self.root)
        first_run = self.restore_cfg()
        if not first_run:
            self.refresh_interfaces()
        self._bind_auto_save()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _bind_auto_save(self):
        """给所有输入变量绑定 trace,连续输入会合并成一次写盘。"""
        for var in (self.wifi_name, self.intra_name, self.wifi_gw,
                    self.intra_gw, self.wifi_ip, self.intra_ip,
                    self.wifi_mask, self.intra_mask,
                    self.wifi_dns, self.intra_dns):
            var.trace_add("write", lambda *a: self._schedule_save())
        # 网卡切换时刷新 IP 来源状态
        self.wifi_combo.bind("<<ComboboxSelected>>", lambda e: self._on_adapter_selected("wifi"))
        self.intra_combo.bind("<<ComboboxSelected>>", lambda e: self._on_adapter_selected("intra"))

    def _schedule_save(self, delay_ms=400):
        """延迟合并写盘:连续输入只在停顿后落盘一次。"""
        if self._save_job is not None:
            try:
                self.root.after_cancel(self._save_job)
            except tk.TclError:
                pass
        self._save_job = self.root.after(delay_ms, self._flush_save)

    def _flush_save(self):
        self._save_job = None
        self.save()

    def _on_close(self):
        """关窗前等后台任务完成，确保系统变更已记录，再落盘退出。"""
        if self._task_running:
            if not self._closing:
                self._closing = True
                self.log_msg("后台操作尚未完成，完成后自动退出…")
                self.busy_var.set("正在完成操作，完成后退出…")
            return
        self._closing = True
        self._finish_close()

    def _finish_close(self):
        """立即落盘尚未保存的内容并销毁窗口。"""
        if self._save_job is not None:
            try:
                self.root.after_cancel(self._save_job)
            except tk.TclError:
                pass
            self._save_job = None
        self.save()
        self.root.destroy()

    # ---------- 后台任务 ----------
    def _collect_busy_widgets(self, widget):
        """收集需要随任务禁用/恢复的交互控件。"""
        found = []
        for child in widget.winfo_children():
            if isinstance(child, (ttk.Button, ttk.Combobox, ttk.Checkbutton,
                                  ttk.Entry, tk.Entry)):
                found.append(child)
            elif child is getattr(self, "net_txt", None):
                found.append(child)
            found.extend(self._collect_busy_widgets(child))
        return found

    def _set_busy(self, busy, text="处理中…"):
        """切换忙碌状态：禁用按钮/下拉框/输入框，避免并发操作与误改。"""
        try:
            self.root.configure(cursor="watch" if busy else "")
        except tk.TclError:
            pass
        self.busy_var.set(text if busy else "")
        for w in getattr(self, "_busy_widgets", []):
            try:
                if isinstance(w, (ttk.Button, ttk.Combobox, ttk.Checkbutton)):
                    if busy:
                        w.state(["disabled"])
                    else:
                        w.state(["!disabled"])
                elif isinstance(w, ttk.Entry):
                    if busy:
                        w.state(["disabled"])
                    else:
                        w.state(["!disabled"])
                elif busy:
                    self._busy_saved_states[w] = w.cget("state")
                    w.configure(state="disabled")
                else:
                    saved = self._busy_saved_states.pop(w, "normal")
                    w.configure(state=saved)
            except tk.TclError:
                pass

    def _start_task(self, work, done, busy_text="处理中…"):
        """在后台线程执行 work()，完成后在界面线程调用 done(结果)。"""
        if self._closing:
            return False
        if self._task_running:
            self.log_msg("上一个操作还在处理中，请稍候…")
            return False
        self._task_running = True
        self._set_busy(True, busy_text)

        def runner():
            try:
                payload = work()
                self._ui_queue.put((True, payload, done))
            except Exception as exc:  # 后台异常不能让线程静默消失
                self._ui_queue.put((False, exc, done))

        threading.Thread(target=runner, daemon=True).start()
        self.root.after(40, self._poll_task)
        return True

    def _poll_task(self):
        """界面线程轮询后台结果（Tk 控件只能由主线程操作）。"""
        try:
            ok, payload, done = self._ui_queue.get_nowait()
        except queue.Empty:
            self.root.after(40, self._poll_task)
            return
        self._task_running = False
        self._set_busy(False)
        if ok:
            try:
                done(payload)
            except Exception as exc:
                self.log_msg(f"界面更新失败：{exc}")
        else:
            self.log_msg(f"操作失败：{payload}")
            # 首次启动自动检测失败时兜底刷新一次，避免下拉框一直为空
            if not self.wifi_combo["values"] and not self._closing:
                self.refresh_interfaces()
        if self._refresh_pending and not self._task_running and not self._closing:
            self._refresh_pending = False
            repair = self._refresh_pending_repair
            self._refresh_pending_repair = False
            self.refresh_interfaces(auto_repair=repair)
        if self._closing and not self._task_running:
            self._finish_close()

    def _apply_single_mode(self):
        """切换「单网卡模式」：只显示并应用内网那列的网卡，隐藏分流/测试按钮。"""
        single = self.single_mode.get()
        if single:
            for widget in self._wifi_col_widgets:
                widget.grid_remove()
            for widget in self._intra_col_widgets:
                widget.grid_configure(column=1)
            self._intra_header.configure(text="单网卡配置")
            self.btn_on.pack_forget()
            self.btn_off.pack_forget()
            self.btn_test.pack_forget()
            self._detail_boxes["wifi"].grid_remove()
            self._detail_boxes["intra"].grid_configure(column=0)
            self._detail_boxes["intra"].configure(text="网卡详情")
            self.log_msg("已进入单网卡模式：只修改「内网（网线）」这一列的网卡，分流功能已隐藏。")
        else:
            for widget in self._wifi_col_widgets:
                widget.grid()
            for widget in self._intra_col_widgets:
                widget.grid_configure(column=2)
            self._intra_header.configure(text="内网网卡 (网线)")
            self.btn_route.pack_forget()
            self.btn_on.pack(side="right", padx=4)
            self.btn_off.pack(side="right", padx=4)
            self.btn_test.pack(side="right", padx=4)
            self.btn_route.pack(side="right", padx=4)
            self._detail_boxes["wifi"].grid()
            self._detail_boxes["intra"].grid_configure(column=1)
            self._detail_boxes["intra"].configure(text="内网网卡")
            self.log_msg("已退出单网卡模式：恢复双网卡分流配置。")
        self.refresh_interfaces()

    def _on_adapter_selected(self, which):
        """网卡切换后:重新填充该网卡地址并刷新 IP 来源标签。"""
        self.ip_modes[which] = None
        variables = (
            (self.wifi_ip, self.wifi_mask, self.wifi_gw, self.wifi_dns)
            if which == "wifi"
            else (self.intra_ip, self.intra_mask, self.intra_gw, self.intra_dns)
        )
        for var in variables:
            var.set("")
        self.refresh_interfaces(auto_repair=True)

    # ---------- UI ----------
    def build_ui(self):
        pad = {"padx": 10, "pady": 5}

        # 左右分栏：左侧配置区，右侧常驻日志
        container = ttk.Frame(self.root)
        container.pack(fill="both", expand=True)
        left = ttk.Frame(container)
        left.pack(side="left", fill="both", expand=True)
        right = ttk.Frame(container)
        right.pack(side="right", fill="both", padx=(0, 10), pady=10)

        top_bar = ttk.Frame(left)
        top_bar.pack(fill="x", padx=12, pady=(10, 2))
        tip = ttk.Label(
            top_bar,
            text="内网走网线 · 外网走 WiFi  ·  所有字段均可手动修改（需管理员运行）",
            foreground="#5f5f5f", anchor="w",
        )
        tip.pack(side="left", fill="x", expand=True)
        self.single_mode = tk.BooleanVar(value=False)
        self.chk_single = ttk.Checkbutton(
            top_bar, text="单网卡模式", variable=self.single_mode,
            command=self._apply_single_mode)
        self.chk_single.pack(side="right")
        self.busy_label = ttk.Label(top_bar, textvariable=self.busy_var, foreground="#0a7a4a")
        self.busy_label.pack(side="right", padx=(0, 10))

        # 网卡 + IP/网关 表格
        frm = ttk.LabelFrame(left, text="网卡与地址配置")
        frm.pack(fill="x", **pad)

        headers = ["外网网卡 (WiFi)", "内网网卡 (网线)"]
        header_labels = []
        for col, h in enumerate(headers):
            lbl = ttk.Label(frm, text=h, font=("", 10, "bold"))
            lbl.grid(row=0, column=col + 1, sticky="w", padx=8, pady=(8, 4))
            header_labels.append(lbl)
        self._wifi_header, self._intra_header = header_labels

        # 网卡名行
        ttk.Label(frm, text="网卡名:").grid(row=1, column=0, sticky="e", padx=8, pady=3)
        self.wifi_combo = ttk.Combobox(frm, textvariable=self.wifi_name, state="readonly", width=26)
        self.wifi_combo.grid(row=1, column=1, sticky="w", padx=8, pady=3)
        self.intra_combo = ttk.Combobox(frm, textvariable=self.intra_name, state="readonly", width=26)
        self.intra_combo.grid(row=1, column=2, sticky="w", padx=8, pady=3)

        # IP 来源行:两个切换按钮(DHCP / 手动)
        ttk.Label(frm, text="IP 来源:").grid(row=2, column=0, sticky="e", padx=8, pady=3)
        src_wifi = ttk.Frame(frm)
        src_wifi.grid(row=2, column=1, sticky="w", padx=8, pady=3)
        self.btn_wifi_dhcp = ttk.Button(src_wifi, text="DHCP", width=10,
                                        command=lambda: self._set_ip_mode("wifi", True))
        self.btn_wifi_dhcp.pack(side="left", padx=(0, 4))
        self.btn_wifi_manual = ttk.Button(src_wifi, text="手动", width=10,
                                          command=lambda: self._set_ip_mode("wifi", False))
        self.btn_wifi_manual.pack(side="left")

        src_intra = ttk.Frame(frm)
        src_intra.grid(row=2, column=2, sticky="w", padx=8, pady=3)
        self.btn_intra_dhcp = ttk.Button(src_intra, text="DHCP", width=10,
                                         command=lambda: self._set_ip_mode("intra", True))
        self.btn_intra_dhcp.pack(side="left", padx=(0, 4))
        self.btn_intra_manual = ttk.Button(src_intra, text="手动", width=10,
                                           command=lambda: self._set_ip_mode("intra", False))
        self.btn_intra_manual.pack(side="left")

        # IP 行(手动模式必填,用 * 标记)
        ttk.Label(frm, text="本机 IP *:").grid(row=3, column=0, sticky="e", padx=8, pady=3)
        self.e_wifi_ip = self._net_entry(frm, self.wifi_ip)
        self.e_wifi_ip.grid(row=3, column=1, sticky="w", padx=8, pady=3)
        self.e_intra_ip = self._net_entry(frm, self.intra_ip)
        self.e_intra_ip.grid(row=3, column=2, sticky="w", padx=8, pady=3)

        # 子网掩码行(支持 255.255.255.0、24、/24)
        ttk.Label(frm, text="子网掩码 *:").grid(row=4, column=0, sticky="e", padx=8, pady=3)
        self.e_wifi_mask = self._net_entry(frm, self.wifi_mask)
        self.e_wifi_mask.grid(row=4, column=1, sticky="w", padx=8, pady=3)
        self.e_intra_mask = self._net_entry(frm, self.intra_mask)
        self.e_intra_mask.grid(row=4, column=2, sticky="w", padx=8, pady=3)

        # 网关行(手动模式必填,用 * 标记)
        ttk.Label(frm, text="网关 *:").grid(row=5, column=0, sticky="e", padx=8, pady=3)
        self.e_wifi_gw = self._net_entry(frm, self.wifi_gw)
        self.e_wifi_gw.grid(row=5, column=1, sticky="w", padx=8, pady=3)
        self.e_intra_gw = self._net_entry(frm, self.intra_gw)
        self.e_intra_gw.grid(row=5, column=2, sticky="w", padx=8, pady=3)

        # DNS 行，多个地址使用逗号或空格分隔
        ttk.Label(frm, text="DNS（可多个）:").grid(row=6, column=0, sticky="e", padx=8, pady=3)
        self.e_wifi_dns = self._net_entry(frm, self.wifi_dns)
        self.e_wifi_dns.grid(row=6, column=1, sticky="w", padx=8, pady=3)
        self.e_intra_dns = self._net_entry(frm, self.intra_dns)
        self.e_intra_dns.grid(row=6, column=2, sticky="w", padx=8, pady=3)

        # 右侧按钮列：刷新 / 应用地址 / 自动检测，统一排成一列
        side_btns = ttk.Frame(frm)
        side_btns.grid(row=5, column=3, rowspan=3, sticky="n", padx=8, pady=3)
        ttk.Button(side_btns, text="刷新网卡",
                   command=lambda: self.refresh_interfaces(auto_repair=True)
                   ).pack(fill="x", pady=(0, 6))
        ttk.Button(side_btns, text="应用地址",
                   command=self.apply_address).pack(fill="x", pady=(0, 6))
        ttk.Button(side_btns, text="自动检测",
                   command=self.auto_detect_adapters).pack(fill="x")

        ttk.Label(frm, text="连接状态:").grid(row=7, column=0, sticky="e", padx=8, pady=(3, 7))
        ttk.Label(frm, textvariable=self.wifi_link_state, anchor="w").grid(
            row=7, column=1, sticky="w", padx=8, pady=(3, 7))
        ttk.Label(frm, textvariable=self.intra_link_state, anchor="w").grid(
            row=7, column=2, sticky="w", padx=8, pady=(3, 7))

        # 网卡被禁用/设备异常时，可直接在这里启用或重启
        ttk.Label(frm, text="网卡操作:").grid(row=8, column=0, sticky="e", padx=8, pady=(0, 7))
        ttk.Button(frm, text="启用 / 重启",
                   command=lambda: self.enable_selected_adapter("wifi")).grid(
            row=8, column=1, sticky="w", padx=8, pady=(0, 7))
        ttk.Button(frm, text="启用 / 重启",
                   command=lambda: self.enable_selected_adapter("intra")).grid(
            row=8, column=2, sticky="w", padx=8, pady=(0, 7))

        # 网卡详情：默认收起，点按钮展开（并入本区块底部，左右两栏对齐）
        self.detail_visible = False
        detail_btns = ttk.Frame(frm)
        detail_btns.grid(row=8, column=3, sticky="w", padx=8, pady=(0, 7))
        self.btn_detail = ttk.Button(
            detail_btns, text="展开详情 ▾", width=10, command=self.toggle_details)
        self.btn_detail.pack(side="left")
        self.btn_copy_detail = ttk.Button(
            detail_btns, text="复制", width=6, command=self.copy_details)
        self.btn_copy_detail.pack(side="left", padx=(6, 0))

        self.detail_frame = ttk.Frame(frm)
        self.detail_frame.grid(row=9, column=0, columnspan=4, sticky="we",
                               padx=8, pady=(0, 8))
        self.detail_vars = {}
        self._detail_boxes = {}
        detail_rows = ["连接名", "状态", "型号", "MAC 地址", "接口索引", "链路速度",
                       "IPv4 地址", "网关", "DNS"]
        for col, (key, title) in enumerate((("wifi", "外网网卡"), ("intra", "内网网卡"))):
            box = ttk.LabelFrame(self.detail_frame, text=title)
            box.grid(row=0, column=col, sticky="nsew", padx=(0, 8))
            self.detail_frame.columnconfigure(col, weight=1, uniform="detailcol")
            box.columnconfigure(1, weight=1)
            vars_map = {}
            for row, name in enumerate(detail_rows):
                ttk.Label(box, text=name + ":", width=10, anchor="e").grid(
                    row=row, column=0, sticky="e", padx=(8, 6), pady=2)
                var = tk.StringVar(value="—")
                ttk.Label(box, textvariable=var, anchor="w").grid(
                    row=row, column=1, sticky="w", padx=(0, 10), pady=2)
                vars_map[name] = var
            self.detail_vars[key] = vars_map
            self._detail_boxes[key] = box
        # 记录左右两列的控件：单网卡模式隐藏外网列，把内网列挪到第一列
        self._wifi_col_widgets = []
        self._intra_col_widgets = []
        for w in frm.winfo_children():
            gi = w.grid_info()
            if not gi:
                continue
            col = int(gi.get("column", -1))
            if col == 1:
                self._wifi_col_widgets.append(w)
            elif col == 2:
                self._intra_col_widgets.append(w)
        self.detail_frame.grid_remove()

        # 内网网段区
        frm2 = ttk.LabelFrame(
            left,
            text="内网网段（CIDR，一行一个。这些网段强制走网线。支持 /8 /16 /24 任意掩码）",
        )
        frm2.pack(fill="both", expand=True, **pad)
        self.net_txt = tk.Text(
            frm2, height=5, width=40, font=("Consolas", 10), wrap="none",
            relief="flat", background="#ffffff", foreground="#1c1c1c",
            insertbackground="#1c1c1c", highlightthickness=1,
            highlightbackground="#d9d9d9")
        self.net_txt.pack(fill="both", expand=True, padx=8, pady=6)

        # 按钮行:自动识别靠左,快速填三大段靠右
        btn_row = ttk.Frame(frm2)
        btn_row.pack(fill="x", padx=8, pady=(4, 4))
        btn_hint = ttk.Button(btn_row, text="从系统路由表自动识别内网网段", command=self.auto_detect_networks)
        btn_hint.pack(side="left")
        btn_three = ttk.Button(btn_row, text="快速填入三个内网大段", command=self.fill_three_big_networks)
        btn_three.pack(side="right")

        # 实时网段换算提示区(Text 只读,可选中复制)
        self.net_info = tk.Text(frm2, height=4, fg="#0a7d4f", font=("Consolas", 9),
                                wrap="none", state="disabled", relief="flat",
                                borderwidth=0, highlightthickness=0,
                                background=self.root.cget("bg"))
        self.net_info.pack(fill="x", padx=8, pady=(0, 4))
        # 监听文本框内容变化,实时刷新提示
        self.net_txt.bind("<KeyRelease>", lambda e: self.update_net_info())

        # 状态 + 按钮
        frm3 = ttk.Frame(left)
        frm3.pack(fill="x", **pad)

        ttk.Label(frm3, text="状态:").pack(side="left")
        ttk.Label(frm3, textvariable=self.status_var, foreground="#c0392b",
                  font=("", 10, "bold")).pack(side="left", padx=6)

        self.btn_on = ttk.Button(frm3, text="开启分流", command=self.enable)
        self.btn_on.pack(side="right", padx=4)
        self.btn_off = ttk.Button(frm3, text="关闭分流", command=self.disable)
        self.btn_off.pack(side="right", padx=4)
        self.btn_test = ttk.Button(frm3, text="测试连接", command=self.test_connection)
        self.btn_test.pack(side="right", padx=4)
        self.btn_route = ttk.Button(frm3, text="常用命令查看", command=self.show_route_table)
        self.btn_route.pack(side="right", padx=4)

        # 日志：固定在右栏，占满高度
        log_frame = ttk.LabelFrame(right, text="运行日志")
        log_frame.pack(fill="both", expand=True)
        log_body = ttk.Frame(log_frame)
        log_body.pack(fill="both", expand=True, padx=6, pady=6)
        self.log = tk.Text(
            log_body, height=20, width=50, state="disabled", wrap="word",
            relief="flat", background="#ffffff", foreground="#1c1c1c",
            highlightthickness=1, highlightbackground="#d9d9d9")
        self.log.pack(side="left", fill="both", expand=True)
        log_sb = ttk.Scrollbar(log_body, orient="vertical", command=self.log.yview)
        log_sb.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=log_sb.set)

    # ---------- 逻辑 ----------
    def toggle_details(self):
        """展开/收起网卡详情区。"""
        self.detail_visible = not self.detail_visible
        if self.detail_visible:
            self.detail_frame.grid()
            self.btn_detail.configure(text="收起详情 ▴")
        else:
            self.detail_frame.grid_remove()
            self.btn_detail.configure(text="展开详情 ▾")
        self._fit_window_height()

    def _fit_window_height(self):
        """按当前内容需要的高度调整窗口，避免展开详情后底部按钮被挤出屏幕。"""
        self.root.update_idletasks()
        need = self.root.winfo_reqheight() + 10
        limit = max(600, self.root.winfo_screenheight() - 90)
        target = min(need, limit)
        width = max(self.root.winfo_width(), 900)
        if abs(self.root.winfo_height() - target) > 2:
            self.root.geometry(f"{width}x{target}")

    def copy_details(self):
        """把两块网卡的详情整理成文本放进剪贴板。"""
        lines = []
        for key, label in (("wifi", "外网网卡"), ("intra", "内网网卡")):
            lines.append(label)
            for field, var in self.detail_vars[key].items():
                lines.append(f"  {field}: {var.get()}")
            lines.append("")
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines).rstrip())
        self.log_msg("已复制网卡详情到剪贴板。")

    def _log_append(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def log_msg(self, msg):
        """向右侧日志追加一行内容。"""
        self._log_append(msg + "\n")

    def _log_width_chars(self):
        """按日志框当前像素宽度算出能放多少个横线字符。"""
        width = self.log.winfo_width()
        if width <= 1:
            # 窗口还没显示出来时先给个保守值，显示后会按实际宽度重算
            return 20
        char = max(1, tkfont.Font(font=self.log.cget("font")).measure("─"))
        return max(6, (width - 14) // char)

    def log_rule(self, title):
        """先空一行，再用横线加标题切分本次操作。"""
        self._log_append("\n" + "─" * self._log_width_chars() + "\n" + title + "\n")

    def _apply_adapters(self, adapters):
        """把枚举结果写入下拉框与「显示名 → 真实网卡名」映射。"""
        self.adapter_info = {a["name"]: a for a in adapters}
        self.adapter_map = {self._display_name(a): a["name"] for a in adapters}
        values = [self._display_name(a) for a in adapters]
        self.wifi_combo["values"] = values
        self.intra_combo["values"] = values

    @staticmethod
    def _display_name(adapter):
        """已禁用/设备异常的网卡在下拉里带状态后缀，一眼能认出来。"""
        status = adapter.get("status", "")
        if status in ("已连接", "未连接", ""):
            return adapter["name"]
        return f"{adapter['name']}（{status}）"

    def _adapter_name(self, var):
        """下拉显示名 → 真实网卡名（去掉状态后缀）。"""
        text = var.get().strip()
        if text in self.adapter_map:
            return self.adapter_map[text]
        # 状态后缀可能已过期（例如刚启用成功），退回去掉后缀的基础名
        if "（" in text:
            base = text.split("（")[0].strip()
            if base in self.adapter_info:
                return base
        return text

    def _display_for(self, real_name):
        """真实网卡名 → 下拉显示名（有后缀就带上）。"""
        for display, name in self.adapter_map.items():
            if name == real_name:
                return display
        return real_name

    def refresh_interfaces(self, auto_repair=False):
        """后台读取网卡信息并刷新界面，不阻塞窗口。"""
        if self._closing:
            return
        if self._task_running:
            self._refresh_pending = True
            self._refresh_pending_repair = auto_repair or self._refresh_pending_repair
            return
        targets = (
            self._adapter_name(self.wifi_name),
            self._adapter_name(self.intra_name),
        )

        def work():
            adapters = get_adapters()
            names = {a["name"] for a in adapters}
            details = {}
            for name in targets:
                if not name or name in details:
                    continue
                if name in names:
                    details[name] = get_if_details(name)
                else:
                    details[name] = {
                        "info": {"ip": "", "gw": "", "mask": ""},
                        "dns": "", "dhcp": None, "status": get_adapter_state(name),
                    }
            return adapters, details

        self._start_task(work, lambda res: self._apply_refresh(res, auto_repair),
                         "正在读取网卡信息…")

    def _apply_refresh(self, result, auto_repair=False):
        adapters, details = result
        self._apply_adapters(adapters)
        # 状态变化后把下拉文字同步成最新显示名（可能带后缀，也可能去掉后缀）
        for var in (self.wifi_name, self.intra_name):
            text = var.get().strip()
            if text and text not in self.adapter_map:
                var.set(self._display_for(self._adapter_name(var)))
        for var, state_var in ((self.wifi_name, self.wifi_link_state),
                               (self.intra_name, self.intra_link_state)):
            if not var.get():
                state_var.set("未选择")
                continue
            name = self._adapter_name(var)
            adapter = self.adapter_info.get(name)
            if adapter:
                status = adapter["status"]
            else:
                status = (details.get(name) or {}).get("status", "未知")
            state_var.set(status)
            # 网卡恢复正常后允许下次再自动修复
            if status != "已禁用" and not status.startswith("设备异常"):
                self._auto_repaired.discard(name)
        groups = (
            ("wifi", self._adapter_name(self.wifi_name), self.wifi_ip, self.wifi_mask,
             self.wifi_gw, self.wifi_dns),
            ("intra", self._adapter_name(self.intra_name), self.intra_ip, self.intra_mask,
             self.intra_gw, self.intra_dns),
        )
        dhcp_override = {}
        for which, name, ip_var, mask_var, gw_var, dns_var in groups:
            if not name:
                continue
            detail = details.get(name)
            if not detail:
                continue
            info = detail["info"]
            current_dns = detail["dns"]
            dhcp = detail["dhcp"]
            dhcp_override[name] = dhcp
            self.dhcp_cache[name] = dhcp
            # DHCP 字段只读，应始终显示系统当前值；手动字段仅在为空时自动填充。
            values = (
                (ip_var, info.get("ip", "")),
                (mask_var, info.get("mask", "")),
                (gw_var, info.get("gw", "")),
                (dns_var, current_dns),
            )
            manual_pending = self.ip_modes.get(which) == "manual"
            for var, value in values:
                if (dhcp is True and not manual_pending) or not var.get():
                    var.set(value)
            self.adapter_view[name] = {
                "ip": info.get("ip", ""),
                "mask": info.get("mask", ""),
                "gw": info.get("gw", ""),
                "dns": current_dns,
            }
            if info.get("ip", "").startswith("169.254."):
                if name not in self._apipa_warned:
                    self._apipa_warned.add(name)
                    self.log_msg(f"  ! {name} 只有 169.254 临时地址")
                    self.log_msg("    未拿到 DHCP，检查网线或改手动")
            else:
                self._apipa_warned.discard(name)
        self._update_ip_source(dhcp_override)
        self._render_adapter_details()
        self.log_msg("网卡信息已刷新。")
        if auto_repair:
            self._auto_repair_adapters()

    def _auto_repair_adapters(self):
        """所选网卡被禁用或设备报错时，在后台自动尝试启用/重启一次，不阻塞界面。

        每块网卡在一次运行中只自动尝试一次，避免失败后反复重启形成循环。
        """
        targets = []
        for var, label in ((self.wifi_name, "外网"), (self.intra_name, "内网")):
            name = self._adapter_name(var)
            if not name:
                continue
            adapter = self.adapter_info.get(name)
            if not adapter:
                continue
            status = adapter.get("status", "")
            is_disabled = status == "已禁用"
            is_error = status.startswith("设备异常")
            if not (is_disabled or is_error):
                continue
            if name in self._auto_repaired:
                continue
            if any(t[0] == name for t in targets):
                continue
            if not is_admin():
                self.log_msg(f"  ! {label}网卡 {name} 当前为「{status}」，自动修复需要管理员权限。")
                continue
            self.log_msg(f"  {label}网卡 {name} 当前为「{status}」，自动尝试修复...")
            targets.append((name, is_error, adapter.get("instance_id", "")))
        if not targets:
            return

        def work():
            results = []
            for name, is_error, iid in targets:
                if is_error:
                    code, out, err = restart_adapter(name, iid)
                else:
                    code, out, err = enable_adapter(name)
                results.append((code, out, err))
            return results

        def done(results):
            any_ok = False
            for code, out, err in results:
                if code == 0:
                    any_ok = True
                    self.log_msg("    ✓ 已自动下发命令，2 秒后刷新网卡列表")
                else:
                    self.log_msg(f"    ✗ 自动修复失败：{err or out}")
                    self.log_msg("      请到设备管理器对该网卡禁用再启用，或关机断电后重启。")
            if any_ok:
                self.root.after(2000, self.refresh_interfaces)

        started = self._start_task(work, done, "正在修复网卡…")
        if started:
            for name, _is_error, _iid in targets:
                self._auto_repaired.add(name)
        else:
            self.log_msg("  - 当前有其他操作在进行，暂未自动修复，稍后刷新重试。")

    def _render_adapter_details(self):
        """把两块已选网卡的信息填进详情网格（左右两栏，标签与值各自对齐）。"""
        for key, var in (("wifi", self.wifi_name), ("intra", self.intra_name)):
            fields = self.detail_vars[key]
            name = self._adapter_name(var)
            if not name:
                for field in fields.values():
                    field.set("—")
                continue
            adapter = self.adapter_info.get(name, {})
            view = self.adapter_view.get(name, {})
            ip = view.get("ip", "")
            prefix = self._mask_to_prefix(view.get("mask", ""))
            ip_text = (ip + prefix) if ip else "—"
            if ip.startswith("169.254."):
                ip_text += "（未拿到 DHCP）"
            fields["连接名"].set(name)
            fields["状态"].set(adapter.get("status", "未知"))
            fields["型号"].set(adapter.get("desc") or "—")
            fields["MAC 地址"].set(adapter.get("mac") or "—")
            fields["接口索引"].set(str(adapter.get("if_index", "—")))
            fields["链路速度"].set(adapter.get("speed") or "—")
            fields["IPv4 地址"].set(ip_text)
            fields["网关"].set(view.get("gw") or "—")
            fields["DNS"].set(view.get("dns") or "—")

    @staticmethod
    def _mask_to_prefix(mask):
        """点分掩码转 /前缀长度，失败返回空串。"""
        if not mask:
            return ""
        try:
            return "/" + str(ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen)
        except ValueError:
            return ""

    @staticmethod
    def _net_entry(parent, var):
        """颜色完全可控的输入框：只读时才有真实灰底（ttk 主题不让改底色）。"""
        return tk.Entry(
            parent, textvariable=var, width=26, relief="flat", bd=0,
            highlightthickness=1, highlightbackground="#d9d9d9",
            highlightcolor="#3b82f6", bg="#ffffff", fg="#1c1c1c",
            readonlybackground="#ededed", insertbackground="#1c1c1c",
            font=("Consolas", 10))

    def _update_ip_source(self, dhcp_override=None):
        """检测每块网卡的 IP 来源,高亮对应按钮并锁定/解锁 IP/网关/DNS 框。"""
        groups = (
            ("wifi", self.wifi_name, self.btn_wifi_dhcp, self.btn_wifi_manual,
             self.e_wifi_ip, self.e_wifi_mask, self.e_wifi_gw, self.e_wifi_dns),
            ("intra", self.intra_name, self.btn_intra_dhcp, self.btn_intra_manual,
             self.e_intra_ip, self.e_intra_mask, self.e_intra_gw, self.e_intra_dns),
        )
        for which, var, btn_dhcp, btn_manual, ip_entry, mask_entry, gw_entry, dns_entry in groups:
            name = self._adapter_name(var)
            if not name:
                continue
            mode = self.ip_modes.get(which)
            if mode == "manual":
                dhcp = False
            elif mode == "dhcp":
                dhcp = True
            elif dhcp_override and name in dhcp_override:
                dhcp = dhcp_override[name]
            else:
                dhcp = self.dhcp_cache.get(name)
            entries = (ip_entry, mask_entry, gw_entry, dns_entry)
            if dhcp is True:
                self._highlight_mode(btn_dhcp, btn_manual, dhcp_is_on=True)
                # 只读：灰底 + 灰字，一眼看出不能改（仍可选中复制）
                for entry in entries:
                    entry.configure(state="readonly", fg="#6b6b6b",
                                    readonlybackground="#ededed")
            else:
                self._highlight_mode(btn_dhcp, btn_manual, dhcp_is_on=False)
                for entry in entries:
                    entry.configure(state="normal", fg="#1c1c1c", bg="#ffffff")

    @staticmethod
    def _highlight_mode(btn_dhcp, btn_manual, dhcp_is_on):
        """高亮当前 IP 来源模式按钮。"""
        if dhcp_is_on:
            btn_dhcp.config(text="DHCP ✓")
            btn_manual.config(text="手动")
        else:
            btn_dhcp.config(text="DHCP")
            btn_manual.config(text="手动 ✓")

    @staticmethod
    def _is_already_dhcp(out, err):
        """netsh 报“已在此接口上启用 DHCP”其实是无事可做，不算失败。"""
        text = (str(out) + str(err)).casefold()
        return any(hint in text for hint in (
            "已在此接口上启用 dhcp", "dhcp 已经启用", "dhcp 已启用",
            "already enabled", "dhcp is already enabled"))

    def _set_ip_mode(self, which, use_dhcp):
        """切换某块网卡的 IP 来源:use_dhcp=True 切 DHCP,False 切手动静态。"""
        if not is_admin():
            messagebox.showerror("需要管理员权限", "请右键选择“以管理员身份运行”后重试。")
            return
        name = self._adapter_name(self.wifi_name if which == "wifi" else self.intra_name)
        if not name:
            messagebox.showwarning("提示", "请先选择网卡。")
            return

        if use_dhcp:
            # 切到 DHCP:IP/网关/DNS 全部自动获取（放后台，避免界面卡住）
            def work():
                code, out, err = run(["netsh", "interface", "ip", "set", "address",
                                      "name=" + name, "dhcp"])
                dns_result = None
                if code == 0 or self._is_already_dhcp(out, err):
                    dns_result = run(["netsh", "interface", "ipv4", "set", "dnsservers",
                                      "name=" + name, "source=dhcp"])
                return code, out, err, dns_result

            def done(result):
                code, out, err, _dns_result = result
                if code != 0 and not self._is_already_dhcp(out, err):
                    self.log_msg(f"✗ {name} 切换到 DHCP 失败: {err or out}")
                    return
                if code == 0:
                    self.log_msg(f"✓ {name} 已切换到 DHCP 自动获取(IP/网关/DNS 全自动)")
                else:
                    self.log_msg(f"  {name} 原本就是 DHCP 自动获取，无需切换")
                # 切到 DHCP 成功后，模式跟随系统
                self.ip_modes[which] = None
                self.refresh_interfaces()

            self._start_task(work, done, f"正在把 {name} 切换到 DHCP…")
            return
        else:
            # 切到手动：只解锁输入框让用户填写，点「应用 IP/网关/DNS」时再写入系统
            self.ip_modes[which] = "manual"
            self._update_ip_source()
            label = "WiFi" if which == "wifi" else "内网"
            self.log_msg(f"{label}[{name}] 已切到手动：请填写本机 IP、掩码、网关和 DNS，"
                         "再点『应用 IP/网关/DNS』。")
            return

    def auto_detect_adapters(self, first_run=False):
        """自动挑选外网/内网网卡与内网网关；网段为空时补默认私网段。"""
        self._start_task(detect_adapters,
                         lambda res: self._apply_auto_detect(res, first_run),
                         "正在自动检测网卡…")

    def _apply_auto_detect(self, result, first_run=False):
        wifi, intra, intra_gw = result
        notes = []
        if wifi and self._adapter_name(self.wifi_name) != wifi:
            self.wifi_name.set(self._display_for(wifi))
            self.ip_modes["wifi"] = None
            notes.append(f"外网={wifi}")
        if intra and self._adapter_name(self.intra_name) != intra:
            self.intra_name.set(self._display_for(intra))
            self.ip_modes["intra"] = None
            notes.append(f"内网={intra}")
        if intra_gw and self.intra_gw.get().strip() != intra_gw:
            self.intra_gw.set(intra_gw)
            notes.append(f"内网网关={intra_gw}")
        elif intra and not self.intra_gw.get().strip():
            notes.append("内网网关未识别，请手动填写")
        if not intra:
            notes.append("未找到内网网卡（插好网线后点「自动检测」）")
        if not self.get_networks():
            self.net_txt.insert("1.0", "\n".join(DEFAULT_NETWORKS))
            notes.append("内网网段=默认私网段")
        self.refresh_interfaces()
        if notes:
            prefix = "首次运行已自动填写" if first_run else "自动检测"
            self.log_msg(f"{prefix}：" + "，".join(notes))
        else:
            self.log_msg("自动检测：没有可自动填写的内容，请手动选择网卡。")

    def apply_address(self):
        """应用 IP / 网关 / DNS 设置。由「应用 IP/网关/DNS」按钮调用。

        规则:
        - DHCP 网卡:跳过(IP/网关/DNS 都自动分配,不手动设)
        - 手动网卡:设置静态 IP、掩码和网关;DNS 留空时改为 DHCP
        - 多个 DNS 使用逗号或空格分隔，按填写顺序设置
        - 单网卡模式：只应用「内网（网线）」那一列的网卡
        """
        if not is_admin():
            messagebox.showerror("需要管理员权限", "请右键选择“以管理员身份运行”后重试。")
            return
        wifi_name = self._adapter_name(self.wifi_name)
        intra_name = self._adapter_name(self.intra_name)
        single = self.single_mode.get()
        if single and not intra_name:
            messagebox.showwarning("提示", "请先选择要修改的网卡。")
            return
        if not single and wifi_name and intra_name and wifi_name.casefold() == intra_name.casefold():
            messagebox.showerror("网卡选择错误", "外网网卡和内网网卡不能是同一块网卡。")
            return
        self.log_rule("应用 IP / 网关 / DNS 设置")

        if single:
            configs = [
                ("intra", "网卡", intra_name, self.intra_ip.get(),
                 self.intra_mask.get(), self.intra_gw.get(), self.intra_dns.get()),
            ]
        else:
            configs = [
                ("wifi", "WiFi", wifi_name, self.wifi_ip.get(),
                 self.wifi_mask.get(), self.wifi_gw.get(), self.wifi_dns.get()),
                ("intra", "内网", intra_name, self.intra_ip.get(),
                 self.intra_mask.get(), self.intra_gw.get(), self.intra_dns.get()),
            ]
        modes = {which: self.ip_modes.get(which) for which, *_ in configs}

        def work():
            logs = []
            masks = {}
            resets = []
            skipped = []
            for which, label, name, ip_raw, mask_raw, gw_raw, dns_raw in configs:
                if not name:
                    continue
                # DHCP 网卡:IP/网关/DNS 全自动,跳过手动设置（最后合并成一行提示）
                # 用户点过「手动」的网卡即使系统当前仍是 DHCP，也按手动值写入
                if modes.get(which) != "manual" and get_dhcp_enabled(name) is True:
                    skipped.append(f"{label}[{name}]")
                    continue
                ip_val = ip_raw.strip()
                mask_val = normalize_mask(mask_raw)
                gw_val = gw_raw.strip()
                if not _looks_like_ip(ip_val):
                    logs.append(f"  ✗ {label}[{name}]: 本机 IP 必须填写(手动网卡)")
                    continue
                if not mask_val:
                    logs.append(f"  ✗ {label}[{name}]: 子网掩码无效，可填写 /24、24 或 255.255.255.0")
                    continue
                if not _looks_like_ip(gw_val):
                    logs.append(f"  ✗ {label}[{name}]: 网关必须填写(手动网卡)")
                    continue

                # 设置静态 IP + 掩码 + 网关
                code, out, err = run(["netsh", "interface", "ip", "set", "address",
                                      "name=" + name, "static", ip_val,
                                      mask_val, gw_val])
                if code == 0:
                    masks[which] = mask_val
                    logs.append(f"  ✓ {label}[{name}]: IP={ip_val} 掩码={mask_val} 网关={gw_val}")
                else:
                    logs.append(f"  ✗ {name} 设置 IP/网关失败: {err or out}")
                    continue

                # 设置 DNS:留空时自动获取；非空但含非法地址时不修改现有 DNS。
                dns_clean = dns_raw.strip()
                dns_list = [d.strip() for d in dns_clean.replace(",", " ").split() if d.strip()]
                invalid_dns = [d for d in dns_list if not _looks_like_ip(d)]
                valid_dns = list(dict.fromkeys(d for d in dns_list if _looks_like_ip(d)))

                if invalid_dns:
                    logs.append(f"  ✗ {label}[{name}]: DNS 地址无效，未修改: {', '.join(invalid_dns)}")
                elif not valid_dns:
                    code, out, err = run(["netsh", "interface", "ipv4", "set", "dnsservers",
                                          "name=" + name, "source=dhcp"])
                    if code == 0:
                        logs.append(f"  {label}[{name}]: DNS 留空 → 已设为自动分配")
                    else:
                        logs.append(f"  ✗ {name} 设 DNS 自动失败: {err or out}")
                else:
                    first = valid_dns[0]
                    code, out, err = run(["netsh", "interface", "ipv4", "set", "dnsservers",
                                          "name=" + name, "source=static", "address=" + first,
                                          "validate=no"])
                    if code != 0:
                        logs.append(f"  ✗ {name} 设置首选 DNS {first} 失败: {err or out}")
                        continue
                    logs.append(f"  ✓ {label}[{name}]: 首选 DNS={first}")
                    for i, ip in enumerate(valid_dns[1:], start=2):
                        cmd = ["netsh", "interface", "ipv4", "add", "dnsservers",
                               "name=" + name, "address=" + ip, "index=" + str(i), "validate=no"]
                        code, out, err = run(cmd)
                        if code == 0:
                            logs.append(f"  ✓ {label}[{name}]: 备用 DNS {i - 1}={ip}")
                        else:
                            logs.append(f"  ✗ {name} 设 DNS {ip} 失败: {err or out}")

                # 写入手动值成功后，模式回到跟随系统
                resets.append(which)

            if skipped:
                logs.append("  " + "、".join(skipped) + " 都是 DHCP 自动获取，跳过手动设置")
            return logs, masks, resets

        def done(result):
            logs, masks, resets = result
            for line in logs:
                self.log_msg(line)
            for which, mask_val in masks.items():
                (self.wifi_mask if which == "wifi" else self.intra_mask).set(mask_val)
            for which in resets:
                self.ip_modes[which] = None
            self.save()

        self._start_task(work, done, "正在应用 IP / 网关 / DNS…")

    def auto_detect_networks(self):
        """从系统路由表识别「走内网网关」的网段,合并到文本框(只去重,保留子集)。"""
        intra_gw = self.intra_gw.get()
        if not intra_gw:
            messagebox.showwarning("提示", "请先填内网网关(或点刷新自动填充)。")
            return
        existing = self.get_networks()

        def work():
            routes = get_intra_routes(intra_gw)
            if not routes:
                return None
            scanned = [r["cidr"] for r in routes if r["dest"] != "0.0.0.0"]
            merged = []
            seen = set()
            for n in scanned + existing:
                if n not in seen:
                    seen.add(n)
                    merged.append(n)
            return self._sort_networks(merged)

        def done(merged):
            if merged is None:
                self.log_msg("未在路由表里找到匹配内网网关的路由。")
                return
            self.net_txt.delete("1.0", "end")
            self.net_txt.insert("1.0", "\n".join(merged))
            self.update_net_info()
            self.log_msg("已合并内网网段(仅去重+排序):\n  " + "\n  ".join(merged))
            self.save()

        self._start_task(work, done, "正在识别内网网段…")

    def fill_three_big_networks(self):
        """快速追加 RFC 1918 三个私网大段(与已有内容合并,只去重,统一排序)。"""
        three = DEFAULT_NETWORKS
        existing = self.get_networks()
        merged = []
        seen = set()
        for n in three + existing:
            if n not in seen:
                seen.add(n)
                merged.append(n)
        merged = self._sort_networks(merged)
        self.net_txt.delete("1.0", "end")
        self.net_txt.insert("1.0", "\n".join(merged))
        self.update_net_info()
        self.log_msg("已追加三个内网大段(仅去重+排序):\n  " + "\n  ".join(merged))
        self.save()

    def get_networks(self):
        """读取网段文本框,返回规范化后的 CIDR 列表(去重、裸IP自动补/32)。"""
        raw = self.net_txt.get("1.0", "end")
        nets = []
        seen = set()
        for line in raw.replace(",", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            # 规范化为标准 CIDR(裸 IP 自动补 /32,去掉歧义)
            norm = self._normalize_cidr(line)
            if norm is None:
                # 完全非法的输入,保留原样以便用户看到并修正
                if line not in seen:
                    seen.add(line)
                    nets.append(line)
                continue
            if norm in seen:
                continue
            seen.add(norm)
            nets.append(norm)
        return nets

    @staticmethod
    def _normalize_cidr(text):
        """把输入规范化为标准 CIDR 字符串;裸 IP 补 /32;非法返回 None。"""
        try:
            net = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            return None
        return str(net)

    @staticmethod
    def _sort_networks(nets):
        """排序:按掩码从宽到窄(前缀长度从小到大 = 大段在前,精确IP在后)。"""
        def key(n):
            try:
                net = ipaddress.ip_network(n.strip(), strict=False)
                return (net.prefixlen, str(net.network_address))
            except ValueError:
                return (999, n)
        return sorted(nets, key=key)

    def enable_selected_adapter(self, which):
        """启用或重启所选网卡：普通禁用直接启用，设备异常（如 Code 43）则重启设备。"""
        if not is_admin():
            messagebox.showerror("需要管理员权限", "启用网卡需要管理员权限，请以管理员身份运行后重试。")
            return
        var = self.wifi_name if which == "wifi" else self.intra_name
        name = self._adapter_name(var)
        if not name:
            messagebox.showwarning("提示", "请先选择网卡。")
            return
        adapter = self.adapter_info.get(name, {})
        status = adapter.get("status", "未知")
        self.log_rule("网卡启用 / 重启")
        if status == "已连接":
            self.log_msg(f"  - {name} 已经是「已连接」，无需启用。")
            return
        if status == "设备不在位":
            self.log_msg(f"  - {name} 设备不在位：硬件没被系统识别，需先在设备管理器排查。")
            return
        if status.startswith("设备异常"):
            self.log_msg(f"重启网卡 {name}（当前：{status}）...")
            def work():
                return restart_adapter(name, adapter.get("instance_id", ""))
        else:
            self.log_msg(f"启用网卡 {name}（当前：{status}）...")
            def work():
                return enable_adapter(name)

        def done(result):
            code, out, err = result
            if code == 0:
                self.log_msg("  ✓ 已下发命令，2 秒后自动刷新网卡列表")
                self.root.after(2000, self.refresh_interfaces)
            else:
                self.log_msg(f"  ✗ 操作失败：{err or out}")
                self.log_msg("    反复失败时，请到设备管理器对该网卡禁用再启用，或关机断电后重启。")

        self._start_task(work, done, "正在操作网卡…")

    def enable(self):
        """开启分流。"""
        if not is_admin():
            messagebox.showerror("需要管理员权限", "请右键选择“以管理员身份运行”后重试。")
            return
        wifi = self._adapter_name(self.wifi_name)
        intra = self._adapter_name(self.intra_name)
        if not wifi or not intra:
            messagebox.showwarning("提示", "请先选择外网网卡和内网网卡。")
            return
        if wifi.casefold() == intra.casefold():
            messagebox.showerror("网卡选择错误", "外网网卡和内网网卡不能是同一块网卡。")
            return
        if self.managed_routes:
            messagebox.showwarning("提示", "本工具已有正在管理的路由，请先关闭分流再重新开启。")
            return
        intra_gw = self.intra_gw.get()
        if not _looks_like_ip(intra_gw):
            messagebox.showwarning("提示", "请填写有效的内网网关。")
            return

        nets = self.get_networks()
        if not nets:
            messagebox.showwarning("提示", "请填写至少一个内网网段(或点“自动识别”按钮)。")
            return
        invalid_nets = [net for net in nets if cidr_to_mask(net) is None]
        if invalid_nets:
            messagebox.showerror("网段格式错误", "请修正以下网段:\n" + "\n".join(invalid_nets))
            return

        def work():
            wifi_idx = get_if_index(wifi)
            intra_idx = get_if_index(intra)
            if wifi_idx is None or intra_idx is None:
                return {"error": "无法取得所选网卡的接口索引，请刷新网卡后重试。"}
            logs = []
            # 1) 保存原始跃点设置，再让 WiFi 默认路由优先。
            metric_state = get_interface_metric_state(wifi_idx)
            code, out, err = set_interface_metric(wifi_idx, 10)
            if code == 0:
                logs.append("已设置 WiFi 默认路由优先(跃点 10)")
            else:
                logs.append(f"✗ 设置 WiFi 跃点失败: {err or out}")

            # 2) 只记录本工具实际新建的路由；已存在路由绝不纳入删除清单。
            effective = 0
            added = 0
            new_routes = []
            for net in nets:
                if route_exists(net, intra_gw):
                    logs.append(f"  - 路由 {net} -> {intra_gw} 已存在，保留但不接管")
                    effective += 1
                    continue
                code, out, err = add_route(net, intra_gw, intra_idx)
                if code == 0:
                    logs.append(f"  ✓ 添加内网路由 {net} -> {intra_gw}")
                    new_routes.append({
                        "cidr": net,
                        "gateway": intra_gw,
                        "if_index": intra_idx,
                    })
                    effective += 1
                    added += 1
                else:
                    low = (out + err).lower()
                    if "already exists" in low or "已存在" in low or "对象已存在" in low:
                        logs.append(f"  - 路由 {net} 已存在，但不是本工具新建，不接管")
                        effective += 1
                    else:
                        logs.append(f"  ✗ 添加 {net} 失败: {err or out}")

            if effective == len(nets):
                status = "已开启"
            elif effective:
                status = "部分生效"
            else:
                status = "开启失败"
                if metric_state:
                    code, out, err = restore_interface_metric(
                        metric_state.get("if_index"), metric_state)
                    if code == 0:
                        logs.append("未添加任何路由，已自动恢复 WiFi 原始跃点")
                        metric_state = None
                    else:
                        logs.append(f"✗ 自动恢复 WiFi 跃点失败: {err or out}")
            logs.append(f"完成：{effective}/{len(nets)} 条路由生效，其中本工具新建 {added} 条。")
            return {
                "title": f"开启分流 —— WiFi[{wifi}] idx={wifi_idx}  内网[{intra}] idx={intra_idx}",
                "logs": logs,
                "status": status,
                "new_routes": new_routes,
                "metric_state": metric_state,
            }

        def done(result):
            if result.get("error"):
                if self._closing:
                    self.log_msg(f"接口错误：{result['error']}")
                else:
                    messagebox.showerror("接口错误", result["error"])
                return
            self.log_rule(result["title"])
            for line in result["logs"]:
                self.log_msg(line)
            self.managed_routes.extend(result["new_routes"])
            self.wifi_metric_state = result["metric_state"]
            self.status_var.set(result["status"])
            self.save()

        self._start_task(work, done, "正在开启分流…")

    def disable(self):
        if not is_admin():
            messagebox.showerror("需要管理员权限", "请右键选择“以管理员身份运行”后重试。")
            return
        self.log_rule("关闭分流 —— 删除本次开启时添加的内网路由")

        items = list(self.managed_routes)
        metric_state = self.wifi_metric_state

        def work():
            logs = []
            deleted = 0
            failed = []
            if not items:
                logs.append("没有本工具新建的路由记录，不删除系统或其他软件的路由。")
            for item in items:
                if not isinstance(item, dict):
                    logs.append("  - 忽略旧版本的不安全路由记录")
                    continue
                net = item.get("cidr", "")
                gateway = item.get("gateway")
                if_index = item.get("if_index")
                code, out, err = del_route(net, gateway, if_index)
                if code == 0:
                    logs.append(f"  ✓ 精确删除路由 {net} -> {gateway} if={if_index}")
                    deleted += 1
                else:
                    low = (out + err).lower()
                    if "找不到" in low or "not found" in low or "cannot find" in low:
                        logs.append(f"  - 路由 {net} 已不存在,跳过")
                    else:
                        logs.append(f"  ✗ 删除 {net} 失败: {err or out}")
                        failed.append(item)
            metric_cleared = False
            if metric_state:
                wifi_idx = metric_state.get("if_index")
                code, out, err = restore_interface_metric(wifi_idx, metric_state)
                if code == 0:
                    logs.append("✓ 已恢复 WiFi 原始跃点设置")
                    metric_cleared = True
                else:
                    logs.append(f"✗ 恢复 WiFi 跃点失败: {err or out}")
            logs.append(f"完成:共删除 {deleted} 条本工具创建的内网路由。")
            return logs, failed, metric_cleared

        def done(result):
            logs, failed, metric_cleared = result
            for line in logs:
                self.log_msg(line)
            self.managed_routes = failed
            if metric_cleared:
                self.wifi_metric_state = None
            self.status_var.set("已关闭" if not failed else "关闭不完整")
            self.save()

        self._start_task(work, done, "正在关闭分流…")

    def test_connection(self):
        """显示系统选路，并使用对应源 IP ping 内网网关和外网 DNS。"""
        self.log_rule("测试连接")

        intra_gw = self.intra_gw.get()
        tests = [
            ("内网网关", intra_gw, self.intra_ip.get(), self._adapter_name(self.intra_name)),
            ("外网 DNS", "223.5.5.5", self.wifi_ip.get(), self._adapter_name(self.wifi_name)),
        ]

        def work():
            logs = []
            for label, target, source_ip, expected_name in tests:
                if not _looks_like_ip(target):
                    logs.append(f"  - {label}: 未填写有效目标，跳过")
                    continue
                selected = find_best_route(target)
                if selected:
                    logs.append(
                        f"  {label}选路: {target} -> {selected.get('interface')} "
                        f"(源IP {selected.get('source')}, 网关 {selected.get('gateway')}, "
                        f"路由 {selected.get('prefix')})"
                    )
                    if expected_name and str(selected.get("interface", "")).casefold() != expected_name.casefold():
                        logs.append(f"    ! 实际接口与界面选择的 [{expected_name}] 不一致")
                cmd = ["ping", "-4", "-n", "2", "-w", "2000"]
                if _looks_like_ip(source_ip):
                    cmd += ["-S", source_ip]
                else:
                    logs.append("    ! 缺少有效源 IP，本次 ping 无法绑定指定网卡")
                code, out, _ = run(cmd + [target])
                ok = code == 0 and "ttl=" in out.lower()
                logs.append(f"    {'✓ 可达' if ok else '✗ 不可达'}" +
                            (f"（绑定源 IP {source_ip}）" if _looks_like_ip(source_ip) else ""))
            return logs

        def done(logs):
            for line in logs:
                self.log_msg(line)

        self._start_task(work, done, "正在测试连接（约几秒）…")

    @staticmethod
    def _disp_width(s):
        """计算字符串的显示宽度:中文字符算 2,ASCII 算 1。"""
        w = 0
        for ch in s:
            w += 2 if ord(ch) > 127 else 1
        return w

    @staticmethod
    def _pad(s, width):
        """按显示宽度右侧补齐到 width。"""
        return s + " " * (width - App._disp_width(s))

    @staticmethod
    def _format_routes_text(routes):
        """把解析后的路由列表格式化成对齐的纯文本。"""
        headers = ["网络目标", "网络掩码", "网关", "接口", "跃点数"]
        widths = [16, 16, 16, 16, 8]
        lines = []
        lines.append("  ".join(App._pad(h, w) for h, w in zip(headers, widths)))
        lines.append("  ".join("-" * w for w in widths))
        for r in routes:
            row = [r["dest"], r["mask"], r["gateway"], r["interface"], r["metric"]]
            lines.append("  ".join(App._pad(c, w) for c, w in zip(row, widths)))
        return "\n".join(lines)

    def _cmd_output(self, key):
        """根据命令 key 返回要显示的文本。"""
        def command_result(code, out, err):
            if code == 0:
                return out or "命令执行成功，但没有输出。"
            detail = err or out or "系统没有返回详细错误。"
            low = detail.casefold()
            if "requires elevation" in low or "需要提升" in detail or "管理员" in detail:
                return (
                    "执行失败：该命令需要管理员权限。\n"
                    "请关闭工具，然后右键选择“以管理员身份运行”。\n\n"
                    f"系统返回：{detail}"
                )
            return f"执行失败（退出码 {code}）：\n{detail}"

        if key == "route":
            routes = list_routes()
            if not routes:
                return "无法读取路由表,请以管理员身份运行后再试。"
            return self._format_routes_text(routes)
        if key == "ipconfig":
            code, out, err = run(["ipconfig", "/all"])
            return command_result(code, out, err)
        if key == "interfaces":
            code, out, err = run(["netsh", "interface", "ipv4", "show", "interfaces"])
            return command_result(code, out, err)
        if key == "config":
            code, out, err = run(["netsh", "interface", "ip", "show", "config"])
            return command_result(code, out, err)
        if key == "dns_cache":
            code, out, err = run(["ipconfig", "/displaydns"])
            return command_result(code, out, err)
        return "未知命令"

    def show_route_table(self):
        """弹窗:常用网络命令查看器(路由表/ipconfig/网卡接口 等),可自由选择复制。"""
        win = tk.Toplevel(self.root)
        win.title("常用命令查看器")
        win.geometry("860x560")

        # 顶部:命令选择下拉框 + 说明
        top = ttk.Frame(win)
        top.pack(fill="x", padx=8, pady=6)

        commands = [
            ("路由表 (route print)", "route"),
            ("完整 IP 配置 (ipconfig /all)", "ipconfig"),
            ("网卡接口列表 (netsh ... interfaces)", "interfaces"),
            ("各网卡详细配置 (netsh ... config)", "config"),
            ("DNS 解析缓存 (ipconfig /displaydns)", "dns_cache"),
        ]
        self.cmd_var = tk.StringVar(value=commands[0][0])

        ttk.Label(top, text="选择命令:").pack(side="left")
        combo = ttk.Combobox(top, textvariable=self.cmd_var, state="readonly",
                             values=[c[0] for c in commands], width=42)
        combo.pack(side="left", padx=6)

        # 文本显示区
        txt = tk.Text(win, font=("Consolas", 10), wrap="none", state="normal",
                      relief="flat", background="#ffffff", foreground="#1c1c1c",
                      highlightthickness=1, highlightbackground="#d9d9d9")
        txt.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(win, command=txt.yview)
        sb.pack(side="right", fill="y")
        txt.configure(yscrollcommand=sb.set)

        def render(*_):
            # 找到当前选中的命令 key
            label = self.cmd_var.get()
            key = next((key for item_label, key in commands if item_label == label), "route")
            if self._task_running or self._closing:
                self.log_msg("当前有操作正在进行，请稍候再查看命令输出。")
                return
            txt.configure(state="normal")
            txt.delete("1.0", "end")
            txt.insert("1.0", "正在读取…")
            txt.configure(state="disabled")

            def work():
                return self._cmd_output(key)

            def done(output):
                try:
                    exists = win.winfo_exists()
                except tk.TclError:
                    exists = False
                if not exists:
                    return
                txt.configure(state="normal")
                txt.delete("1.0", "end")
                txt.insert("1.0", output)
                txt.configure(state="disabled")

            self._start_task(work, done, "正在读取命令输出…")

        combo.bind("<<ComboboxSelected>>", render)
        render()

    def update_net_info(self):
        """实时显示网段文本框里每个网段的覆盖范围,并实时保存。"""
        nets = self.get_networks()
        self.net_info.configure(state="normal")
        self.net_info.delete("1.0", "end")
        if nets:
            lines = [describe_network(n) for n in nets]
            self.net_info.insert("1.0", "\n".join(lines))
        self.net_info.configure(state="disabled")
        self._schedule_save()

    def save(self):
        """实时保存当前配置到文件(无弹窗)。"""
        cfg = {
            "wifi_name": self._adapter_name(self.wifi_name),
            "intra_name": self._adapter_name(self.intra_name),
            "wifi_gw": self.wifi_gw.get(),
            "intra_gw": self.intra_gw.get(),
            "wifi_ip": self.wifi_ip.get(),
            "intra_ip": self.intra_ip.get(),
            "wifi_mask": self.wifi_mask.get(),
            "intra_mask": self.intra_mask.get(),
            "wifi_dns": self.wifi_dns.get(),
            "intra_dns": self.intra_dns.get(),
            "networks": self.get_networks(),
            "managed_routes": getattr(self, "managed_routes", []),
            "wifi_metric_state": getattr(self, "wifi_metric_state", None),
        }
        save_cfg(cfg)

    def restore_cfg(self):
        cfg = load_cfg()
        if not cfg:
            # 首次运行（别人第一次打开）：先填默认私网网段，再自动挑网卡
            self.net_txt.insert("1.0", "\n".join(DEFAULT_NETWORKS))
            self.update_net_info()
            self.auto_detect_adapters(first_run=True)
            return True
        self.wifi_name.set(cfg.get("wifi_name", ""))
        self.intra_name.set(cfg.get("intra_name", ""))
        # 配置里存真实网卡名；若该网卡已禁用/异常，换成带状态后缀的显示名
        self.wifi_name.set(self._display_for(self.wifi_name.get()))
        self.intra_name.set(self._display_for(self.intra_name.get()))
        self.wifi_gw.set(cfg.get("wifi_gw", ""))
        self.intra_gw.set(cfg.get("intra_gw", ""))
        self.wifi_ip.set(cfg.get("wifi_ip", ""))
        self.intra_ip.set(cfg.get("intra_ip", ""))
        self.wifi_mask.set(cfg.get("wifi_mask", ""))
        self.intra_mask.set(cfg.get("intra_mask", ""))
        self.wifi_dns.set(cfg.get("wifi_dns", ""))
        self.intra_dns.set(cfg.get("intra_dns", ""))
        nets = cfg.get("networks", [])
        if nets:
            self.net_txt.insert("1.0", "\n".join(nets))
        # 仅接受新版的精确路由记录；旧版字符串记录无法证明归属，必须忽略。
        raw_routes = cfg.get("managed_routes", [])
        self.managed_routes = [
            item for item in raw_routes
            if isinstance(item, dict)
            and cidr_to_mask(str(item.get("cidr", ""))) is not None
            and _looks_like_ip(str(item.get("gateway", "")))
            and isinstance(item.get("if_index"), int)
        ]
        metric_state = cfg.get("wifi_metric_state")
        self.wifi_metric_state = (
            metric_state
            if isinstance(metric_state, dict) and isinstance(metric_state.get("if_index"), int)
            else None
        )

        wifi_real = self._adapter_name(self.wifi_name)
        intra_real = self._adapter_name(self.intra_name)
        if wifi_real and wifi_real.casefold() == intra_real.casefold():
            self.intra_name.set("")
            self.intra_ip.set("")
            self.intra_mask.set("")
            self.intra_gw.set("")
            self.intra_dns.set("")
            self.log_msg("检测到旧配置把内外网设为同一网卡，已清空内网网卡，请重新选择。")
        if self.managed_routes or self.wifi_metric_state:
            self.status_var.set("检测到上次未关闭")
        return False


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
