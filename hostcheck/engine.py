"""规则引擎：对只读快照运行已实现规则，输出发现列表与逐条规则命中情况。

移植自 Go 版 internal/core/{evaluate,hosts,pathutil,taskxml}.go，判定口径保持一致。
"""
import re
import urllib.parse
import xml.etree.ElementTree as ET

from . import rules, trust_baseline

RE_ENCODED = re.compile(r"(?i)(-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{16,})")
RE_HIDDEN = re.compile(r"(?i)(-w(?:indowstyle)?\s+hidden|\s-hidden\b|windowstyle\s+hidden)")
RE_PS = re.compile(r"(?i)\b(powershell|pwsh)(\.exe)?\b")
RE_SCRIPT_HOST = re.compile(r"(?i)\b(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd)(\.exe)?\b")
RE_SCRIPT_START = re.compile(r"(?i)^\s*\"?([a-z]:)?[^\"]*\b(powershell|pwsh|wscript|cscript|mshta|cmd)(\.exe)?\b")
RE_DL = re.compile(r"(?i)(frombase64string|downloadstring|invoke-expression|\biex\b|net\.webclient|start-bitstransfer|bitsadmin|certutil\s+-urlcache)")
RE_HIDDEN_SCRIPT = re.compile(r"(?i)\b(mshta|regsvr32)\b.*(https?://|scrobj)")
RE_DRIVE_ROOT = re.compile(r"^[a-z]:\\?$")
RE_URL_ARG = re.compile(r"https?://[^\s\"'>]+", re.I)

# R-07：Windows 家庭版没有远程桌面主机功能，EditionID 比较不区分大小写
WINDOWS_HOME_EDITION_IDS = frozenset({
    "core", "coresinglelanguage", "corecountryspecific", "coren",
})

# R-15：浏览器主页 / 启动页 / 默认搜索允许的主流域名（含常见门户与浏览器内置页）
BROWSER_OK_SUFFIXES = (
    "google.com", "google.com.hk", "google.cn", "bing.com", "baidu.com",
    "so.com", "sogou.com", "sm.cn", "quark.cn", "yandex.ru", "yandex.com", "ya.ru",
    "duckduckgo.com", "startpage.com", "yahoo.com", "ecosia.org", "naver.com", "daum.net",
    "msn.com", "msn.cn", "microsoft.com", "live.com", "hao123.com", "hao.360.cn",
    "hao.360.com", "2345.com", "360.cn", "toutiao.com", "bytedance.com", "firefox.com",
    "mozilla.org", "opera.com", "brave.com", "vivaldi.com", "163.com", "qq.com",
    "sina.com.cn", "sohu.com", "ifeng.com",
)
BROWSER_TARGET_NAMES = {
    "msedge.exe", "chrome.exe", "firefox.exe", "360se.exe", "360chrome.exe",
    "qqbrowser.exe", "sogouexplorer.exe", "ucbrowser.exe", "brave.exe",
    "opera.exe", "vivaldi.exe",
}


def browser_url_ok(url):
    """判断浏览器主页 / 启动页 / 默认搜索地址是否属于允许的主流范围。"""
    u = (url or "").strip()
    if not u:
        return True
    l = u.lower()
    if l.startswith(("about:", "chrome://", "edge://", "microsoft-edge:", "chrome-search:",
                     "view-source:", "data:", "javascript:", "chrome-extension://")):
        return True
    try:
        host = (urllib.parse.urlparse(u).hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    return any(host == s or host.endswith("." + s) for s in BROWSER_OK_SUFFIXES)


def cert_short_name(subject):
    """从证书 Subject 中提取 CN 作为展示名。"""
    s = (subject or "").strip()
    m = re.search(r"(?:^|,\s*)CN=([^,]+)", s)
    if m:
        return m.group(1).strip().strip('"')
    return trunc_runes(s, 46)

SENSITIVE_DIR_KEYS = ["\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\", "\\desktop\\", "\\users\\"]
WRITABLE_DIR_KEYS = ["\\temp\\", "\\appdata\\", "\\users\\public\\", "\\downloads\\", "\\desktop\\", "\\users\\", "\\wpscloudfiles\\"]

TRIGGER_LABELS = {
    "BootTrigger": "系统启动时",
    "LogonTrigger": "用户登录时",
    "TimeTrigger": "指定时间",
    "CalendarTrigger": "按日历计划",
    "DailyTrigger": "每日",
    "WeeklyTrigger": "每周",
    "MonthlyTrigger": "每月",
    "RegistrationTrigger": "任务注册时",
    "IdleTrigger": "系统空闲时",
    "EventTrigger": "事件触发时",
    "SessionStateChangeTrigger": "会话状态变化时",
}

# ---------- 路径判定 ----------


def is_sensitive_path(p):
    """判断路径是否位于普通用户可写的目录（用于 Defender 排除项判断）。"""
    l = (p or "").strip().lower()
    l = l.rstrip("\\") + "\\"
    if l == "\\":
        return False
    if RE_DRIVE_ROOT.match(l.rstrip("\\")):
        return True
    if l == "c:\\":
        return True
    return any(k in l for k in SENSITIVE_DIR_KEYS)


def is_user_writable_path(p):
    """判断一个绝对路径是否位于普通用户可写目录。"""
    l = (p or "").strip().lower()
    if l == "":
        return False
    l = l.rstrip("\\") + "\\"
    if RE_DRIVE_ROOT.match(l.rstrip("\\")):
        return True
    return any(k in l for k in WRITABLE_DIR_KEYS)


def split_exe(cmd):
    """从命令行或 ImagePath 中拆出可执行文件路径与剩余参数。"""
    cmd = (cmd or "").strip()
    if cmd == "":
        return "", ""
    if cmd[0] == '"':
        j = cmd.find('"', 1)
        if j >= 0:
            exe = cmd[1:j]
            rest = cmd[j + 1:].strip()
            return exe, rest
    l = cmd.lower()
    cut = -1
    for ext in (".exe", ".com", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".msi", ".scr", ".dll"):
        start = 0
        while True:
            i = l.find(ext, start)
            if i < 0:
                break
            j = i + len(ext)
            if j == len(l) or l[j] in (" ", "\t", ","):
                if cut < 0 or j < cut:
                    cut = j
                break
            start = i + 1
    if cut > 0:
        return cmd[:cut].strip(), cmd[cut:].strip()
    m = re.search(r"[ \t]", cmd)
    if m and m.start() > 0:
        return cmd[:m.start()], cmd[m.start():].strip()
    return cmd, ""


def normalize_exe_path(p, system_root, expand):
    """处理服务 ImagePath 中的 \\SystemRoot\\、System32\\、\\??\\ 等写法。"""
    s = (p or "").strip()
    if s == "":
        return ""
    if expand is not None:
        s = expand(s)
    l = s.lower()
    root = (system_root or "").rstrip("\\")
    if l.startswith("\\systemroot\\"):
        s = root + s[len("\\systemroot"):]
    elif l.startswith("systemroot\\"):
        s = root + "\\" + s[len("systemroot\\"):]
    elif l.startswith("\\??\\"):
        s = s[4:]
        if s.lower().startswith("\\systemroot\\"):
            s = root + s[len("\\systemroot"):]
    elif l.startswith("system32\\"):
        s = root + "\\" + s
    if expand is not None:
        s = expand(s)
    return s


# ---------- hosts ----------


def _looks_like_ip(s):
    if not s:
        return False
    if ":" in s:
        return all(c == ":" or c == "." or c.isdigit() or c in "abcdefABCDEF" for c in s)
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if len(p) == 0 or len(p) > 3 or not p.isdigit():
            return False
    return True


def parse_hosts(data):
    """解析 hosts 文件内容，返回所有非注释的映射条目。"""
    if data.startswith("\ufeff"):
        data = data[1:]
    out = []
    for raw in data.split("\n"):
        line = raw.split("#", 1)[0]
        fields = line.split()
        if len(fields) < 2:
            continue
        ip = fields[0]
        if not _looks_like_ip(ip):
            continue
        for h in fields[1:]:
            out.append({"ip": ip, "host": h})
    return out


def is_default_host_entry(e):
    host = e.get("host", "").rstrip(".").lower()
    if host in ("localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost",
                "ip6-loopback", "ip6-localnet", "ip6-mcastprefix"):
        return True
    return e.get("ip", "") in ("127.0.0.1", "::1")


# ---------- 计划任务 XML ----------


def _decode_utf16(b, little):
    n = len(b) // 2
    raw = b[: n * 2]
    text = raw.decode("utf-16-le" if little else "utf-16-be", errors="replace")
    return text.rstrip("\x00")


def decode_text(b):
    """把 Windows 任务 XML 等可能为 UTF-16（带或不带 BOM）的字节解码为字符串。"""
    if len(b) >= 2:
        if b[0] == 0xFF and b[1] == 0xFE:
            return _decode_utf16(b[2:], True)
        if b[0] == 0xFE and b[1] == 0xFF:
            return _decode_utf16(b[2:], False)
    if len(b) >= 3 and b[0] == 0xEF and b[1] == 0xBB and b[2] == 0xBF:
        return b[3:].decode("utf-8", errors="replace")
    n = min(len(b), 16)
    zero_even = zero_odd = letters = 0
    for i in range(n):
        if i % 2 == 0 and b[i] == 0:
            zero_even += 1
        if i % 2 == 1 and b[i] == 0:
            zero_odd += 1
        if i % 2 == 1 and b[i] != 0:
            letters += 1
    if n >= 8 and zero_even > n // 4:
        return _decode_utf16(b, False)
    if n >= 8 and zero_odd > n // 4 and letters == 0:
        return _decode_utf16(b, True)
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return _decode_utf16(b, True)


def _local(tag):
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _child(elem, *names):
    if elem is None:
        return None
    for c in elem:
        if _local(c.tag) in names:
            return c
    return None


def _children(elem, *names):
    if elem is None:
        return []
    return [c for c in elem if _local(c.tag) in names]


def _text(elem):
    if elem is None or elem.text is None:
        return ""
    return elem.text.strip()


def parse_task_xml(text):
    """解析单个任务 XML，返回任务动作、触发器等信息；解析失败抛异常。"""
    text = (text or "").strip()
    if text == "":
        raise ValueError("空任务文件")
    # 已由 decode_text 解码为 Unicode，先去掉 XML 声明避免编码声明冲突
    cleaned = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1).strip()
    root = ET.fromstring(cleaned)
    out = {"date": "", "author": "", "userId": "", "runLevel": "", "hidden": False,
           "triggers": [], "actions": []}
    reg = _child(root, "RegistrationInfo")
    if reg is not None:
        out["date"] = _text(_child(reg, "Date"))
        out["author"] = _text(_child(reg, "Author"))
    principals = _child(root, "Principals")
    if principals is not None:
        p = _child(principals, "Principal")
        if p is not None:
            out["userId"] = _text(_child(p, "UserId"))
            out["runLevel"] = _text(_child(p, "RunLevel"))
    settings = _child(root, "Settings")
    if settings is not None:
        out["hidden"] = _text(_child(settings, "Hidden")).lower() == "true"
    actions = _child(root, "Actions")
    if actions is not None:
        for e in _children(actions, "Exec"):
            out["actions"].append({"command": _text(_child(e, "Command")),
                                   "arguments": _text(_child(e, "Arguments"))})
        for c in _children(actions, "ComHandler"):
            out["actions"].append({"command": "COM:" + _text(_child(c, "ClassId")), "arguments": ""})
        # Go 版先 Exec 后 ComHandler，遍历顺序一致
    triggers = _child(root, "Triggers")
    if triggers is not None:
        names = []
        seen = set()
        for child in list(triggers):
            name = _local(child.tag)
            if not name.endswith("Trigger"):
                continue
            label = TRIGGER_LABELS.get(name) or name[:-len("Trigger")]
            if label not in seen:
                seen.add(label)
                names.append(label)
        out["triggers"] = names
    return out


# ---------- 小工具 ----------


def scan_time_of(snap):
    t = snap.get("collectedAt", "") or ""
    if len(t) >= 16 and t[10] in (" ", "T"):
        return t[11:16]
    return t


def sig_text(sig):
    return {
        "valid": "有效",
        "untrusted": "签名不受信任",
        "unsigned": "无签名",
        "missing": "未找到文件",
        "unknown": "未能验证",
        "": "未验证",
    }.get(sig, sig)


def trunc_runes(s, n):
    s = (s or "").strip()
    if len(s) <= n:
        return s
    return s[:n] + "…"


def _is_valid_sig(s):
    return s == "valid"


def _exe_or_unknown(p):
    if not (p or "").strip():
        return "未能解析目标路径"
    return p


def _yes_no(b):
    return "是" if b else "否"


def _or_dash(s):
    if not (s or "").strip():
        return "—"
    return s


def _first_non_empty(a, b):
    if (a or "").strip():
        return a
    return b


def _append_unique(dst, *items):
    for it in items:
        if it not in dst:
            dst.append(it)
    return dst


def _trunc_list(lst, n):
    return lst if len(lst) <= n else lst[:n]


def _start_type_text(s):
    s = (s or "").strip()
    return {"2": "自动", "3": "手动", "4": "禁用", "0": "引导/系统启动", "1": "引导/系统启动", "": "未知"}.get(s, s)


def _location_text(loc):
    return {
        1: "内置（商店安装，1）",
        2: "外部偏好设置安装（2）",
        3: "外部注册表安装（3）",
        4: "已解压（4）",
        5: "组件（5）",
        6: "外部下载（6）",
        10: "策略安装（10）",
    }.get(loc, "其他（%d）" % loc)


def classify_auto_cmd(cmd):
    rs = []
    l = (cmd or "").lower()
    m = RE_SCRIPT_HOST.search(l)
    if m:
        rs.append("命令行调用解释器 " + m.group(0))
    if RE_ENCODED.search(cmd or ""):
        rs.append("包含编码命令参数")
    if RE_DL.search(cmd or ""):
        rs.append("包含 Base64 解码或远程下载特征")
    if RE_HIDDEN.search(cmd or ""):
        rs.append("包含隐藏窗口参数")
    if RE_HIDDEN_SCRIPT.search(cmd or ""):
        rs.append("mshta/regsvr32 拉起远程脚本")
    return rs


def classify_task_action(cmdline):
    rs = []
    if RE_ENCODED.search(cmdline):
        rs.append("编码命令")
    if RE_DL.search(cmdline):
        rs.append("远程下载或内存加载")
    if RE_HIDDEN_SCRIPT.search(cmdline):
        rs.append("mshta/regsvr32 远程脚本")
    if RE_PS.search(cmdline) and RE_HIDDEN.search(cmdline):
        rs.append("隐藏窗口")
    return rs


def _proxy_server_host(server):
    for part in (server or "").split(";"):
        part = part.strip()
        if part == "":
            continue
        i = part.find("=")
        if i > 0:
            prefix = part[:i]
            if ":" not in prefix and "/" not in prefix:
                part = part[i + 1:]
        i = part.find("://")
        if i >= 0:
            part = part[i + 3:]
        i = part.find("/")
        if i >= 0:
            part = part[:i]
        h = part
        hh, _ = _split_host_port(part)
        if hh is not None:
            h = hh
        if h.strip() and not _is_local_host_name(h):
            return h
    return "localhost"


def _split_host_port(s):
    if s.startswith("["):
        i = s.find("]")
        if i >= 0:
            return s[1:i].strip("[]"), s[i + 1:].lstrip(":")
    i = s.rfind(":")
    if i >= 0:
        return s[:i], s[i + 1:]
    return None, None


def _is_local_host_name(h):
    h = (h or "").strip().lower()
    return h in ("localhost", "127.0.0.1", "::1", "")


def _is_remote_url(u):
    l = (u or "").strip().lower()
    return l.startswith(("http://", "https://", "http:", "https:"))


# ---------- 评估 ----------


class _EvalState:
    def __init__(self, snap):
        self.snap = snap
        self.scan_time = scan_time_of(snap)
        self.findings = []
        self.rule_error = {}
        self.rule_not_applicable = {}

    def add(self, rule_id, sev, t, title, brief, conclusion, basis, ev, actions):
        r = rules.BY_ID.get(rule_id)
        if r is None:
            return
        if not ev:
            ev = [["说明", "无附加证据"]]
        if actions is None:
            actions = []
        self.findings.append({
            "id": "",
            "rule": rule_id,
            "category": r["cat"],
            "categoryName": rules.cat_name(r["cat"]),
            "severity": sev,
            "severityLabel": rules.SEV_LABEL[sev],
            "status": "open",
            "time": t,
            "title": title,
            "brief": brief,
            "conclusion": conclusion,
            "evidence": [[str(k), str(v)] for k, v in ev],
            "basis": basis,
            "actions": actions,
            "fix": False,
        })

    # ----- 持久化启动：R-01 / R-02 / R-03 / R-04 -----
    def eval_persist(self):
        r02 = r03 = 0
        cap = 3
        info_run = []
        info_startup = list(self.snap.get("startupFiles") or [])
        for it in self.snap.get("runItems") or []:
            loc = "%s\\%s\\%s" % (it.get("hive", ""), it.get("key", ""), it.get("name", ""))
            reasons = classify_auto_cmd(it.get("command", ""))
            if reasons and r02 < cap:
                r02 += 1
                self.add("R-02", "medium", self.scan_time,
                    "启动项「%s」命令行指向脚本宿主或包含异常参数" % it.get("name", ""),
                    "位置：%s；命中特征：%s；命令行：%s" % (loc, "、".join(reasons), trunc_runes(it.get("command", ""), 90)),
                    "该启动项会在对应账户登录时自动执行，且命令行具备脚本宿主或异常参数特征。正规软件更新器较少使用此类写法，但部分安装脚本、企业运维脚本也会这样配置。建议先核对发布者与安装来源，再决定是否禁用。",
                    "规则 R-02 检查 Run/RunOnce 自启项的命令行：调用 PowerShell、WScript、CScript、mshta、rundll32、regsvr32、cmd 等脚本宿主或解释器，或携带编码命令、Base64 解码、隐藏窗口、远程下载等参数时命中。",
                    [["位置", loc],
                     ["命令行", trunc_runes(it.get("command", ""), 200)],
                     ["目标文件", _exe_or_unknown(it.get("exePath", ""))],
                     ["文件存在", _yes_no(it.get("exists", False))],
                     ["数字签名", sig_text(it.get("signature", ""))],
                     ["写入目录可写", _yes_no(it.get("writableDir", False))],
                     ["命中特征", "、".join(reasons)]],
                    ["在“任务管理器 → 启动应用”或注册表编辑器中核对该条目对应的软件",
                     "无法确认来源时：先记录命令行，再禁用该启动项并观察系统与常用软件是否正常",
                     "若确认为恶意条目，使用 Defender 执行全盘扫描，并修改常用账户密码"])
                continue
            if (not _is_valid_sig(it.get("signature", ""))) and it.get("writableDir") and it.get("exists") and r03 < cap:
                r03 += 1
                self.add("R-03", "medium", self.scan_time,
                    "启动项「%s」指向可写目录且无有效签名" % it.get("name", ""),
                    "目标文件 %s 位于用户可写目录，数字签名：%s。" % (_exe_or_unknown(it.get("exePath", "")), sig_text(it.get("signature", ""))),
                    "用户可写目录中的程序无需管理员权限即可被替换或改写，自启项指向这类文件时存在被替换执行的风险。部分便携软件、绿色软件也会这样部署，因此定为中危；处理前请确认该文件来源。",
                    "规则 R-03 要求同时满足两个条件才命中：自启项目标位于用户可写目录（%TEMP%、%APPDATA%、%PUBLIC%、下载目录等），且 WinVerifyTrust 未给出有效签名。位于 Program Files 或 System32 的未签名程序不会触发本规则。",
                    [["位置", loc],
                     ["命令行", trunc_runes(it.get("command", ""), 200)],
                     ["目标文件", _exe_or_unknown(it.get("exePath", ""))],
                     ["文件存在", "是"],
                     ["数字签名", sig_text(it.get("signature", ""))],
                     ["写入目录可写", "是（用户可写目录）"],
                     ["命中特征", "位于用户可写目录且无有效数字签名"]],
                    ["核对该文件是否由本人安装的软件创建（右键属性 → 详细信息与数字签名）",
                     "不认识的条目：记录文件路径与哈希，备份后禁用该启动项，并删除对应文件",
                     "若该文件仍在运行，先结束进程再处理，处理完成后重新体检确认"])
                continue
            info_run.append(it)

        if len(info_run) + len(info_startup) > 0:
            valid = invalid = lnk = 0
            for it in info_run:
                if _is_valid_sig(it.get("signature", "")):
                    valid += 1
                else:
                    invalid += 1
            for s in info_startup:
                if s.get("signature") == "lnk":
                    lnk += 1
                elif _is_valid_sig(s.get("signature", "")):
                    valid += 1
                else:
                    invalid += 1
            total = len(info_run) + len(info_startup)
            ev = []
            for i, it in enumerate(info_run[:8]):
                ev.append(["%s（%s·%s位）" % (it.get("name", ""), it.get("hive", ""), it.get("view", "")),
                           "%s · 签名：%s" % (trunc_runes(it.get("command", ""), 70), sig_text(it.get("signature", "")))])
            for s in info_startup[:4]:
                scope = "当前用户" if s.get("scope") != "common" else "所有用户"
                ev.append(["%s（启动文件夹·%s）" % (s.get("name", ""), scope),
                           "快捷方式或文件（V1 未解析快捷方式目标）"])
            self.add("R-01", "info", self.scan_time,
                "检测到 %d 项开机自启" % total,
                "共核验 %d 项开机自启：%d 项具有有效数字签名，%d 项无有效签名或未能验证，%d 项为启动文件夹条目。" % (total, valid, invalid, lnk),
                "开机自启项是持久化检测的基础数据。签名有效或位于系统受保护目录的常规自启项仅在此列出，不参与扣分；命令行异常或位于可写目录的条目已由 R-02、R-03 单独判定。",
                "规则 R-01 为提示类规则，不参与扣分。枚举范围：HKLM/HKCU 的 Run、RunOnce（64 位与 32 位视图）以及当前用户、所有用户的启动文件夹。",
                ev,
                ["无需处理；如希望降低开机负载，可在“任务管理器 → 启动应用”中禁用不需要的条目",
                 "发现无法识别的条目时，核对命令行指向的文件与数字签名后再决定"])

        # R-04 计划任务
        r04 = 0
        tasks = ((self.snap.get("tasks") or {}).get("tasks") or [])
        for t in tasks:
            reasons = []
            hit_actions = []
            for a in t.get("actions") or []:
                cmdline = ((a.get("command", "") or "") + " " + (a.get("arguments", "") or "")).strip()
                rs = classify_task_action(cmdline)
                if rs:
                    _append_unique(reasons, *rs)
                    hit_actions.append(cmdline)
            if not reasons or r04 >= 3:
                continue
            r04 += 1
            short = t.get("path", "") or ""
            idx = max(short.rfind("\\"), short.rfind("/"))
            if idx >= 0 and idx + 1 < len(short):
                short = short[idx + 1:]
            if short == "":
                short = t.get("name", "") or ""
            trig = "、".join(t.get("triggers") or [])
            if trig == "":
                trig = "未声明触发器"
            acct = t.get("userId", "") or ""
            if acct == "":
                acct = "未声明运行账户"
            if t.get("runLevel", ""):
                acct += "（" + t["runLevel"] + "）"
            joined = " ｜ ".join(hit_actions)
            ev = [["任务路径", t.get("path", "")],
                  ["执行动作", trunc_runes(joined, 220)],
                  ["命中特征", "、".join(reasons)],
                  ["触发器", trig],
                  ["运行账户", acct],
                  ["注册时间", _or_dash(t.get("date", ""))],
                  ["任务文件修改时间", _or_dash(t.get("fileMod", ""))],
                  ["任务文件", t.get("file", "")]]
            if t.get("author", ""):
                ev = ev[:5] + [["作者", t["author"]]] + ev[5:]
            self.add("R-04", "high", _first_non_empty(t.get("date", ""), self.scan_time),
                "计划任务「%s」包含%s特征" % (short, "、".join(reasons)),
                "任务 %s 的动作 %s 命中 %s；触发时机：%s。" % (t.get("path", ""), trunc_runes(joined, 90), "、".join(reasons), trig),
                "该计划任务的动作使用脚本宿主并携带编码、隐藏窗口或远程下载等执行特征。合法软件也会使用 PowerShell 完成维护工作，但通常以明文脚本文件形式调用；编码命令与隐藏窗口会掩盖实际执行内容，因此判定为高危，需要结合任务路径、作者与注册时间人工确认。",
                "规则 R-04 解析 C:\\Windows\\System32\\Tasks 下的任务 XML，检查动作命令行是否命中：-EncodedCommand 或 -enc 加长 Base64 串、FromBase64String/DownloadString/Invoke-Expression/net.WebClient/Start-BitsTransfer/bitsadmin/certutil -urlcache 等远程执行模式、mshta 或 regsvr32 拉起远程脚本、PowerShell 搭配隐藏窗口参数。单一进程名不会触发。",
                ev,
                ["打开“任务计划程序”，按上述路径找到该任务，查看“操作”与“触发器”页确认是否由本人或已知软件创建",
                 "无法确认来源时：右键导出任务备份，再禁用该任务并观察系统是否正常",
                 "若确认为恶意任务：禁用并删除任务，排查同时间段的启动项、服务与账户变更，并修改常用账户密码"])

    # ----- 账号与登录：R-05 / R-06 -----
    def eval_account(self):
        if not self.snap.get("adminsReadOk", False):
            self.rule_error["R-05"] = "未能读取本地管理员组，未检测即不计分"
        else:
            names = []
            ev = [["数据来源", "NetLocalGroupGetMembers（Administrators 组）"]]
            admins = self.snap.get("admins") or []
            for i, a in enumerate(admins):
                n = a.get("name", "")
                if a.get("domain"):
                    n = a["domain"] + "\\" + a.get("name", "")
                names.append(n)
                ev.append(["成员 %d" % (i + 1), n])
            self.add("R-05", "info", self.scan_time,
                "管理员组包含 %d 个本地账户" % len(admins),
                "本地管理员组成员：" + "、".join(names) + "。成员的实际启用状态请在“计算机管理 → 本地用户和组”中核对。",
                "管理员组成员拥有设备的完全控制权限，是账户持久化的常见目标。本项为提示类规则，不参与扣分；请核对是否存在非本人创建的成员。",
                "规则 R-05 通过 NetLocalGroupGetMembers 枚举本地 Administrators 组，仅作信息展示。",
                ev,
                ["在“计算机管理 → 本地用户和组 → 组 → Administrators”中核对不认识的成员",
                 "对不再使用的管理员账户执行禁用，并为当前账户设置强密码或改用 Windows Hello"])

        a = self.snap.get("autoLogon") or {}
        if (a.get("autoAdminLogon", "") or "").strip() == "1":
            pwd = "不存在"
            if a.get("hasDefaultPassword"):
                pwd = "存在（明文保存，内容未输出）"
            self.add("R-06", "low", self.scan_time,
                "已保存自动登录凭据",
                "AutoAdminLogon=1，自动登录账户为 %s，DefaultPassword 值%s。" % (_or_dash(a.get("defaultUserName", "")), pwd),
                "自动登录会把登录凭据交由系统保存，以便开机后直接进入桌面。物理接触设备或获得远程会话的人都可能借此直接使用该账户。若非必要（例如公用终端、展厅设备），建议关闭。",
                "规则 R-06 读取 HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon，AutoAdminLogon=1 时命中。若存在 DefaultPassword 值，仅标注“存在”，报告不包含密码内容。",
                [["配置位置", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"],
                 ["AutoAdminLogon", "1"],
                 ["默认用户名", _or_dash(a.get("defaultUserName", ""))],
                 ["默认域", _or_dash(a.get("defaultDomainName", ""))],
                 ["DefaultPassword", pwd]],
                ["按 Win+R 运行 netplwiz，勾选“要使用本计算机，用户必须输入用户名和密码”并确定（需输入当前密码）",
                 "若曾开启自动登录，建议修改该账户密码"])

    # ----- 远程入口：R-07 / R-08 -----
    def eval_remote(self):
        rdp = self.snap.get("rdp") or {}
        os_info = self.snap.get("os") or {}
        edition_id = os_info.get("EditionID") if isinstance(os_info, dict) else ""
        edition_key = edition_id.strip().lower() if isinstance(edition_id, str) else ""
        if edition_key in WINDOWS_HOME_EDITION_IDS:
            self.rule_not_applicable["R-07"] = (
                "当前系统为 Windows 家庭版（EditionID=%s），不提供远程桌面主机功能，"
                "R-07 不适用，未检测即不计分" % edition_id.strip()
            )
        elif not rdp.get("hasValue", False):
            self.rule_error["R-07"] = "未能读取远程桌面配置，未检测即不计分"
        elif rdp.get("denyConnections", 0) == 0:
            fw = rdp.get("firewallRules") or []
            has_rule = len(fw) > 0
            title = "远程桌面已启用"
            if has_rule:
                title += "，且入站规则放行 3389 端口"
            rule_text = "未发现放行 3389 端口的入站防火墙规则"
            if has_rule:
                rule_text = "；".join(fw)
            brief = "fDenyTSConnections=0（允许远程桌面）；"
            if has_rule:
                brief += "发现 %d 条入站放行 3389 端口的防火墙规则。" % len(fw)
            else:
                brief += "未发现放行 3389 端口的入站防火墙规则。"
            self.add("R-07", "medium", self.scan_time, title, brief,
                "远程桌面本身是正常功能，但开放 3389 端口会让设备暴露在口令爆破与远程桌面类漏洞利用面前。是否构成风险取决于网络暴露面：仅在可信内网使用与直接映射到公网，处置优先级完全不同。本规则只读取本机配置，未从外部探测端口可达性。",
                "规则 R-07 读取 HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server 的 fDenyTSConnections：值为 0 表示允许远程桌面连接，命中本规则。防火墙规则读取自 SharedAccess 防火墙策略注册表，仅用于补充证据。",
                [["允许远程桌面", "是（fDenyTSConnections=0）"],
                 ["TermService 启动类型", _start_type_text(rdp.get("termServiceStart", ""))],
                 ["入站放行规则", trunc_runes(_or_dash(rule_text), 220)],
                 ["配置位置", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server"],
                 ["检查范围", "仅本机注册表配置，未从外部探测端口可达性"]],
                ["不需要远程桌面时：设置 → 系统 → 远程桌面，关闭开关",
                 "需要使用时：限制入站规则来源 IP，启用网络级别身份验证（NLA），并为账户设置强密码",
                 "若曾把 3389 直接映射到公网：建议撤回映射，改用 VPN 或零信任网关接入"])

        kw_names = [
            ("todesk", "ToDesk"), ("sunlogin", "向日葵（Sunlogin）"), ("awesun", "AweSun"),
            ("oray", "向日葵（Oray）"), ("anydesk", "AnyDesk"), ("teamviewer", "TeamViewer"),
            ("rustdesk", "RustDesk"), ("quicksupport", "TeamViewer QuickSupport"),
            ("gotohttp", "GoToHTTP"), ("airdroid", "AirDroid"),
        ]
        found = set()
        proc_hits = []
        svc_hits = []
        for p in self.snap.get("processes") or []:
            lp = p.lower()
            for kw, name in kw_names:
                if kw in lp:
                    found.add(name)
                    _append_unique(proc_hits, p)
        for s in self.snap.get("services") or []:
            ls = (s.get("name", "") + " " + s.get("displayName", "") + " " + s.get("imagePath", "")).lower()
            for kw, name in kw_names:
                if kw in ls:
                    found.add(name)
                    _append_unique(svc_hits, s.get("name", ""))
        if found:
            names = sorted(found)
            title = "检测到远程控制软件"
            if proc_hits:
                title += "（正在运行）"
            self.add("R-08", "low", self.scan_time, title,
                "进程或服务中匹配到：%s。" % "、".join(names),
                "远程控制软件被广泛用于正规远程办公，也常被攻击者用于维持访问。本项仅为提示：软件是否可疑取决于安装者是否为本人、是否开启无人值守访问，以及访问密码与二次验证是否可靠。",
                "规则 R-08 按内置的 10 个远程控制软件关键词匹配进程名与服务注册信息，仅做名称匹配，不判断软件来源与配置。",
                [["匹配软件", "、".join(names)],
                 ["匹配进程", _or_dash("、".join(proc_hits))],
                 ["匹配服务", _or_dash("、".join(svc_hits))],
                 ["匹配方式", "内置远程控制软件名称名单，仅按名称匹配"]],
                ["确认该软件是否由本人安装；不再需要时卸载，并在软件内关闭无人值守访问",
                 "确需使用时：开启二次验证，设置独立访问密码，并定期查看连接日志"])

    # ----- 网络与劫持：R-09 / R-10 -----
    def eval_network(self):
        hosts = self.snap.get("hosts") or {}
        zero = []
        redirect = []
        for en in hosts.get("entries") or []:
            if is_default_host_entry(en):
                continue
            if en.get("ip") in ("0.0.0.0", "::"):
                zero.append(en)
            else:
                redirect.append(en)

        def hosts_ev():
            red_lines = ["%s %s" % (en.get("ip", ""), en.get("host", "")) for en in redirect[:5]]
            zero_lines = [en.get("host", "") for en in zero[:8]]
            return [["hosts 路径", _or_dash(hosts.get("path", ""))],
                    ["非默认条目数", "%d" % (len(zero) + len(redirect))],
                    ["重定向映射", _or_dash("；".join(red_lines))],
                    ["屏蔽映射域名", _or_dash("、".join(zero_lines))],
                    ["最后修改时间", _or_dash(hosts.get("modTime", ""))]]

        if redirect:
            preview = ["%s → %s" % (en.get("host", ""), en.get("ip", "")) for en in redirect[:3]]
            self.add("R-09", "medium", self.scan_time,
                "hosts 文件存在 %d 条指向非本地地址的映射" % len(redirect),
                "重定向条目：" + "；".join(preview) + "。",
                "hosts 的解析优先级高于 DNS，被修改后可以把指定域名解析到任意地址，常被用于劫持软件更新、登录验证或广告流量。0.0.0.0 屏蔽广告属于常见的主动配置，而指向其他 IP 的映射需要核对是否为本人或安全软件写入。",
                "规则 R-09 解析 C:\\Windows\\System32\\drivers\\etc\\hosts：忽略注释、空行与 localhost 默认条目；存在指向非本机地址的映射时为中危，仅存在 0.0.0.0 / :: 屏蔽映射时为低危。",
                hosts_ev(),
                ["用记事本（以管理员身份）打开 C:\\Windows\\System32\\drivers\\etc\\hosts，核对这些映射",
                 "非本人添加的映射：先复制备份 hosts 文件，再删除对应行并执行 ipconfig /flushdns",
                 "若映射指向陌生 IP，检查最近安装的软件并执行一次全盘扫描"])
        elif zero:
            self.add("R-09", "low", self.scan_time,
                "hosts 文件存在 %d 条屏蔽映射" % len(zero),
                "共有 %d 条 0.0.0.0 屏蔽条目（多为去广告或屏蔽更新用途）。" % len(zero),
                "将域名指向 0.0.0.0 通常用于屏蔽广告、遥测或软件更新，本身不构成入侵证据；但攻击者也可能通过屏蔽安全软件更新域名来削弱防护。请确认这些条目是否由本人或所安装的去广告工具写入。",
                "规则 R-09 解析 hosts 文件：忽略注释、空行与 localhost 默认条目；仅存在 0.0.0.0 / :: 屏蔽映射时为低危。",
                hosts_ev(),
                ["确认屏蔽条目是否由本人或去广告工具添加；不认识的条目删除后执行 ipconfig /flushdns"])

        p = self.snap.get("proxy") or {}
        if p.get("enable") and (p.get("server", "") or "").strip():
            host = _proxy_server_host(p.get("server", ""))
            if not _is_local_host_name(host):
                self.add("R-10", "low", self.scan_time,
                    "系统代理指向非本地地址",
                    "WinINET 代理已启用，代理服务器为 %s。" % trunc_runes(p.get("server", ""), 80),
                    "系统代理会让使用 WinINET 的应用流量经过代理服务器，可被用于监听访问记录或替换非加密内容。若代理不是本人或所在网络管理员配置，需要重点核查。现代浏览器与多数应用使用独立代理设置，本规则只反映系统级 WinINET 配置。",
                    "规则 R-10 读取 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings：ProxyEnable=1 且 ProxyServer 的地址不是 localhost/127.0.0.1 时命中。",
                    [["代理启用", "是"],
                     ["代理服务器", _or_dash(p.get("server", ""))],
                     ["绕过列表", _or_dash(p.get("override", ""))],
                     ["自动配置脚本", _or_dash(p.get("autoConfigUrl", ""))],
                     ["配置位置", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"],
                     ["最后修改时间", _or_dash(p.get("modTime", ""))]],
                    ["设置 → 网络和 Internet → 代理，核对“使用代理服务器”是否为本人或管理员配置",
                     "非本人配置：关闭手动代理，执行一次全盘扫描并修改常用账户密码"])
        elif (p.get("autoConfigUrl", "") or "").strip() and _is_remote_url(p.get("autoConfigUrl", "")):
            self.add("R-10", "low", self.scan_time,
                "已配置非本地自动代理脚本（PAC）",
                "自动配置脚本指向 %s。" % trunc_runes(p.get("autoConfigUrl", ""), 90),
                "自动代理脚本决定系统访问哪些地址时走哪个代理。指向陌生地址的 PAC 脚本可以按域名选择性转发流量，具有与手动代理相近的风险；企业环境中由管理员统一下发的 PAC 属于正常配置。",
                "规则 R-10 读取 WinINET Internet Settings：未启用手动代理但存在指向非本地地址的 AutoConfigURL 时命中。",
                [["自动配置脚本", _or_dash(p.get("autoConfigUrl", ""))],
                 ["代理启用", "否"],
                 ["配置位置", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"],
                 ["最后修改时间", _or_dash(p.get("modTime", ""))]],
                ["设置 → 网络和 Internet → 代理，核对“使用设置脚本”的地址是否为本人或管理员配置",
                 "非本人配置：关闭自动配置脚本并执行一次全盘扫描"])

    # ----- 网络暴露面：R-11 -----
    def eval_network_exposure(self):
        net = self.snap.get("network")
        if net is None:
            self.rule_error["R-11"] = "快照缺少 TCP 连接表，未检测即不计分"
            return
        if not net.get("readOk", False):
            self.rule_error["R-11"] = "未能读取 TCP 监听与连接表，未检测即不计分"
            return
        listeners = net.get("listeners") or []
        conns = net.get("connections") or []
        exposed = [x for x in listeners if not x.get("loopbackOnly")]

        def _susp(info):
            rs = []
            if info.get("scriptHost"):
                rs.append("进程为脚本宿主/解释器")
            if info.get("writableDir") and info.get("signature") != "valid":
                rs.append("进程位于用户可写目录且无有效数字签名")
            return rs

        suspects = []
        seen_pid = set()
        for x in exposed:
            rs = _susp(x)
            if rs:
                suspects.append(("listen", x, rs))
                seen_pid.add(x.get("pid"))
        for x in conns:
            if x.get("remotePrivate"):
                continue
            if x.get("pid") in seen_pid:
                continue
            rs = _susp(x)
            if rs:
                suspects.append(("conn", x, rs))
                seen_pid.add(x.get("pid"))
        if not suspects:
            return

        pub_conns = sum(1 for x in conns if not x.get("remotePrivate"))
        stat_text = ("对外可达监听 %d 个 · 仅回环监听 %d 个 · 已建立连接 %d 条（公网目的 %d 条）" %
                     (len(exposed), len(listeners) - len(exposed), len(conns), pub_conns))
        for kind, info, rs in suspects[:3]:
            pname = info.get("process") or "未知进程"
            pid = info.get("pid")
            reasons = "、".join(rs)
            basis = ("规则 R-11 调用 GetExtendedTcpTable 读取 IPv4/IPv6 TCP 监听与已建立连接表，并关联 "
                     "Win32_Process 的进程路径与数字签名：对外监听（绑定 0.0.0.0、:: 或非回环地址）或公网方向已建立连接的进程，"
                     "位于用户可写目录且无有效数字签名，或属于 PowerShell/cmd/wscript/mshta 等脚本宿主时命中；仅回环地址监听不参与判定。")
            common_ev_tail = [
                ["进程", "%s（PID %s）" % (pname, pid)],
                ["可执行路径", _exe_or_unknown(info.get("exePath") or "")],
                ["数字签名", sig_text(info.get("signature") or "unknown")],
                ["命中特征", reasons],
                ["统计", stat_text],
                ["数据来源", net.get("source") or "GetExtendedTcpTable"],
            ]
            if kind == "listen":
                addr = "%s:%s" % (info.get("localAddr", ""), info.get("localPort", ""))
                self.add("R-11", "medium", self.scan_time,
                    "对外监听端口 %s 归属可疑进程「%s」" % (addr, pname),
                    "进程 %s（PID %s）在 %s %s 上监听，路径 %s；命中：%s。" % (
                        pname, pid, info.get("proto", "TCP"), addr, _exe_or_unknown(info.get("exePath") or ""), reasons),
                    "该端口绑定在非回环地址上，可被局域网或公网访问。监听进程位于用户可写目录且签名无效，或属于脚本宿主/解释器；"
                    "正规软件通常安装在 Program Files 并带有效签名。本人运行的开发或测试服务也可能命中，请结合进程路径与启动来源判断。",
                    basis,
                    [["监听地址", "%s %s" % (info.get("proto", "TCP"), addr)]] + common_ev_tail,
                    ["在资源监视器（resmon）→ 网络 → 侦听端口，按 PID 核对该端口与所属程序",
                     "无法确认该进程时：记录 PID、路径与端口，结束进程并保留可执行文件用于进一步分析",
                     "如确认是本人运行的开发或测试服务：停止服务后重新体检；不是本人启动的监听服务应立即排查"])
            else:
                remote = "%s:%s" % (info.get("remoteAddr", ""), info.get("remotePort", ""))
                local = "%s:%s" % (info.get("localAddr", ""), info.get("localPort", ""))
                self.add("R-11", "medium", self.scan_time,
                    "对外连接 %s 归属可疑进程「%s」" % (remote, pname),
                    "进程 %s（PID %s）从 %s 连接到公网地址 %s，路径 %s；命中：%s。" % (
                        pname, pid, local, remote, _exe_or_unknown(info.get("exePath") or ""), reasons),
                    "该进程正在与公网地址建立 TCP 连接，且位于用户可写目录并无有效数字签名，或属于脚本宿主/解释器。"
                    "远程地址只代表连接目的，不能单独证明通信内容异常；请结合进程来源、父进程与实际用途判断。",
                    basis,
                    [["本地地址", "%s %s" % (info.get("proto", "TCP"), local)],
                     ["远端地址", remote]] + common_ev_tail,
                    ["在资源监视器（resmon）→ 网络 → TCP 连接中按 PID 核对该连接与所属程序",
                     "无法确认该进程时：记录 PID、路径与远端地址，结束进程并保留可执行文件用于进一步分析",
                     "若该进程来自陌生目录或脚本宿主：立即断开网络、执行全盘扫描并修改常用账户密码"])

    # ----- 进程与服务：R-12 / R-13 -----
    def eval_process(self):
        pd = self.snap.get("processDetails")
        if pd is None or not pd.get("readOk", False):
            self.rule_error["R-12"] = "未能读取进程命令行，未检测即不计分"
        else:
            items = pd.get("items") or []
            pid_map = {}
            for it in items:
                if isinstance(it.get("pid"), int):
                    pid_map[it["pid"]] = it
            script_names = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                            "mshta.exe", "rundll32.exe", "regsvr32.exe", "cmd.exe"}
            r12 = 0
            for it in items:
                if r12 >= 3:
                    break
                name = (it.get("name") or "").lower()
                cmd = it.get("cmdline") or ""
                if name not in script_names or not cmd.strip():
                    continue
                reasons = []
                if RE_ENCODED.search(cmd):
                    reasons.append("编码命令参数")
                if RE_HIDDEN.search(cmd):
                    reasons.append("隐藏窗口参数")
                if RE_DL.search(cmd):
                    reasons.append("Base64 解码或远程下载特征")
                if RE_HIDDEN_SCRIPT.search(cmd):
                    reasons.append("mshta/regsvr32 拉起远程脚本")
                if not reasons:
                    continue
                r12 += 1
                parent = pid_map.get(it.get("ppid")) or {}
                pname = parent.get("name") or ""
                if pname:
                    ptext = "%s（PID %s）" % (pname, it.get("ppid"))
                else:
                    ptext = "PID %s（未能取得父进程名）" % it.get("ppid")
                self.add("R-12", "high", self.scan_time,
                    "疑似隐藏或编码执行的脚本宿主进程：%s（PID %s）" % (it.get("name") or "脚本宿主", it.get("pid")),
                    "进程 %s（PID %s，父进程 %s）命令行命中 %s；命令行：%s。" % (
                        it.get("name") or "脚本宿主", it.get("pid"), ptext, "、".join(reasons), trunc_runes(cmd, 110)),
                    "该进程以脚本宿主或解释器身份运行，命令行携带%s。编码命令与隐藏窗口会掩盖实际执行内容，使脚本在用户无感知的情况下运行；"
                    "系统管理脚本、软件安装器也会使用类似参数，因此需要结合父进程、可执行路径与命令行来源核对。" % "、".join(reasons),
                    "规则 R-12 通过 Win32_Process 读取进程命令行：进程名为 PowerShell/pwsh/wscript/cscript/mshta/rundll32/regsvr32/cmd，"
                    "且命令行包含 -EncodedCommand/-enc 编码命令、隐藏窗口参数、Base64 解码或远程下载特征、或 mshta/regsvr32 远程脚本特征时命中。"
                    "体检程序自身的内部只读探针已排除。",
                    [["进程", "%s（PID %s）" % (it.get("name") or "—", it.get("pid"))],
                     ["父进程", ptext],
                     ["命令行", trunc_runes(cmd, 240)],
                     ["可执行路径", _exe_or_unknown(it.get("exePath") or "")],
                     ["命中特征", "、".join(reasons)],
                     ["数据来源", pd.get("source") or "Win32_Process"]],
                    ["打开任务管理器 → 详细信息，找到该 PID 与父进程，确认是否由本人或已知软件启动",
                     "无法确认来源时：先记录命令行与父进程，再结束该进程并排查同父进程拉起的其他程序",
                     "若命令行包含远程地址或编码内容，使用 Defender 执行全盘扫描并修改常用账户密码"])

        n = 0
        for s in self.snap.get("services") or []:
            reasons = []
            if s.get("writableDir"):
                reasons.append("ImagePath 指向用户可写目录")
            m = RE_SCRIPT_START.search((s.get("imagePath", "") or "").lower())
            if m:
                reasons.append("服务程序为脚本宿主/解释器（" + m.group(0).strip() + "）")
            if not reasons or n >= 3:
                continue
            n += 1
            kind = "驱动" if s.get("driver") else "服务"
            kind_short = "用户可写目录" if s.get("writableDir") else "脚本宿主"
            self.add("R-13", "medium", self.scan_time,
                "可疑%s注册：「%s」可执行文件位于%s" % (kind, s.get("name", ""), kind_short),
                "%s %s 的 ImagePath 为 %s；命中：%s。" % (kind, s.get("name", ""), trunc_runes(s.get("imagePath", ""), 90), "、".join(reasons)),
                "正常服务的可执行文件通常位于 Program Files 或 System32 并带有效签名；指向用户可写目录的服务二进制可被普通用户替换，常见于本地提权与持久化。规则不对 Program Files、System32 内的未签名程序作判断，以控制误报。",
                "规则 R-13 枚举 HKLM\\SYSTEM\\CurrentControlSet\\Services：ImagePath 解析后的程序位于用户可写目录，或服务程序直接是 PowerShell/cmd/mshta/wscript 等脚本宿主时命中。",
                [["服务名", s.get("name", "")],
                 ["显示名", _or_dash(s.get("displayName", ""))],
                 ["ImagePath", trunc_runes(_or_dash(s.get("imagePath", "")), 200)],
                 ["解析路径", _exe_or_unknown(s.get("exePath", ""))],
                 ["数字签名", sig_text(s.get("signature", ""))],
                 ["启动类型", _start_type_text(s.get("start", ""))],
                 ["类型", kind],
                 ["命中特征", "、".join(reasons)]],
                ["按 Win+R 运行 services.msc，找到对应服务并核对描述、可执行文件路径与发布者",
                 "无法确认来源时：记录服务名与文件路径，停止服务并将启动类型改为禁用，再删除文件之前先备份",
                 "处理后重新体检，确认该服务不再出现"])

    # ----- 浏览器扩展：R-14 -----
    def eval_browser(self):
        n = 0
        for x in self.snap.get("extensions") or []:
            host_perms = x.get("hostPerms") or []
            perms_list = x.get("perms") or []
            broad = "<all_urls>" in host_perms or "<all_urls>" in perms_list
            unpacked = x.get("location") == 4
            suspicious = unpacked or (broad and not x.get("hasUpdateUrl") and x.get("location") not in (1, 5))
            if not suspicious or n >= 3:
                continue
            n += 1
            name = x.get("name", "")
            if name == "" or name.startswith("__MSG_"):
                name = "未命名扩展（%s）" % trunc_runes(x.get("id", ""), 8)
            if unpacked:
                reason = "以已解压方式加载"
                title = "浏览器扩展「%s」以已解压方式加载" % name
            else:
                reason = "请求全站权限且缺少更新地址"
                title = "浏览器扩展「%s」请求全站权限且缺少更新地址" % name
            perms = list(host_perms) + list(perms_list)
            update = "有" if x.get("hasUpdateUrl") else "无"
            self.add("R-14", "medium", self.scan_time, title,
                "%s（%s）中的扩展 %s v%s：%s。" % (x.get("browser", ""), _or_dash(x.get("profile", "")), name, _or_dash(x.get("version", "")), reason),
                "已解压扩展不经过扩展商店的审核与签名，文件可被本机任意进程直接修改；请求 <all_urls> 权限的扩展可以读取并改写所有站点的页面内容，包括登录页与网银页面。商店扩展通常在 manifest 中带 update_url，可作为来源区分依据之一。",
                "规则 R-14 读取 Chrome/Edge 配置文件中的 Preferences 与 Secure Preferences：扩展 location=4（已解压）时命中；或扩展请求 <all_urls> 权限、没有 update_url 且来源不是内置/组件时命中。",
                [["浏览器", x.get("browser", "")],
                 ["配置文件", _or_dash(x.get("profile", ""))],
                 ["扩展名称", trunc_runes(name, 60)],
                 ["版本", _or_dash(x.get("version", ""))],
                 ["扩展 ID", x.get("id", "")],
                 ["加载方式", _location_text(x.get("location", 0))],
                 ["请求权限", trunc_runes(_or_dash(", ".join(perms)), 180)],
                 ["更新地址", update],
                 ["扩展路径", trunc_runes(_or_dash(x.get("path", "")), 160)]],
                ["打开浏览器扩展管理页（chrome://extensions 或 edge://extensions），核对该扩展是否由本人安装",
                 "不认识的扩展：先关闭再移除，随后清除浏览数据并检查常用网站的登录状态",
                 "保留的扩展：确认其更新地址与发布者可信"])

        # ----- 浏览器主页与搜索劫持：R-15 -----
        browsers = self.snap.get("browsers")
        sc = self.snap.get("shortcuts") or {}
        if browsers is None:
            self.rule_error["R-15"] = "未采集浏览器配置，未检测即不计分"
            return
        profiles = browsers.get("profiles") or []
        sc_ok = bool(sc.get("readOk"))
        br_ok = bool(browsers.get("readOk", True))
        if not br_ok and not sc_ok:
            errs = "；".join(browsers.get("errors") or [])
            self.rule_error["R-15"] = "浏览器配置与快捷方式均读取失败%s，未检测即不计分" % (
                "（%s）" % trunc_runes(errs, 100) if errs else "")
            return
        basis15 = ("规则 R-15 读取 Chrome/Edge 各配置文件的 Preferences（homepage、homepage_is_newtabpage、"
                   "session.restore_on_startup/startup_urls、default_search_provider_data）与桌面、开始菜单、启动文件夹、"
                   "任务栏固定项中的 .lnk 快捷方式参数；主页、启动页或默认搜索地址不属于内置主流搜索引擎与常规门户白名单，"
                   "或浏览器快捷方式的命令行参数附带 http(s) 网址时命中。")
        r15 = 0

        def _profile_ev(pr, extra):
            return [
                ["浏览器", "%s · %s" % (pr.get("browser", ""), _or_dash(pr.get("profile", "")))],
            ] + extra + [
                ["默认搜索引擎", "%s（%s）" % (_or_dash(pr.get("searchName", "")), _or_dash(pr.get("searchUrl", "")))],
                ["允许范围", "主流搜索引擎、常规门户与浏览器内置页"],
                ["配置文件", "Preferences（只读解析，未修改任何配置）"],
            ]

        for pr in profiles:
            if r15 >= 3:
                break
            bname = pr.get("browser", "")
            prof = pr.get("profile", "")
            hp = (pr.get("homepage") or "").strip()
            if hp and not pr.get("homepageIsNewTab") and not browser_url_ok(hp):
                r15 += 1
                self.add("R-15", "low", self.scan_time,
                    "浏览器主页指向非常见地址（%s · %s）" % (bname, prof),
                    "%s 配置文件 %s 的主页被设置为 %s。" % (bname, prof, trunc_runes(hp, 100)),
                    "浏览器主页被改为非常见地址常出现在捆绑安装或广告劫持场景中；也可能由本人主动设置或单位统一配置。"
                    "该地址在每次打开浏览器或新标签页时被访问，存在导流与展示广告的风险，因此列为低危提示。",
                    basis15,
                    _profile_ev(pr, [["主页", trunc_runes(hp, 200)]]),
                    ["打开浏览器设置 → “启动时”与“外观”，核对主页与新标签页设置",
                     "非本人设置的地址：改回浏览器默认页或常用网址，并检查最近安装的软件",
                     "重新体检，确认主页与启动页已恢复正常"])
            if r15 >= 3:
                break
            if pr.get("startupType") == 4:
                bad = [u for u in (pr.get("startupUrls") or []) if not browser_url_ok(u)]
                if bad:
                    r15 += 1
                    joined = "；".join(trunc_runes(u, 80) for u in bad[:4])
                    self.add("R-15", "low", self.scan_time,
                        "浏览器启动页包含非常见地址（%s · %s）" % (bname, prof),
                        "%s 配置文件 %s 设置为“打开特定网页或一组网页”，其中包含非常见地址：%s。" % (bname, prof, joined),
                        "启动页会在每次启动浏览器时自动打开，被篡改后可用于推广或广告导流。若这些地址不是本人或管理员配置，"
                        "应改回新标签页或常用网址；本项仅作低危提示。",
                        basis15,
                        _profile_ev(pr, [["启动页设置", "打开特定网页或一组网页（restore_on_startup=4）"],
                                         ["非常见启动页", trunc_runes(joined, 220)]]),
                        ["打开浏览器设置 → “启动时”，核对列出的网页",
                         "删除不认识的网址，改为“打开新标签页”或保留本人常用网站",
                         "检查最近安装的软件与浏览器扩展，重新体检确认"])
            if r15 >= 3:
                break
            su = (pr.get("searchUrl") or "").strip()
            if su and not browser_url_ok(su):
                r15 += 1
                self.add("R-15", "low", self.scan_time,
                    "默认搜索引擎被替换为非常见地址（%s · %s）" % (bname, prof),
                    "%s 配置文件 %s 的默认搜索引擎为「%s」，查询模板指向 %s。" % (
                        bname, prof, _or_dash(pr.get("searchName", "")), trunc_runes(su, 100)),
                    "默认搜索引擎决定地址栏输入内容被发送到哪个站点。指向非常见地址时，输入的关键词可能被第三方收集并返回被替换的搜索结果；"
                    "部分单位会统一配置内部搜索，需结合实际环境核对。",
                    basis15,
                    _profile_ev(pr, [["默认搜索名称", _or_dash(pr.get("searchName", ""))],
                                     ["搜索关键字", _or_dash(pr.get("searchKeyword", ""))],
                                     ["查询地址模板", trunc_runes(su, 200)]]),
                    ["打开浏览器设置 → “搜索引擎”，核对默认搜索引擎是否为本人常用引擎",
                     "不是本人设置的：改为 Bing、百度、Google 等常用引擎，并删除异常的自定义搜索引擎",
                     "若设置被反复修改：检查浏览器扩展与最近安装的软件，重新体检确认"])

        if sc_ok and r15 < 3:
            for sx in sc.get("items") or []:
                if r15 >= 3:
                    break
                tgt = (sx.get("target") or "").strip()
                if not tgt:
                    continue
                base = tgt.replace("/", "\\").rsplit("\\", 1)[-1].lower()
                if base not in BROWSER_TARGET_NAMES:
                    continue
                args = sx.get("args") or ""
                m = RE_URL_ARG.search(args)
                if not m:
                    continue
                r15 += 1
                self.add("R-15", "low", self.scan_time,
                    "浏览器快捷方式被追加网址参数",
                    "快捷方式 %s 指向 %s，附加参数中包含网址 %s。" % (trunc_runes(sx.get("path", ""), 90), base, trunc_runes(m.group(0), 80)),
                    "桌面、开始菜单或任务栏固定项中的浏览器快捷方式被追加网址参数后，每次点击都会先打开指定页面，是推广劫持与广告捆绑的常见手法。"
                    "正规安装通常只带启动参数而不附带网址；若该网址不是本人添加，建议删除并重建快捷方式。",
                    "规则 R-15 解析桌面、公共桌面、开始菜单、启动文件夹与任务栏固定项的 .lnk 快捷方式：目标为浏览器主程序且 Arguments 中包含 http(s) 网址时命中。",
                    [["快捷方式路径", trunc_runes(sx.get("path", ""), 200)],
                     ["目标程序", tgt],
                     ["附加参数", trunc_runes(args, 200)],
                     ["提取网址", trunc_runes(m.group(0), 120)]],
                    ["右键该快捷方式 → 属性 → 快捷方式，查看“目标”末尾是否被追加网址，删除多余网址或直接删除快捷方式",
                     "从浏览器安装目录（如 C:\\Program Files (x86)\\Microsoft\\Edge\\Application）重新创建快捷方式",
                     "若多个浏览器快捷方式同时被修改，检查最近安装的工具软件并执行全盘扫描"])

    # ----- 防护：R-16 / R-17 -----
    def eval_protect(self):
        d = self.snap.get("defender") or {}
        if not d.get("readOk", False):
            msg = "读取 Defender 配置失败"
            if d.get("err"):
                msg = "Defender 排除项需管理员权限才能读取：%s" % d["err"]
            self.rule_error["R-16"] = msg + "；排除项未检测即不计分"
            if d.get("probe") == "powershell" and d.get("realtime") == 0:
                self.rule_error["R-16"] += "。实时防护状态：已开启（Windows 安全中心只读查询）"
            # 不提前返回：实时防护关闭标记（注册表或 PowerShell 只读查询）仍可单独判定
        sensitive = []
        normal = []
        for p in d.get("exclusions") or []:
            if is_sensitive_path(p):
                sensitive.append(p)
            else:
                normal.append(p)
        rt = "未知（未发现关闭标记，仍以 Windows 安全中心为准）"
        if d.get("realtime") == 1:
            rt = "已关闭（注册表 DisableRealtimeMonitoring=1）"
        elif d.get("realtime") == 0:
            rt = "未发现关闭标记"
        if sensitive:
            self.add("R-16", "high", self.scan_time,
                "Defender 排除项包含 %d 个用户可写路径" % len(sensitive),
                "实时扫描已排除：" + "、".join(_trunc_list(sensitive, 4)) + " 等用户可写路径。",
                "Defender 的排除项会让指定路径下的文件跳过实时扫描与部分历史扫描。排除项写入用户可写目录（如 Downloads、AppData、Users 根目录）后，放入其中的可执行文件不会被自动拦截，效果接近关闭实时防护，是常见的防御规避手法。部分运维脚本会排除整个磁盘或项目目录，这也是本规则将磁盘根目录视为敏感项的原因。",
                "规则 R-16 读取 Defender 排除项注册表：排除路径位于用户可写目录（\\Users\\、\\Temp\\、\\AppData\\、\\Downloads\\、\\Desktop\\、\\Users\\Public\\）或为磁盘根目录时命中。读取失败（例如被篡改保护拦截）时规则记为 error，不计分。",
                [["命中特征", "排除路径位于用户可写目录或磁盘根目录"],
                 ["排除项总数", "%d" % len(d.get("exclusions") or [])],
                 ["敏感排除路径", trunc_runes("；".join(sensitive), 220)],
                 ["其他排除路径", trunc_runes(_or_dash("；".join(_trunc_list(normal, 5))), 200)],
                 ["实时防护", rt],
                 ["配置位置", "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"],
                 ["读取范围", "本机注册表；受篡改保护影响时可能不完整"]],
                ["Windows 安全中心 → 病毒和威胁防护 → “管理设置” → 排除项，移除不认识的路径",
                 "移除后对相关目录（如 Downloads、Temp）执行一次自定义扫描",
                 "若为企业策略统一下发的排除项，请向管理员确认其来源"])
        if d.get("realtime") == 1 or d.get("policyRealtime") == 1 or d.get("policyAntispyware") == 1:
            src = []
            if d.get("realtime") == 1:
                src.append("DisableRealtimeMonitoring=1")
            if d.get("policyRealtime") == 1:
                src.append("策略 DisableRealtimeMonitoring=1")
            if d.get("policyAntispyware") == 1:
                src.append("策略 DisableAntiSpyware=1")
            self.add("R-16", "high", self.scan_time,
                "Defender 实时防护处于关闭状态",
                "注册表显示实时防护被关闭：" + "；".join(src) + "。",
                "实时防护负责在文件写入与执行时进行扫描，被关闭后设备只能依赖手动扫描。若设备安装了第三方杀毒软件，Windows 安全中心可能自动停用 Defender 实时防护，这属于正常情况；若没有其他安全软件，应立即开启并排查关闭来源。注册表标记不总是反映最终生效状态，请以 Windows 安全中心显示为准。",
                "规则 R-16 读取 HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection 与 Policies 策略键：DisableRealtimeMonitoring=1 或 DisableAntiSpyware=1 时命中。",
                [["实时防护", "已关闭（注册表）"],
                 ["关闭来源", "；".join(src)],
                 ["策略禁用实时防护", _yes_no(d.get("policyRealtime") == 1)],
                 ["策略禁用反间谍软件", _yes_no(d.get("policyAntispyware") == 1)],
                 ["配置位置", "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection"],
                 ["提示", "若已安装第三方杀毒软件，Defender 实时防护被停用属于正常现象"]],
                ["Windows 安全中心 → 病毒和威胁防护 → “管理设置”，确认“实时保护”为开启状态",
                 "没有安装第三方杀毒软件但实时保护被关闭时：立即开启，并检查启动项、计划任务与排除项是否被同期修改",
                 "若为安全软件或单位策略接管，请向管理员确认"])

        # ----- 受信任根证书与防护组件：R-17 -----
        certs = self.snap.get("certificates")
        r17 = 0
        cert_ok = certs is not None and certs.get("readOk", False)
        if not cert_ok:
            self.rule_error["R-17"] = "未能枚举受信任根证书，未检测即不计分"
        else:
            machine = certs.get("machineRoots") or []
            user = certs.get("userRoots") or []
            mset = {x.get("thumbprint") for x in machine}
            user_only = [x for x in user if x.get("thumbprint") not in mset]
            unknown_machine = [x for x in machine
                               if not trust_baseline.is_mainstream_root(x.get("subject", ""), x.get("issuer", ""))]
            stat_cert = "系统根证书 %d 张 · 当前用户根证书 %d 张 · 仅存在于用户库 %d 张 · 不在主流基线 %d 张" % (
                len(machine), len(user), len(user_only), len(unknown_machine))
            for x in user_only[:2]:
                if r17 >= 3:
                    break
                r17 += 1
                cname = cert_short_name(x.get("subject", ""))
                self.add("R-17", "medium", self.scan_time,
                    "当前用户根证书库存在系统库没有的根证书「%s」" % cname,
                    "当前用户根证书库（CurrentUser\\Root）中存在本地计算机根证书库（LocalMachine\\Root）没有的证书：%s（指纹 %s…）。" % (
                        trunc_runes(x.get("subject", ""), 80), (x.get("thumbprint") or "")[:16]),
                    "普通软件安装不会单独向当前用户根证书库写入根证书。用户级根证书同样会被系统用于验证 HTTPS 证书，"
                    "可被用于中间人解析或签发伪造证书。它也可能由调试代理、企业软件或游戏工具安装，请核对证书主题与安装来源。",
                    "规则 R-17 通过 .NET X509Store 只读枚举 LocalMachine\\Root 与 CurrentUser\\Root：当前用户库中存在系统库没有的证书时命中；"
                    "系统库中的根证书不在内置主流公共 CA 与 OEM 厂商基线内时同样命中。",
                    [["存储位置", "当前用户根证书库（CurrentUser\\Root）"],
                     ["证书主题", trunc_runes(x.get("subject", ""), 200)],
                     ["证书颁发者", trunc_runes(x.get("issuer", ""), 160)],
                     ["SHA-1 指纹", x.get("thumbprint", "")],
                     ["到期日", _or_dash(x.get("notAfter", ""))],
                     ["系统库比对", "LocalMachine\\Root 中不存在同一指纹的证书"],
                     ["证书统计", stat_cert],
                     ["内置基线", trust_baseline.BASELINE_DESC]],
                    ["按 Win+R 运行 certmgr.msc → “受信任的根证书颁发机构” → “证书”，按指纹核对该证书",
                     "不是本人或已知软件安装的：先导出备份，再删除该根证书，并检查常用网站的 HTTPS 证书状态",
                     "若为抓包调试工具或企业软件安装：确认来源可信，不再使用时及时移除"])
            for x in unknown_machine:
                if r17 >= 3:
                    break
                r17 += 1
                cname = cert_short_name(x.get("subject", ""))
                self.add("R-17", "medium", self.scan_time,
                    "受信任根证书「%s」不在主流 CA 基线内" % cname,
                    "本地计算机根证书库中的证书 %s（指纹 %s…，到期 %s）不属于内置主流公共 CA 或 OEM 厂商基线。" % (
                        trunc_runes(x.get("subject", ""), 80), (x.get("thumbprint") or "")[:16], _or_dash(x.get("notAfter", ""))),
                    "内置基线覆盖主流公共 CA 与主流整机/主板厂商预置根证书。不在基线的根证书可能是企业内网私有 CA、"
                    "抓包调试代理、第三方工具或恶意软件安装；它会被系统用于验证 HTTPS 证书，若来源不明应重点排查。",
                    "规则 R-17 通过 .NET X509Store 只读枚举 LocalMachine\\Root，并用内置主流公共 CA 与 OEM 厂商关键字基线比对 Subject 与 Issuer："
                    "两处均未命中时列为待核对根证书。基线为静态内置列表，不联网更新。",
                    [["存储位置", "本地计算机根证书库（LocalMachine\\Root）"],
                     ["证书主题", trunc_runes(x.get("subject", ""), 200)],
                     ["证书颁发者", trunc_runes(x.get("issuer", ""), 160)],
                     ["SHA-1 指纹", x.get("thumbprint", "")],
                     ["到期日", _or_dash(x.get("notAfter", ""))],
                     ["基线判定", "Subject 与 Issuer 均未命中内置主流 CA / OEM 厂商关键字"],
                     ["证书统计", stat_cert],
                     ["内置基线", trust_baseline.BASELINE_DESC]],
                    ["按 Win+R 运行 certlm.msc → “受信任的根证书颁发机构” → “证书”，按指纹核对该证书",
                     "不是本人、单位管理员或已知软件安装的：先导出备份再删除；若为企业统一部署的私有 CA，请向管理员确认",
                     "若为抓包调试代理或第三方工具安装：确认来源可信，不再使用时及时移除并重新体检"])

        sec = self.snap.get("securityServices") or {}
        if sec.get("readOk"):
            items = {}
            for it in sec.get("items") or []:
                items[it.get("name")] = it
            wd = items.get("WinDefend") or {}
            if wd and (wd.get("exists") is False or wd.get("start") == "4") and r17 < 3:
                r17 += 1
                state_text = "服务不存在" if wd.get("exists") is False else "启动类型为禁用（4）"
                svc_lines = "；".join("%s=%s" % (
                    it.get("name"), ("不存在" if it.get("exists") is False else (_start_type_text(it.get("start", "")) or "未知")))
                    for it in sec.get("items") or [])
                self.add("R-17", "medium", self.scan_time,
                    "Windows Defender 核心服务缺失或被禁用",
                    "WinDefend（Microsoft Defender 防病毒服务）%s。" % state_text,
                    "WinDefend 是 Defender 实时防护的核心服务。它被禁用或删除可能是第三方杀毒软件接管，也可能是恶意软件关闭系统防护；"
                    "若设备没有安装其他安全软件，应立即恢复该服务并更新病毒库。",
                    "规则 R-17 读取 WinDefend、SecurityHealthService、wscsvc、mpssvc 服务的注册表 Start 值（2 自动、3 手动、4 禁用）："
                    "WinDefend 缺失或启动类型为禁用时命中；安全中心相关服务被禁用时同样命中。",
                    [["WinDefend 状态", state_text],
                     ["安全服务状态", trunc_runes(svc_lines, 220)],
                     ["配置位置", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend"]],
                    ["按 Win+R 运行 services.msc，找到 Microsoft Defender Antivirus Service（WinDefend）核对状态",
                     "没有安装第三方杀毒软件时：将启动类型改为自动并启动服务，随后打开 Windows 安全中心确认实时保护已开启",
                     "排查最近修改的服务、启动项与计划任务，并执行一次全盘扫描"])
            sec_disabled = [it for it in sec.get("items") or []
                            if it.get("name") in ("wscsvc", "SecurityHealthService") and it.get("start") == "4"]
            if sec_disabled and r17 < 3:
                r17 += 1
                names = "、".join(it.get("name", "") for it in sec_disabled)
                svc_lines = "；".join("%s=%s" % (
                    it.get("name"), ("不存在" if it.get("exists") is False else (_start_type_text(it.get("start", "")) or "未知")))
                    for it in sec.get("items") or [])
                self.add("R-17", "medium", self.scan_time,
                    "Windows 安全中心服务被禁用",
                    "安全中心相关服务启动类型为禁用：%s。" % names,
                    "安全中心服务负责汇总与展示系统防护状态，被禁用后系统可能不再提示防护关闭或病毒库过期。"
                    "这可能是企业策略接管，也可能是恶意软件削弱安全中心的手段；请结合实际环境核对。",
                    "规则 R-17 读取 wscsvc、SecurityHealthService 的注册表 Start 值：启动类型为 4（禁用）时命中。",
                    [["被禁用服务", names],
                     ["安全服务状态", trunc_runes(svc_lines, 220)],
                     ["配置位置", "HKLM\\SYSTEM\\CurrentControlSet\\Services"]],
                    ["按 Win+R 运行 services.msc，找到 Security Center（wscsvc）与 Windows Security Service（SecurityHealthService）",
                     "非企业策略接管时：将其恢复为默认启动类型（wscsvc 自动、SecurityHealthService 手动）并启动服务",
                     "重新体检确认安全中心状态"])
    # ----- 系统版本与补丁上下文：R-18 -----
    def eval_trace(self):
        o = self.snap.get("os") or {}
        product = (o.get("productName") or "").strip()
        build = str(o.get("build") or "").strip()
        if not product and not build:
            self.rule_error["R-18"] = "未能读取系统版本信息，未检测即不计分"
            return
        try:
            bnum = int(build)
        except (TypeError, ValueError):
            bnum = 0
        if bnum >= 22000:
            branch = "Windows 11 受支持版本分支"
            support = "Windows 11 处于微软支持周期内，建议保持自动更新。"
        elif 19041 <= bnum <= 19045:
            branch = "Windows 10（已于 2025 年 10 月 14 日结束常规支持）"
            support = "Windows 10 已结束常规支持，建议升级到 Windows 11 或启用扩展安全更新。"
        elif bnum > 0:
            branch = "该版本分支不在内置支持状态表内"
            support = "请核对当前系统版本是否仍在微软支持周期内。"
        else:
            branch = "内部版本号未能解析"
            support = "请以 winver 或“系统信息”页面显示的版本为准。"
        ver = product or "Windows"
        if o.get("displayVersion"):
            ver += " " + o["displayVersion"]
        btxt = "Build " + build if build else "Build 未知"
        if o.get("ubr"):
            btxt += "." + str(o.get("ubr"))
        title = "系统版本：%s（%s）" % (ver, btxt)
        brief = "当前系统为 %s，架构 %s，内部版本 %s；%s。" % (
            ver, o.get("arch") or "未知", btxt, branch)
        self.add("R-18", "info", self.scan_time, title, brief,
            "本项为上下文提示，不参与扣分。系统版本与 UBR 号用于标注当前补丁级别，便于结合漏洞公告判断风险；"
            "本工具不联网比对最新累积更新，实际是否已安装最新补丁请以 Windows 更新页面为准。",
            "规则 R-18 读取 HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion 下的 ProductName、EditionID、DisplayVersion、"
            "CurrentBuildNumber 与 UBR，按内置版本表标注支持状态并作为提示类发现输出；不联网比对补丁，不参与扣分。",
            [["产品名称", _or_dash(o.get("productName", ""))],
             ["版本标识（EditionID）", _or_dash(o.get("EditionID", ""))],
             ["显示版本", _or_dash(o.get("displayVersion", ""))],
             ["内部版本", _or_dash(build)],
             ["累计更新 UBR", _or_dash(str(o.get("ubr", "")))],
             ["系统架构", _or_dash(o.get("arch", ""))],
             ["支持状态", branch],
             ["主机名", _or_dash(o.get("hostname", ""))]],
            ["打开 设置 → Windows 更新 → 检查更新，确认已安装最新累积更新",
             support])

def evaluate(snap):
    """运行全部已实现规则，返回 (findings, rule_hits)。"""
    e = _EvalState(snap)
    e.eval_persist()
    e.eval_account()
    e.eval_remote()
    e.eval_network()
    e.eval_network_exposure()
    e.eval_process()
    e.eval_browser()
    e.eval_protect()
    e.eval_trace()

    e.findings.sort(key=lambda f: (rules.SEV_ORDER.get(f["severity"], 9), f["rule"], f["title"]))
    for i, f in enumerate(e.findings):
        f["id"] = "F-%02d" % (i + 1)

    by_rule = {}
    for f in e.findings:
        by_rule.setdefault(f["rule"], []).append(f["id"])

    hits = []
    for r in rules.ALL:
        h = {
            "rule": r["id"],
            "category": r["cat"],
            "categoryName": rules.cat_name(r["cat"]),
            "severity": r["sev"],
            "severityLabel": rules.SEV_LABEL[r["sev"]],
            "name": r["name"],
            "source": r["source"],
            "desc": r["desc"],
            "attack": r["attack"],
            "implemented": r["implemented"],
            "hitCount": 0,
        }
        if r["attack"] == "":
            h.pop("attack")
        if not r["implemented"]:
            h["status"] = "skipped"
            h["note"] = r["skipNote"]
        elif e.rule_not_applicable.get(r["id"]):
            h["status"] = "not-applicable"
            h["note"] = e.rule_not_applicable[r["id"]]
        elif by_rule.get(r["id"]):
            h["status"] = "hit"
            h["hitCount"] = len(by_rule[r["id"]])
            h["findingId"] = by_rule[r["id"]][0]
            if e.rule_error.get(r["id"]):
                h["note"] = e.rule_error[r["id"]] + "（其余子项已命中，见发现）"
        elif e.rule_error.get(r["id"]):
            h["status"] = "error"
            h["note"] = e.rule_error[r["id"]]
        else:
            h["status"] = "clean"
        hits.append(h)
    return e.findings, hits
