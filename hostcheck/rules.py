"""规则目录：编号、类别、级别、数据源、说明、ATT&CK 映射与实现状态。

与 Go 版 internal/rules/rules.go 保持同一口径，网页端规则库与报告 ruleHits 均由此派生。
"""

CATEGORIES = [
    {"id": "persist", "code": "PERSIST", "name": "持久化启动"},
    {"id": "account", "code": "ACCOUNT", "name": "账号与登录"},
    {"id": "remote", "code": "REMOTE", "name": "远程入口"},
    {"id": "network", "code": "NETWORK", "name": "网络与劫持"},
    {"id": "process", "code": "PROCESS", "name": "进程与服务"},
    {"id": "browser", "code": "BROWSER", "name": "浏览器扩展"},
    {"id": "protect", "code": "PROTECT", "name": "证书与防护"},
    {"id": "trace", "code": "TRACE", "name": "系统痕迹"},
]

SEV_LABEL = {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
SEV_DEDUCT = {"high": 8, "medium": 3, "low": 1, "info": 0}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# 18 条规则目录（全部已实现）
ALL = [
    {
        "id": "R-01", "cat": "persist", "sev": "info", "name": "常规软件开机自启核验",
        "source": "Registry Run/RunOnce（HKLM/HKCU × 64/32 位视图）+ 启动文件夹",
        "desc": "枚举全部自启项并逐一核验数字签名。签名有效或在系统受保护目录内的条目仅作提示、不扣分；带异常参数或位于可写目录的条目交给 R-02、R-03 单独判定。",
        "attack": "T1547.001", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-02", "cat": "persist", "sev": "medium", "name": "启动项命令行指向脚本宿主或异常参数",
        "source": "Registry Run/RunOnce 值数据",
        "desc": "启动项命令行以 PowerShell、WScript、CScript、mshta、rundll32、regsvr32、cmd 等脚本宿主或解释器开头，或包含编码命令、Base64 解码、隐藏窗口、远程下载等参数时命中。",
        "attack": "T1547.001 / T1059", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-03", "cat": "persist", "sev": "medium", "name": "临时目录无签名自启项",
        "source": "Registry Run/RunOnce 值数据 + WinVerifyTrust 签名核验",
        "desc": "自启项指向的可执行文件位于用户可写目录（%TEMP%、%APPDATA%、%PUBLIC%、下载目录等）且无有效数字签名时命中。可写目录中的程序无需管理员权限即可被替换。",
        "attack": "T1547.001 / T1036", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-04", "cat": "persist", "sev": "high", "name": "计划任务编码执行特征",
        "source": "C:\\Windows\\System32\\Tasks 下的任务 XML",
        "desc": "解析任务动作的命令行，命中以下任一特征即判定为高危：-EncodedCommand 或 -enc 加长 Base64 串、FromBase64String/DownloadString/Invoke-Expression/net.WebClient/bitsadmin/certutil -urlcache、mshta 或 regsvr32 拉起远程脚本、PowerShell 搭配隐藏窗口参数。",
        "attack": "T1053.005", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-05", "cat": "account", "sev": "info", "name": "管理员组成员核对",
        "source": "NetLocalGroupGetMembers（Administrators 组）",
        "desc": "列出本地管理员组全部成员供人工核对，属于提示类规则，不参与扣分。",
        "attack": "T1078.003", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-06", "cat": "account", "sev": "low", "name": "自动登录与凭据保存",
        "source": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        "desc": "AutoAdminLogon=1 时命中，表示登录凭据被保存；若同时存在明文 DefaultPassword 值，在证据中单独标明（不输出密码内容）。",
        "attack": "T1552.002", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-07", "cat": "remote", "sev": "medium", "name": "远程桌面与放行规则",
        "source": "Windows EditionID + Terminal Server 注册表 fDenyTSConnections + 防火墙规则注册表",
        "desc": "Windows 家庭版（Core、CoreSingleLanguage、CoreCountrySpecific、CoreN）不提供远程桌面主机功能，本规则标记为不适用并跳过；其他版本以及 EditionID 为空或未知时，fDenyTSConnections=0（允许远程桌面）时命中，若入站规则同时放行 TCP 3389，写入同一发现的证据并在标题中体现。",
        "attack": "T1021.001", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-08", "cat": "remote", "sev": "low", "name": "远程控制软件识别",
        "source": "Toolhelp32 进程快照 + 服务注册表",
        "desc": "按已知远程控制软件名单（ToDesk、向日葵/Sunlogin、AnyDesk、TeamViewer、RustDesk、AweSun/Oray 等）匹配进程名与服务 ImagePath。合法软件，命中仅作提示。",
        "attack": "T1219", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-09", "cat": "network", "sev": "low", "name": "hosts 映射比对",
        "source": "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "desc": "忽略注释、空行与 localhost 默认条目。仅存在 0.0.0.0 / :: 屏蔽映射时判为低危；存在指向其他 IP 的映射时为中危。",
        "attack": "T1565 / T1090", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-10", "cat": "network", "sev": "low", "name": "系统与浏览器代理",
        "source": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        "desc": "WinINET 代理已启用且代理服务器不是本机地址时命中；仅配置了非本地的自动配置脚本（PAC）时同样命中。现代应用多使用独立代理栈，本规则只覆盖系统级 WinINET 配置。",
        "attack": "T1090", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-11", "cat": "network", "sev": "medium", "name": "监听端口与对外连接",
        "source": "GetExtendedTcpTable（iphlpapi，IPv4/IPv6 TCP 表带进程归属）+ Win32_Process",
        "desc": "枚举监听端口与已建立连接并关联进程：对外可达的监听端口或公网方向的已建立连接，其进程位于用户可写目录且无有效数字签名，或属于 PowerShell/cmd/wscript/mshta 等脚本宿主与解释器时命中。仅监听回环地址的连接不参与判定，以控制误报。",
        "attack": "T1049 / T1071", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-12", "cat": "process", "sev": "high", "name": "隐藏窗口脚本宿主进程",
        "source": "Win32_Process 进程与命令行（PowerShell CIM 只读查询）+ 父进程链",
        "desc": "进程为 PowerShell/pwsh/wscript/cscript/mshta/rundll32/regsvr32/cmd 等脚本宿主，且命令行包含编码命令（-EncodedCommand/-enc）、隐藏窗口（-WindowStyle Hidden/-w hidden）、Base64 解码或远程下载特征、或 mshta/regsvr32 拉起远程脚本时命中。体检程序自身的内部只读查询进程已排除。",
        "attack": "T1059.001", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-13", "cat": "process", "sev": "medium", "name": "可疑服务与驱动注册",
        "source": "HKLM\\SYSTEM\\CurrentControlSet\\Services",
        "desc": "服务的 ImagePath 解析后指向用户可写目录，或服务程序直接是 PowerShell/cmd/mshta/wscript 等脚本宿主时命中。位于 Program Files 或 System32 的服务不做无签名判断，以控制误报。",
        "attack": "T1543.003", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-14", "cat": "browser", "sev": "medium", "name": "扩展权限与加载来源",
        "source": "Chrome / Edge 配置文件中的 Preferences 与 Secure Preferences",
        "desc": "扩展加载方式为“已解压”（location=4）时命中；或扩展请求 <all_urls> 等全站权限、没有 update_url 且来源不是内置/组件时命中。",
        "attack": "T1176", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-15", "cat": "browser", "sev": "low", "name": "浏览器主页与搜索劫持",
        "source": "Chrome/Edge Preferences（主页、启动页、默认搜索）+ 桌面/开始菜单/任务栏 .lnk 快捷方式参数",
        "desc": "核对浏览器主页、启动页与默认搜索地址：不属于主流搜索引擎、常规门户或浏览器内置页时命中；桌面、开始菜单、启动文件夹与任务栏固定项中的浏览器快捷方式被追加 http(s) 网址参数时命中。",
        "attack": "T1547 / T1185", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-16", "cat": "protect", "sev": "high", "name": "Defender 排除项与实时防护",
        "source": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths + Real-Time Protection + 策略键",
        "desc": "排除路径包含用户可写目录（或磁盘根目录）时命中；注册表显示实时防护被关闭（DisableRealtimeMonitoring=1 或策略 DisableAntiSpyware=1）时命中。读取受篡改保护影响失败时，规则记为 error 并在警告中说明，不计分。",
        "attack": "T1562.001", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-17", "cat": "protect", "sev": "medium", "name": "未知根证书与防护组件",
        "source": "X509Store Root（LocalMachine / CurrentUser）+ 内置主流 CA 与 OEM 根证书基线 + WinDefend/SecurityHealthService/wscsvc 服务启动类型",
        "desc": "当前用户根证书库中存在系统根证书库没有的证书时命中；系统根证书库中的根证书不在内置主流公共 CA 与 OEM 厂商基线内时命中；Windows Defender 核心服务（WinDefend）缺失或被禁用时命中。企业私有根证书与第三方工具安装的根证书会列入待核对项。",
        "attack": "T1553.004", "implemented": True, "skipNote": "",
    },
    {
        "id": "R-18", "cat": "trace", "sev": "info", "name": "系统版本与补丁",
        "source": "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion（ProductName、EditionID、DisplayVersion、CurrentBuildNumber、UBR）",
        "desc": "读取系统版本、版本标识（EditionID）、内部版本与 UBR 号，按内置版本表标注支持状态并作为上下文提示输出；不联网比对最新累积更新，仅作提示、不参与扣分。",
        "attack": "", "implemented": True, "skipNote": "",
    },
]

BY_ID = {r["id"]: r for r in ALL}


def cat_name(cat):
    for c in CATEGORIES:
        if c["id"] == cat:
            return c["name"]
    return cat


def cat_code(cat):
    for c in CATEGORIES:
        if c["id"] == cat:
            return c["code"]
    return cat
