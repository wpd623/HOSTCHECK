/* 电脑被黑了吗 · HOSTCHECK —— 数据层：类别 / 规则 / 示例发现 / 历史记录 */
'use strict';

/* =====================================================================
   数据层：类别 / 规则 / 示例发现 / 历史记录
   ===================================================================== */

var CATS = [
  { id: 'persist',  name: '持久化启动', code: 'PERSISTENCE', desc: '注册表启动项、启动文件夹、计划任务与服务', count: 4 },
  { id: 'account',  name: '账号与登录', code: 'ACCOUNTS',    desc: '本地账户、管理员组与登录配置', count: 2 },
  { id: 'remote',   name: '远程入口',   code: 'REMOTE',      desc: '远程桌面、放行规则与远控软件', count: 2 },
  { id: 'network',  name: '网络与劫持', code: 'NETWORK',     desc: 'hosts、代理、监听端口与外联域名', count: 3 },
  { id: 'process',  name: '进程与服务', code: 'PROCESSES',   desc: '隐藏窗口进程、脚本宿主与可疑服务', count: 2 },
  { id: 'browser',  name: '浏览器扩展', code: 'BROWSER',     desc: '扩展权限、加载来源与主页劫持', count: 2 },
  { id: 'protect',  name: '证书与防护', code: 'PROTECTION',  desc: 'Defender 排除项、根证书与系统补丁', count: 2 },
  { id: 'trace',    name: '系统痕迹',   code: 'ARTIFACTS',   desc: '系统版本、补丁级别与支持状态上下文', count: 1 }
];

var RULES = [
  { id: 'R-01', cat: 'persist', sev: 'info', name: '常规软件开机自启核验', source: 'Registry Run/RunOnce（HKLM/HKCU × 64/32 位视图）+ 启动文件夹', desc: '枚举全部自启项并逐一核验数字签名。签名有效或在系统受保护目录内的条目仅作提示、不扣分；带异常参数或位于可写目录的条目交给 R-02、R-03 单独判定。', attack: 'T1547.001', implemented: true },
  { id: 'R-02', cat: 'persist', sev: 'medium', name: '启动项命令行指向脚本宿主或异常参数', source: 'Registry Run/RunOnce 值数据', desc: '启动项命令行以 PowerShell、WScript、CScript、mshta、rundll32、regsvr32、cmd 等脚本宿主或解释器开头，或包含编码命令、Base64 解码、隐藏窗口、远程下载等参数时命中。', attack: 'T1547.001 / T1059', implemented: true },
  { id: 'R-03', cat: 'persist', sev: 'medium', name: '临时目录无签名自启项', source: 'Registry Run/RunOnce 值数据 + WinVerifyTrust 签名核验', desc: '自启项指向的可执行文件位于用户可写目录（%TEMP%、%APPDATA%、%PUBLIC%、下载目录等）且无有效数字签名时命中。可写目录中的程序无需管理员权限即可被替换。', attack: 'T1547.001 / T1036', implemented: true },
  { id: 'R-04', cat: 'persist', sev: 'high', name: '计划任务编码执行特征', source: 'C:\\Windows\\System32\\Tasks 下的任务 XML', desc: '解析任务动作的命令行，命中以下任一特征即判定为高危：-EncodedCommand 或 -enc 加长 Base64 串、FromBase64String/DownloadString/Invoke-Expression/net.WebClient/bitsadmin/certutil -urlcache、mshta 或 regsvr32 拉起远程脚本、PowerShell 搭配隐藏窗口参数。', attack: 'T1053.005', implemented: true },
  { id: 'R-05', cat: 'account', sev: 'info', name: '管理员组成员核对', source: 'NetLocalGroupGetMembers（Administrators 组）', desc: '列出本地管理员组全部成员供人工核对，属于提示类规则，不参与扣分。', attack: 'T1078.003', implemented: true },
  { id: 'R-06', cat: 'account', sev: 'low', name: '自动登录与凭据保存', source: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', desc: 'AutoAdminLogon=1 时命中，表示登录凭据被保存；若同时存在明文 DefaultPassword 值，在证据中单独标明（不输出密码内容）。', attack: 'T1552.002', implemented: true },
  { id: 'R-07', cat: 'remote', sev: 'medium', name: '远程桌面与放行规则', source: 'Windows EditionID + Terminal Server 注册表 fDenyTSConnections + 防火墙规则注册表', desc: 'Windows 家庭版（Core、CoreSingleLanguage、CoreCountrySpecific、CoreN）不提供远程桌面主机功能，本规则标记为不适用并跳过；其他版本以及 EditionID 为空或未知时，fDenyTSConnections=0（允许远程桌面）时命中，若入站规则同时放行 TCP 3389，写入同一发现的证据并在标题中体现。', attack: 'T1021.001', implemented: true },
  { id: 'R-08', cat: 'remote', sev: 'low', name: '远程控制软件识别', source: 'Toolhelp32 进程快照 + 服务注册表', desc: '按已知远程控制软件名单（ToDesk、向日葵/Sunlogin、AnyDesk、TeamViewer、RustDesk、AweSun/Oray 等）匹配进程名与服务 ImagePath。合法软件，命中仅作提示。', attack: 'T1219', implemented: true },
  { id: 'R-09', cat: 'network', sev: 'low', name: 'hosts 映射比对', source: 'C:\\Windows\\System32\\drivers\\etc\\hosts', desc: '忽略注释、空行与 localhost 默认条目。仅存在 0.0.0.0 / :: 屏蔽映射时判为低危；存在指向其他 IP 的映射时为中危。', attack: 'T1565 / T1090', implemented: true },
  { id: 'R-10', cat: 'network', sev: 'low', name: '系统与浏览器代理', source: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings', desc: 'WinINET 代理已启用且代理服务器不是本机地址时命中；仅配置了非本地的自动配置脚本（PAC）时同样命中。现代应用多使用独立代理栈，本规则只覆盖系统级 WinINET 配置。', attack: 'T1090', implemented: true },
  { id: 'R-11', cat: 'network', sev: 'medium', name: '监听端口与对外连接', source: 'GetExtendedTcpTable（iphlpapi，IPv4/IPv6 TCP 表带进程归属）+ Win32_Process', desc: '枚举监听端口与已建立连接并关联进程：对外可达的监听端口或公网方向的已建立连接，其进程位于用户可写目录且无有效数字签名，或属于 PowerShell/cmd/wscript/mshta 等脚本宿主与解释器时命中。仅监听回环地址的连接不参与判定，以控制误报。', attack: 'T1049 / T1071', implemented: true },
  { id: 'R-12', cat: 'process', sev: 'high', name: '隐藏窗口脚本宿主进程', source: 'Win32_Process 进程与命令行（PowerShell CIM 只读查询）+ 父进程链', desc: '进程为 PowerShell/pwsh/wscript/cscript/mshta/rundll32/regsvr32/cmd 等脚本宿主，且命令行包含编码命令（-EncodedCommand/-enc）、隐藏窗口（-WindowStyle Hidden/-w hidden）、Base64 解码或远程下载特征、或 mshta/regsvr32 拉起远程脚本时命中。体检程序自身的内部只读查询进程已排除。', attack: 'T1059.001', implemented: true },
  { id: 'R-13', cat: 'process', sev: 'medium', name: '可疑服务与驱动注册', source: 'HKLM\\SYSTEM\\CurrentControlSet\\Services', desc: '服务的 ImagePath 解析后指向用户可写目录，或服务程序直接是 PowerShell/cmd/mshta/wscript 等脚本宿主时命中。位于 Program Files 或 System32 的服务不做无签名判断，以控制误报。', attack: 'T1543.003', implemented: true },
  { id: 'R-14', cat: 'browser', sev: 'medium', name: '扩展权限与加载来源', source: 'Chrome / Edge 配置文件中的 Preferences 与 Secure Preferences', desc: '扩展加载方式为“已解压”（location=4）时命中；或扩展请求 <all_urls> 等全站权限、没有 update_url 且来源不是内置/组件时命中。', attack: 'T1176', implemented: true },
  { id: 'R-15', cat: 'browser', sev: 'low', name: '浏览器主页与搜索劫持', source: 'Chrome/Edge Preferences（主页、启动页、默认搜索）+ 桌面/开始菜单/任务栏 .lnk 快捷方式参数', desc: '核对浏览器主页、启动页与默认搜索地址：不属于主流搜索引擎、常规门户或浏览器内置页时命中；桌面、开始菜单、启动文件夹与任务栏固定项中的浏览器快捷方式被追加 http(s) 网址参数时命中。', attack: 'T1547 / T1185', implemented: true },
  { id: 'R-16', cat: 'protect', sev: 'high', name: 'Defender 排除项与实时防护', source: 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths + Real-Time Protection + 策略键', desc: '排除路径包含用户可写目录（或磁盘根目录）时命中；注册表显示实时防护被关闭（DisableRealtimeMonitoring=1 或策略 DisableAntiSpyware=1）时命中。读取受篡改保护影响失败时，规则记为 error 并在警告中说明，不计分。', attack: 'T1562.001', implemented: true },
  { id: 'R-17', cat: 'protect', sev: 'medium', name: '未知根证书与防护组件', source: 'X509Store Root（LocalMachine / CurrentUser）+ 内置主流 CA 与 OEM 根证书基线 + WinDefend/SecurityHealthService/wscsvc 服务启动类型', desc: '当前用户根证书库中存在系统根证书库没有的证书时命中；系统根证书库中的根证书不在内置主流公共 CA 与 OEM 厂商基线内时命中；Windows Defender 核心服务（WinDefend）缺失或被禁用时命中。企业私有根证书与第三方工具安装的根证书会列入待核对项。', attack: 'T1553.004', implemented: true },
  { id: 'R-18', cat: 'trace', sev: 'info', name: '系统版本与补丁', source: 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion（ProductName、DisplayVersion、CurrentBuildNumber、UBR）', desc: '读取系统版本、内部版本与 UBR 号，按内置版本表标注支持状态并作为上下文提示输出；不联网比对最新累积更新，仅作提示、不参与扣分。', attack: '', implemented: true }
];

/* 每条规则的误报说明与只读人工复核步骤；由发现详情抽屉与脱敏离线报告共用 */
var RULE_GUIDE = {
  'R-01': {
    falsePositive: '部分硬件驱动、输入法、显卡辅助工具或 OEM 预装软件的启动项缺少可识别发布者，属于正常预装服务，不一定存在异常。',
    manualCheck: [
      '核对启动项名称、发布者与安装时间是否与已安装软件一致。',
      '通过软件官方卸载入口或安装记录确认其用途。',
      '仅对无法对应安装来源的条目进一步检查文件路径与数字签名。'
    ]
  },
  'R-02': {
    falsePositive: '部分软件安装脚本、企业运维脚本、驱动安装器会通过 PowerShell、cmd 或 mshta 执行一次性初始化，可能包含编码或隐藏参数。',
    manualCheck: [
      '复制命令行，核对是否包含 -EncodedCommand、-WindowStyle Hidden 或远程 URL。',
      '核对父级安装程序或所在软件目录是否为本人安装的可信软件。',
      '对照官方安装包或近期安装记录，确认该命令是否由合法安装流程产生。'
    ]
  },
  'R-03': {
    falsePositive: '便携软件、游戏启动器、更新器或开发调试程序可能放在 AppData、Temp 等可写目录且未签名，不一定是恶意程序。',
    manualCheck: [
      '确认目标文件路径、创建时间与对应软件名称。',
      '查看文件属性中的数字签名、版本信息与发布者。',
      '确认该文件是否由本人安装或由可信软件自动更新产生。'
    ]
  },
  'R-04': {
    falsePositive: '部分软件更新任务、企业运维脚本、备份工具会使用 PowerShell 编码命令或隐藏窗口参数，可能被规则命中。',
    manualCheck: [
      '在任务计划程序中查看任务名称、作者、触发器与动作。',
      '核对命令行是否包含编码命令、Base64、远程下载或隐藏窗口特征。',
      '对照软件安装记录和单位运维策略，确认任务来源。'
    ]
  },
  'R-05': {
    falsePositive: '系统内置管理员、安装系统时创建的账户、域账户或单位统一管理账户都是管理员组的正常成员。',
    manualCheck: [
      '逐个核对管理员账户名称、启用状态与最近登录时间。',
      '确认是否存在未知账户、近期新增账户或不应存在的旧账户。',
      '对不认识的账户打开“本地用户和组”查看属性与所属组。'
    ]
  },
  'R-06': {
    falsePositive: '个人电脑为免密登录或维护方便可能主动启用自动登录，属于用户自行配置，不等于被入侵。',
    manualCheck: [
      '在 Winlogon 注册表项查看 AutoAdminLogon 与 DefaultUserName（本工具不读取密码内容）。',
      '确认该配置是否由本人或管理员主动设置。',
      '如非本人配置，按官方途径关闭自动登录并更换重要账户密码。'
    ]
  },
  'R-07': {
    falsePositive: '用户或远程办公场景会主动开启远程桌面并放行 3389 端口，属于正常使用配置。',
    manualCheck: [
      '在“设置 → 系统 → 远程桌面”确认是否由本人开启。',
      '在防火墙入站规则中核对 3389 放行范围与来源地址。',
      '如不需要远程桌面，按官方设置关闭功能并移除对应放行规则。'
    ]
  },
  'R-08': {
    falsePositive: 'ToDesk、向日葵、AnyDesk、TeamViewer 等属于合法远程控制软件，安装后会被识别，仅作提示。',
    manualCheck: [
      '确认进程路径、数字签名与软件发布者。',
      '核对是否为本人安装，以及最近的远程连接或使用记录。',
      '非本人安装时，再进一步检查其服务、启动项和网络连接。'
    ]
  },
  'R-09': {
    falsePositive: '广告拦截、开发调试、企业内网系统或某些正版软件可能主动写入 hosts 映射。',
    manualCheck: [
      '打开 hosts 文件核对映射域名与 IP 地址是否符合预期。',
      '确认该条目是否由本人或可信软件写入。',
      '对无法解释的映射，在备份原文件后手动移除并观察是否恢复。'
    ]
  },
  'R-10': {
    falsePositive: '代理工具、VPN、抓包工具、企业网络配置会启用系统代理或 PAC 脚本，不一定是劫持。',
    manualCheck: [
      '在 Internet 设置 → 连接 → 局域网设置中查看代理地址与 PAC 地址。',
      '确认对应代理软件是否为本人安装并正在使用。',
      '关闭未知代理前先确认当前网络是否依赖该配置。'
    ]
  },
  'R-11': {
    falsePositive: '开发服务器、远程办公工具、下载工具或游戏联机服务可能以脚本宿主启动并监听非回环地址，可能属于正常业务。',
    manualCheck: [
      '用 netstat -ano 或资源监视器核对监听端口对应的 PID 与进程路径。',
      '查看进程的数字签名、命令行和启动方式。',
      '判断该端口是否由本人运行的服务使用，或是否在预期时间之外出现。'
    ]
  },
  'R-12': {
    falsePositive: '软件安装器、更新器、计划任务或运维脚本可能使用隐藏窗口和编码参数，合法软件也可能触发。',
    manualCheck: [
      '查看进程的父进程、命令行与启动来源。',
      '对照最近的软件安装、更新或计划任务记录。',
      '确认是否为本人触发或可信软件产生，再决定是否需要进一步排查。'
    ]
  },
  'R-13': {
    falsePositive: '绿色软件、驱动工具、虚拟化软件或调试工具可能把服务 ImagePath 指向用户可写目录。',
    manualCheck: [
      '在 services.msc 中查看服务名称、显示名、启动类型与 ImagePath。',
      '核对服务程序的文件签名、创建时间与所在目录。',
      '确认该服务是否属于已安装软件或硬件驱动所需。'
    ]
  },
  'R-14': {
    falsePositive: '开发者模式加载的解压扩展、企业策略扩展、无商店更新地址的扩展可能被规则命中，但属于正常业务或开发用途。',
    manualCheck: [
      '打开浏览器扩展管理页，核对扩展名称、版本与来源。',
      '确认扩展是否为本人安装、单位统一部署或正在开发的插件。',
      '对不认识的扩展，可先在浏览器设置中禁用并观察页面行为。'
    ]
  },
  'R-15': {
    falsePositive: '企业主页、自定义新标签页、单位搜索地址或浏览器快捷方式参数可能改变主页与搜索，不一定是劫持。',
    manualCheck: [
      '在浏览器设置中核对启动页、主页与默认搜索引擎。',
      '检查桌面、任务栏和开始菜单快捷方式的目标参数是否带额外网址。',
      '确认该设置是否为本人或单位策略主动配置。'
    ]
  },
  'R-16': {
    falsePositive: '杀毒软件、开发工具、游戏反作弊或企业策略可能添加排除路径；第三方安全软件接管防护时也可能显示实时防护关闭。',
    manualCheck: [
      '在 Windows 安全中心 → 病毒和威胁防护中核对排除项与实时防护状态。',
      '确认排除路径是否为本人或可信软件添加，是否指向用户可写目录。',
      '普通权限下排除项可能读取受限，报告会标记“未完成检查”，该项不计分。'
    ]
  },
  'R-17': {
    falsePositive: '企业私有 CA、抓包工具、OEM 预装根证书或第三方杀毒软件接管安全中心都可能触发本规则。',
    manualCheck: [
      '在 certmgr.msc 中查看“受信任的根证书颁发机构”里的颁发者、有效期与用途。',
      '核对证书是否与已安装软件、抓包调试工具或单位环境对应。',
      '确认 WinDefend、SecurityHealthService 是否被其他安全软件正常接管。'
    ]
  },
  'R-18': {
    falsePositive: '系统版本较旧、关闭自动更新或单位统一管理补丁时会产生提示，本项不扣分，仅作上下文参考。',
    manualCheck: [
      '在“设置 → 系统 → 关于”中核对 Windows 版本与内部版本号。',
      '在 Windows 更新中查看最近安装的累积更新记录。',
      '如设备由单位统一管理，以单位补丁策略为准。'
    ]
  }
};

function ruleGuide(ruleId) {
  return RULE_GUIDE[ruleId] || {
    falsePositive: '该规则按确定性条件命中，仍可能是正常软件配置或使用习惯造成，请结合证据位置核对。',
    manualCheck: ['核对证据位置与对应软件来源。', '确认是否为本人的正常配置或可信软件行为。', '如有疑问，保留原始证据后再进行人工核查。']
  };
}

var BASE_FINDINGS = [
  {
    id: 'f1', rule: 'R-04', cat: 'persist', sev: 'high', time: '03:12', status: 'open',
    related: ['f2'],
    title: '计划任务中包含编码执行的 PowerShell 指令',
    brief: '任务 \\Microsoft\\Windows\\SystemUI\\CacheTask 的动作使用 -EncodedCommand 执行隐藏脚本，创建于 2026-12-14 03:12。',
    conclusion: '该计划任务的动作采用 Base64 编码的 PowerShell 指令并以隐藏窗口运行。任务创建时间与系统更新记录、已安装软件的安装时间均不匹配；任务当前处于“就绪”状态，将在用户登录后触发并每 30 分钟重复执行。',
    evidence: [
      ['任务路径', '\\Microsoft\\Windows\\SystemUI\\CacheTask'],
      ['执行动作', 'powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0A…（已截断）'],
      ['触发器', '登录时 · 每 30 分钟重复'],
      ['创建时间', '2026-12-14 03:12:41'],
      ['运行账户', 'NT AUTHORITY\\SYSTEM'],
      ['数字签名', '无'],
      ['任务状态', '就绪（Ready）']
    ],
    basis: '规则 R-04 同时命中三项特征：EncodedCommand 参数、隐藏窗口标志、创建时间与软件安装记录不符。单一特征可能由运维脚本误用，三项同时成立且无对应软件记录时，判定为高危。',
    actions: [
      '禁用该计划任务并导出任务 XML 留档',
      '检查 %APPDATA% 与 %PUBLIC% 目录下近 72 小时创建的 .ps1 / .vbs 文件',
      '核对同一时间段的登录日志（安全事件 4624）与任务创建日志（事件 106）'
    ],
    fix: false, fixLabel: '禁用该计划任务',
    fixNote: '已调用 Task Scheduler 接口禁用该任务，任务 XML 已备份至本机 %LOCALAPPDATA%\\HostCheck\\backup\\。'
  },
  {
    id: 'f2', rule: 'R-16', cat: 'protect', sev: 'high', time: '03:13', status: 'open',
    related: ['f1', 'f5'],
    title: 'Windows Defender 排除路径包含用户公用下载目录',
    brief: '排除路径中包含 C:\\Users\\Public\\Downloads\\cache，该目录不属于任何已安装软件的默认路径。',
    conclusion: 'Defender 的排除路径通常由管理员显式添加，并指向具体的程序文件或开发目录。将公共下载目录整体排除，意味着其中释放的文件不会被实时防护扫描。该配置与关闭实时防护在效果上接近，且修改时间与 f1 的计划任务创建时间相差 24 秒，二者可能属于同一操作序列。',
    evidence: [
      ['排除路径', 'C:\\Users\\Public\\Downloads\\cache\\'],
      ['配置位置', 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths'],
      ['修改时间', '2026-12-14 03:13:05'],
      ['目录状态', '存在（含 3 个文件）'],
      ['实时防护', '已启用'],
      ['关联发现', 'f1（时间差 24 秒）']
    ],
    basis: '规则 R-16 在排除路径指向用户可写目录时命中。Defender 配置更改会记录安全事件 5007，可与系统日志中的操作者账户相互印证。',
    actions: [
      '移除该排除路径，并确认实时防护处于开启状态',
      '检查该目录下 3 个文件的可执行属性与数字签名',
      '在事件查看器中导出 Defender 事件 5007，核对修改来源'
    ],
    fix: false, fixLabel: '移除该排除路径',
    fixNote: '已移除排除路径并触发一次快速扫描。原配置值已备份至本机 HostCheck 目录。'
  },
  {
    id: 'f3', rule: 'R-03', cat: 'persist', sev: 'medium', time: '22:48', status: 'open',
    title: '用户临时目录存在无数字签名的开机自启项',
    brief: 'HKCU\\...\\Run 下的 “SysCacheUpdate” 指向 %TEMP%\\syscache\\svc.exe，文件无数字签名。',
    conclusion: '自启项位于用户配置单元，无需管理员权限即可写入。目标文件位于临时目录且不带数字签名，正常软件很少以此方式长期驻留。仅凭自启位置不足以定性，需要结合文件来源确认。',
    evidence: [
      ['注册表位置', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'],
      ['值名称', 'SysCacheUpdate'],
      ['命令行', '"%TEMP%\\syscache\\svc.exe" -bg'],
      ['文件签名', '无'],
      ['文件写入时间', '2026-12-13 22:48:10'],
      ['文件大小', '412 KB'],
      ['首次记录', '本次体检']
    ],
    basis: '规则 R-03 要求“可写目录 + 无签名 + 自启位置”三项同时成立。部分绿色软件也可能写入 Run 键，因此等级定为中危，处置前建议先确认来源。',
    actions: [
      '禁用该自启项，并将目标文件复制到隔离目录留样',
      '核对文件哈希的公开情报（需联网，本项目不自动上传）',
      '确认非本人安装后，删除注册表值与文件'
    ],
    fix: false, fixLabel: '禁用该自启项',
    fixNote: '已在启动项中禁用该条目，原注册表值已导出备份，可随时撤销。'
  },
  {
    id: 'f4', rule: 'R-07', cat: 'remote', sev: 'medium', time: '22:18', status: 'open',
    title: '远程桌面已启用，且入站规则对所有网络放行',
    brief: 'TermService 正在运行，fDenyTSConnections=0；防火墙规则“远程桌面”的作用域为 Any。',
    conclusion: '启用远程桌面本身并不代表设备已被入侵。它扩大了可被尝试登录的网络入口；若该功能并非主动使用，或暴露在不可信网络之中，风险会相应上升。',
    evidence: [
      ['TermService', '正在运行'],
      ['允许远程桌面', '是（fDenyTSConnections = 0）'],
      ['防火墙规则', '远程桌面 · TCP 3389 · 作用域 Any'],
      ['监听地址', '0.0.0.0:3389'],
      ['最近远程登录', '安全日志中无成功记录']
    ],
    basis: '规则 R-07 属配置类风险，不作为入侵证据。判定等级为中危，是因为“启用”与“全网络放行”同时成立。',
    actions: [
      '如不使用，直接关闭远程桌面',
      '如需使用，将入站规则作用域收窄为指定 IP 段，并启用账户锁定策略'
    ],
    fix: false, fixLabel: '关闭远程桌面',
    fixNote: '已关闭远程桌面并移除对应的放行规则（已备份）。'
  },
  {
    id: 'f5', rule: 'R-14', cat: 'browser', sev: 'medium', time: '21:07', status: 'open',
    related: ['f6'],
    title: '浏览器扩展请求访问所有站点的权限，且非商店来源',
    brief: '“PageBoost” 扩展的 host_permissions 为 <all_urls>，加载方式为“已解压后加载”。',
    conclusion: '访问全部站点的权限允许扩展读取并修改任意网页内容，包括 Cookie 与表单数据。以解压目录方式加载的扩展不经过商店审核，也不会自动更新，其权限变化不会被用户察觉。',
    evidence: [
      ['浏览器', 'Google Chrome 131'],
      ['扩展名称', 'PageBoost 1.2.3'],
      ['权限', 'host_permissions: <all_urls> · tabs · storage'],
      ['加载方式', '已解压的扩展（Load unpacked）'],
      ['安装时间', '2026-12-12 21:07'],
      ['扩展 ID', 'hpjfkdl…（非商店 ID 格式）']
    ],
    basis: '规则 R-14 关注权限与来源的组合。是否为本人安装需要确认；若无法确认来源，建议直接移除。',
    actions: [
      '在 chrome://extensions 中停用并移除该扩展',
      '检查浏览器主页、默认搜索引擎与代理设置是否被同步修改'
    ],
    fix: false, fixLabel: '在浏览器中停用该扩展',
    fixNote: '已尝试调用扩展管理接口停用 PageBoost。如浏览器正在运行，将在下次启动时生效。'
  },
  {
    id: 'f6', rule: 'R-10', cat: 'network', sev: 'low', time: '21:08', status: 'open',
    related: ['f5'],
    title: '系统代理配置指向非本地地址',
    brief: 'WinINET 代理为 45.xx.xx.xx:8080，且“绕过本地地址”选项被关闭。',
    conclusion: '非本机代理意味着所有 HTTP(S) 请求都会经过第三方节点。若并非本人配置，常见于广告软件或恶意扩展篡改。该配置写入时间与浏览器扩展的安装时间仅相差 1 分钟。',
    evidence: [
      ['代理服务器', '45.xx.xx.xx:8080'],
      ['配置位置', 'HKCU\\...\\Internet Settings\\ProxyServer'],
      ['绕过本地地址', '否'],
      ['配置时间', '2026-12-12 21:08'],
      ['关联发现', 'f5（时间差约 1 分钟）']
    ],
    basis: '规则 R-10 属提示级配置风险。该项本身不改变系统安全机制，但会扩大凭据泄露的可能性。',
    actions: [
      '如非本人设置，恢复为“自动检测设置”',
      '同步检查当前浏览器的代理配置与扩展权限'
    ],
    fix: false, fixLabel: '恢复默认代理设置',
    fixNote: '已恢复为“自动检测设置”，原代理地址已写入备份文件。'
  },
  {
    id: 'f7', rule: 'R-09', cat: 'network', sev: 'low', time: '11-29', status: 'open',
    related: ['f11'],
    title: 'hosts 文件存在 2 条非默认映射',
    brief: '两条映射指向 0.0.0.0，用于屏蔽更新域名，可能导致安全更新无法正常获取。',
    conclusion: 'hosts 映射会把特定域名解析到 0.0.0.0，从而阻断相应访问。此类条目常见于“去广告 / 屏蔽更新”类脚本，地址本身不指向恶意服务器，但会影响系统更新的正常获取。',
    evidence: [
      ['hosts 路径', 'C:\\Windows\\System32\\drivers\\etc\\hosts'],
      ['非默认条目', '2 条'],
      ['内容', '0.0.0.0 update.microsoft.com · 0.0.0.0 au.download.windowsupdate.com'],
      ['最后修改', '2026-11-29 14:02']
    ],
    basis: '规则 R-09 通过哈希比对判断 hosts 是否被改动，并单独标注指向 0.0.0.0 的屏蔽项。',
    actions: [
      '确认用途后选择保留或恢复默认 hosts',
      '恢复后执行一次 Windows 更新检查，确认补丁可正常获取'
    ],
    fix: false, fixLabel: '恢复默认 hosts',
    fixNote: '已移除两条非默认映射，原 hosts 已备份。'
  },
  {
    id: 'f8', rule: 'R-06', cat: 'account', sev: 'low', time: '10-30', status: 'open',
    title: '已保存自动登录凭据',
    brief: 'AutoAdminLogon=1，且 DefaultPassword 以明文形式保存在注册表中。',
    conclusion: '启用自动登录后，能够读取该注册表键的本地程序或账户即可获知登录口令。该配置常见于个人设备为省去开机的登录步骤而设置，但会降低本机凭据的防护强度。',
    evidence: [
      ['配置位置', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'],
      ['AutoAdminLogon', '1'],
      ['DefaultUserName', 'TEST-PC-01\\admin'],
      ['DefaultPassword', '已存在（明文）']
    ],
    basis: '规则 R-06 属配置类提示；不判断口令强度。',
    actions: [
      '清除自动登录配置，改用 PIN 或 Windows Hello',
      '为管理员账户设置独立强密码，并确认该密码未在其他网站使用'
    ],
    fix: false
  },
  {
    id: 'f9', rule: 'R-08', cat: 'remote', sev: 'low', time: '22:18', status: 'open',
    title: '远程控制软件处于运行状态',
    brief: 'ToDesk 服务 ToDesk_Service 正在运行，监听端口 4000，程序文件带有效数字签名。',
    conclusion: '远程控制软件本身合法，常用于远程办公与协助。风险取决于安装是否由本人完成，以及是否开启了无人值守访问。',
    evidence: [
      ['进程', 'ToDesk.exe'],
      ['服务', 'ToDesk_Service'],
      ['监听端口', '4000/TCP'],
      ['数字签名', '有效（ToDesk）'],
      ['安装路径', 'C:\\Program Files\\ToDesk\\']
    ],
    basis: '规则 R-08 识别已知远控软件及其签名状态。合法签名降级为提示。',
    actions: [
      '确认是否为本人安装',
      '不使用时取消开机自启，并在软件内开启二次验证'
    ],
    fix: false
  },
  {
    id: 'f10', rule: 'R-05', cat: 'account', sev: 'info', time: '22:18', status: 'open',
    title: '管理员组包含 2 个本地账户',
    brief: '内置 Administrator 处于禁用状态；实际管理员为 admin 与 admin2 两个账户。',
    conclusion: '同一台个人设备上存在两个启用状态的本地管理员账户较为少见。若 admin2 并非本人或信任人员创建，应重点核查其来源。',
    evidence: [
      ['admin', '最近登录 2026-12-16 22:05'],
      ['admin2', '最近登录 2026-12-10 19:42'],
      ['Administrator', '已禁用'],
      ['Guest', '已禁用']
    ],
    basis: '规则 R-05 仅提供成员清单与最近登录时间，等级为提示，需人工确认。',
    actions: [
      '核对 admin2 是否为本人或信任人员创建',
      '对不再使用的管理员账户执行禁用'
    ],
    fix: false
  },
  {
    id: 'f11', rule: 'R-18', cat: 'trace', sev: 'info', time: '22:18', status: 'open',
    related: ['f7'],
    title: '系统补丁落后 2 个累积更新',
    brief: '当前版本 Windows 11 23H2（22631.4169），最新累积更新为 KB5041585。',
    conclusion: '未安装的累积更新可能包含已公开的远程代码执行漏洞修复。该提示不代表设备已被入侵，但会扩大被自动化利用的可能。',
    evidence: [
      ['版本', 'Windows 11 23H2'],
      ['内部版本', '22631.4169'],
      ['最新累积更新', 'KB5041585'],
      ['落后数量', '2']
    ],
    basis: '规则 R-18 读取更新历史并比对当前版本，属维护类提示。',
    actions: [
      '在“Windows 更新”中安装最新累积更新并重启',
      '恢复 hosts 后重新检查更新'
    ],
    fix: false
  },
  {
    id: 'f12', rule: 'R-01', cat: 'persist', sev: 'info', time: '22:18', status: 'open',
    title: '检测到 3 项常规软件开机自启',
    brief: 'WeChat、QQNT、Steam 三项自启，均带有效数字签名，发布者与安装路径一致。',
    conclusion: '三项均为已安装软件的常规自启行为，签名有效且路径位于 Program Files 或官方安装目录，未发现异常。',
    evidence: [
      ['WeChat', '签名有效 · C:\\Program Files\\Tencent\\WeChat\\'],
      ['QQNT', '签名有效 · C:\\Program Files\\Tencent\\QQNT\\'],
      ['Steam', '签名有效 · C:\\Program Files (x86)\\Steam\\']
    ],
    basis: '规则 R-01 对签名有效、发布者可识别的自启项仅作提示，不参与扣分。',
    actions: [
      '无需处理；如希望降低开机负载，可在任务管理器“启动”页中禁用'
    ],
    fix: false
  }
];

var HISTORY = [
  { date: '2026-11-02', time: '09:41', score: 96, high: 0, medium: 0, low: 4, info: 3, note: '首次体检：系统为出厂状态，仅发现 4 项配置类提示。' },
  { date: '2026-11-18', time: '21:05', score: 92, high: 0, medium: 1, low: 5, info: 3, note: '新增远程桌面放行规则；其余与上次一致。' },
  { date: '2026-12-02', time: '22:14', score: 88, high: 0, medium: 2, low: 4, info: 3, note: '新增浏览器扩展与 hosts 修改。' },
  { date: '2026-12-10', time: '20:33', score: 81, high: 1, medium: 2, low: 4, info: 3, note: '首次记录可疑计划任务；当时未关联到 Defender 排除项。' },
  { date: '2026-12-16', time: '22:18', score: 71, high: 2, medium: 3, low: 4, info: 3, note: '本次体检：新增 Defender 排除项与来源不明的浏览器扩展，确认计划任务编码执行特征。', current: true }
];

var SEV = {
  high:   { label: '高危', cls: 'high', deduct: 8 },
  medium: { label: '中危', cls: 'med',  deduct: 3 },
  low:    { label: '低危', cls: 'low',  deduct: 1 },
  info:   { label: '提示', cls: 'info', deduct: 0 }
};
var SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
var STATUS_LABEL = { open: '待处理', fixed: '已处理', whitelist: '已加白', ack: '已确认' };
