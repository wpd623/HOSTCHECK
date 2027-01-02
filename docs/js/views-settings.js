/* 电脑被黑了吗 · HOSTCHECK —— 视图：设置与真机报告辅助 */
'use strict';

/* =====================================================================
   视图：设置
   ===================================================================== */

function viewSettings() {
  var wl = state.findings.filter(function (f) { return f.status === 'whitelist'; });
  var wlHTML = wl.length ? wl.map(function (f) {
    return '<div class="wl-row"><span class="wl-t">' + esc(f.title) + '</span><span class="mono" style="font-size:11.5px;color:var(--ink-3)">' + f.rule + '</span><button class="text-btn" type="button" data-unwhitelist="' + f.id + '">移出白名单</button></div>';
  }).join('') : '<span class="set-note" style="margin-top:0">暂无白名单项目。在风险详情中将条目加入白名单后，会显示在这里，且不再计入评分。</span>';

  var toggles = CATS.map(function (c) {
    var on = state.disabled.indexOf(c.id) < 0;
    return '<div class="toggle-row"><span>' + c.name + '</span><button class="switch' + (on ? ' on' : '') + '" type="button" role="switch" aria-checked="' + on + '" aria-label="' + c.name + '" data-toggle-cat="' + c.id + '"></button></div>';
  }).join('');

  return '' +
  '<div class="wrap">' +
    '<div class="page-head">' +
      '<a class="back-link" href="#/home">← 返回概览</a>' +
      '<div class="eyebrow"><span class="dot"></span>SETTINGS · 设置</div>' +
      '<h1 class="page-title">设置</h1>' +
      '<p class="page-lead">' + settingsLead() + '</p>' +
    '</div>' +
    '<div class="set-list" style="margin-top:30px">' +
      realSettingRowHTML() +
      '<div class="set-row">' +
        '<div><span class="set-label">外观</span><span class="set-sub">浅色为暖纸底色，深色降低夜间使用时的亮度。</span></div>' +
        '<div><div class="seg"><button type="button" class="' + (state.theme === 'light' ? 'on' : '') + '" data-set-theme="light"><span>浅色</span></button><button type="button" class="' + (state.theme === 'dark' ? 'on' : '') + '" data-set-theme="dark"><span>深色</span></button></div></div>' +
      '</div>' +
      '<div class="set-row">' +
        '<div><span class="set-label">扫描深度</span><span class="set-sub">两种模式均执行全部 18 条规则；深度模式额外核验进程命令行与内核驱动服务签名。</span></div>' +
        '<div><div class="seg"><button type="button" class="' + (state.depth === 'quick' ? 'on' : '') + '" data-set-depth="quick"><span>快速</span></button><button type="button" class="' + (state.depth === 'deep' ? 'on' : '') + '" data-set-depth="deep"><span>深度</span></button></div>' +
          '<p class="set-note">' + (state.depth === 'quick' ? '快速体检覆盖全部 18 条规则，真实采集耗时通常为 3–10 秒。' : '深度体检在快速模式基础上补充驱动服务签名核验，耗时略有增加。') + '</p></div>' +
      '</div>' +
      '<div class="set-row">' +
        '<div><span class="set-label">检测范围</span><span class="set-sub">关闭某一类别后，该类规则不会在体检中执行。</span></div>' +
        '<div class="cat-toggles">' + toggles + '</div>' +
      '</div>' +
      '<div class="set-row">' +
        '<div><span class="set-label">白名单</span><span class="set-sub">已确认属于本人操作的项目，不计入评分。</span></div>' +
        '<div>' + wlHTML + '</div>' +
      '</div>' +
      '<div class="set-row">' +
        '<div><span class="set-label">本地数据</span><span class="set-sub">处理状态、白名单与偏好设置自动保存在本机浏览器存储中，关闭页面后再次打开仍会保留。</span></div>' +
        '<div><button class="btn btn-ghost btn-sm danger-btn" type="button" data-action="reset"><span>清除本地数据并恢复示例</span></button>' + resetNote() + '</div>' +
      '</div>' +
      '<div class="set-row">' +
        '<div><span class="set-label">关于</span><span class="set-sub">电脑被黑了吗 · HOSTCHECK</span></div>' +
        '<div><p class="set-note" style="margin-top:0">版本 v1.0.0。由 HOSTCHECK 本机只读采集程序（Python 版）与本页面（报告渲染）组成，面向 Windows 10/11，帮助普通用户理解“我的电脑是否留下了被入侵的痕迹”。18 条规则全部接入真实采集与判定；历史记录按主机与用户保存在程序目录 data\\history 中；每条发现附误报说明与只读人工复核步骤，支持导出脱敏离线 HTML 报告。</p>' +
          '<div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap"><button class="btn btn-ghost btn-sm" type="button" data-action="about"><span>检测边界</span></button><button class="btn btn-ghost btn-sm" type="button" data-action="export"><span>导出 JSON 报告</span></button></div></div>' +
      '</div>' +
    '</div>' +
  '</div>';
}/* =====================================================================
   真机报告模式：载入 HOSTCHECK 采集程序生成的报告（hostcheck-report.json）
   ===================================================================== */

var DEMO_RULES = clone(RULES);
var DEMO_CATS = clone(CATS);
var DEMO_HISTORY = clone(HISTORY);
var DEMO_SCANNED_AT = state.scannedAt;

function realMode() { return !!state.real; }

function realRuleStatus(r) {
  if (r.implemented === false) return { txt: '未实现', cls: '' };
  if (r.status === 'error') return { txt: '未完成', cls: '' };
  if (r.status === 'not-applicable') return { txt: '不适用', cls: '' };
  var hits = state.findings.filter(function (x) { return x.rule === r.id; });
  if (hits.length) return { txt: '命中 ' + hits.length, cls: 'yes' };
  return { txt: '未命中', cls: '' };
}

function normalizeReport(rep) {
  if (!rep || typeof rep !== 'object') throw new Error('文件内容不是 JSON 对象');
  if (rep.tool !== 'HOSTCHECK') throw new Error('不是 HOSTCHECK 生成的报告（tool 字段不匹配）');
  if (!Array.isArray(rep.findings) || !Array.isArray(rep.ruleHits)) throw new Error('报告缺少 findings 或 ruleHits');
  if (typeof rep.score !== 'number') throw new Error('报告缺少 score');
  return rep;
}

/* ---------- 多次真机报告：服务端按主机/用户存 data/history，离线页面回退 localStorage ---------- */
var REAL_LIST_KEY = 'hc-real-list';
var REAL_MAX = 30;
var REAL_LIST = null;

function realKey(rep) {
  var titles = (rep.findings || []).map(function (f) { return (f.rule || '') + ':' + (f.title || ''); }).join('|');
  return String(rep.scannedAt || '') + '#' + String(rep.score);
}

function hostKeyOf(host) {
  host = host || {};
  return String(host.hostname || 'unknown') + '|' + String(host.userName || 'unknown');
}
function serverHistoryOn() {
  return typeof localMode === 'function' && localMode() && window.__HC_LOCAL__.history !== false;
}
function historyStorageNote() {
  return serverHistoryOn() ? '保存在程序目录 data\\history 中，按主机与用户分文件' : '仅保存在本机浏览器';
}
function realHosts() {
  var seen = {}, out = [];
  (REAL_LIST || []).forEach(function (item) {
    var h = (item.report || {}).host || {};
    var key = item.hostKey || hostKeyOf(h);
    if (seen[key]) return;
    seen[key] = true;
    out.push({ key: key, hostname: h.hostname || 'unknown', userName: h.userName || '', windows: h.windows || '' });
  });
  return out;
}
function ensureHistHost() {
  var hosts = realHosts();
  if (!hosts.length) { state.histHost = null; return; }
  var want = state.histHost;
  var has = function (k) { return hosts.some(function (h) { return h.key === k; }); };
  if (!want) want = state.real ? hostKeyOf(state.real.host) : hosts[hosts.length - 1].key;
  if (!has(want)) want = hosts[hosts.length - 1].key;
  state.histHost = want;
}
function historyHostSelectHTML() {
  var hosts = realHosts();
  if (hosts.length < 2) return '';
  var cur = state.histHost || hosts[hosts.length - 1].key;
  var opts = hosts.map(function (h) {
    var label = h.hostname + (h.userName ? ' · ' + h.userName : '');
    return '<option value="' + esc(h.key) + '"' + (h.key === cur ? ' selected' : '') + '>' + esc(label) + '</option>';
  }).join('');
  return '<div class="hist-host"><label for="hist-host">主机 / 用户</label><select class="select" id="hist-host" aria-label="选择要查看的主机历史">' + opts + '</select><span class="hist-host-note">不同主机分开记录，不跨机比较</span></div>';
}

/* ---------- 处置后复检：记录处置基线，下一次采集/导入时自动对比 ---------- */
var RECHECK_KEY = 'hc-recheck';

function saveRecheck() {
  try {
    if (state.recheck && (state.recheck.baseline || state.recheck.result)) store(RECHECK_KEY, JSON.stringify(state.recheck));
    else localStorage.removeItem(RECHECK_KEY);
  } catch (e) {}
}
function clearRecheck() {
  state.recheck = { baseline: null, result: null, dismissed: false };
  try { localStorage.removeItem(RECHECK_KEY); } catch (e) {}
}
function recheckKeyOf(f) { return String(f.rule || '') + '|' + String(f.title || ''); }

function markRecheckBaseline() {
  if (!realMode() || !state.real) return;
  var key = realKey(state.real);
  var host = (state.real.host || {}).hostname || '';
  state.recheck = {
    baseline: {
      key: key,
      scannedAt: state.real.scannedAt || '',
      score: state.real.score,
      host: host,
      items: state.findings.map(function (f) {
        return { key: recheckKeyOf(f), rule: f.rule || '', title: f.title || '', severity: f.sev || 'info', status: f.status || 'open' };
      })
    },
    result: null,
    dismissed: false
  };
  saveRecheck();
}

function sortRecheckItems(arr) {
  return arr.slice().sort(function (a, b) {
    var d = (SEV_ORDER[a.severity] === undefined ? 9 : SEV_ORDER[a.severity]) - (SEV_ORDER[b.severity] === undefined ? 9 : SEV_ORDER[b.severity]);
    if (d) return d;
    return a.rule < b.rule ? -1 : (a.rule > b.rule ? 1 : 0);
  });
}

function computeRecheck(rep) {
  if (!rep || !state.recheck || !state.recheck.baseline) return null;
  var base = state.recheck.baseline;
  if (base.key === realKey(rep)) return null;
  var newHost = (rep.host || {}).hostname || '';
  if (base.host && newHost && base.host !== newHost) {
    state.recheck.baseline = null;
    saveRecheck();
    return null;
  }
  var newItems = (rep.findings || []).map(function (f) {
    return { key: recheckKeyOf(f), rule: f.rule || '', title: f.title || '', severity: f.severity || 'info' };
  });
  var newMap = {}, baseMap = {};
  newItems.forEach(function (it) { newMap[it.key] = it; });
  (base.items || []).forEach(function (it) { baseMap[it.key] = it; });

  var resolved = [], remaining = [], added = [];
  (base.items || []).forEach(function (it) {
    var hit = newMap[it.key];
    var handled = !!(it.status && it.status !== 'open');
    if (hit) remaining.push({ key: it.key, rule: it.rule, title: it.title, severity: hit.severity, wasStatus: it.status || 'open', handled: handled });
    else resolved.push({ key: it.key, rule: it.rule, title: it.title, severity: it.severity, wasStatus: it.status || 'open', handled: handled });
  });
  newItems.forEach(function (it) { if (!baseMap[it.key]) added.push(it); });

  var result = {
    fromScannedAt: base.scannedAt || '', toScannedAt: rep.scannedAt || '',
    fromScore: base.score, toScore: rep.score, host: newHost,
    resolved: sortRecheckItems(resolved), remaining: sortRecheckItems(remaining), added: sortRecheckItems(added),
    remainingHandled: remaining.filter(function (x) { return x.handled; }).length
  };
  state.recheck = { baseline: null, result: result, dismissed: false };
  saveRecheck();
  return result;
}

function dismissRecheck() {
  if (!state.recheck || !state.recheck.result) return;
  state.recheck.result = null;
  state.recheck.dismissed = true;
  saveRecheck();
  render();
  showToast('已关闭本次复检结果');
}

function recheckItemHTML(item, mode, openId) {
  var sev = SEV[item.severity] ? item.severity : 'info';
  var note = '';
  if (mode === 'remaining' && item.handled) note = '<span class="rc-flag">曾标记处置 · 复检仍存在</span>';
  else if (mode === 'resolved') note = '<span class="rc-flag ok">已从本次结果中消失</span>';
  else if (mode === 'remaining') note = '<span class="rc-flag warn">仍在本次结果中</span>';
  var inner = '<span class="sev-badge ' + SEV[sev].cls + '">' + SEV[sev].label + '</span>' +
    '<span class="rc-it-main"><span class="rc-it-title">' + esc(item.title || '') + '</span>' + note + '</span>' +
    (openId ? '<span class="prio-go">查看 →</span>' : '');
  return openId
    ? '<button class="rc-item" type="button" data-open="' + openId + '">' + inner + '</button>'
    : '<div class="rc-item rc-static">' + inner + '</div>';
}

function recheckHTML() {
  var r = state.recheck && state.recheck.result;
  if (!r) return '';
  var delta = r.toScore - r.fromScore;
  var deltaTxt = delta === 0 ? '评分持平' : (delta > 0 ? '评分回升 +' + delta : '评分下降 ' + delta);
  var findMap = {};
  state.findings.forEach(function (f) { findMap[recheckKeyOf(f)] = f.id; });

  function colHTML(title, sub, arr, mode) {
    var shown = arr.slice(0, 6);
    var rows = shown.length ? shown.map(function (it) {
      return recheckItemHTML(it, mode, mode === 'resolved' ? null : findMap[it.key]);
    }).join('') : '<div class="rc-empty">本次对比没有这一项。</div>';
    var more = arr.length > shown.length ? '<div class="rc-more">另有 ' + (arr.length - shown.length) + ' 项，完整结果见风险明细。</div>' : '';
    return '<div class="rc-col"><h3><span>' + title + '</span><b>' + arr.length + ' 项</b></h3><div class="rc-sub">' + sub + '</div>' + rows + more + '</div>';
  }

  var remainSub = r.remainingHandled > 0
    ? '其中 ' + r.remainingHandled + ' 项你曾标记为已处理，但复检仍在系统中命中，建议优先复核。'
    : '这些发现在复检中仍存在，可逐项核对证据。';
  return '<section class="recheck-panel" id="recheck-panel" aria-label="处置后复检结果">' +
    '<div class="rc-top"><div><span class="kicker">RECHECK / 处置后复检</span><h2 class="rc-title">复检结果：处置是否真的生效</h2></div>' +
      '<button class="text-btn" type="button" data-action="dismiss-recheck"><span>关闭</span></button></div>' +
    '<p class="rc-lead">对比 ' + esc(r.fromScannedAt || '上次采集') + ' → ' + esc(r.toScannedAt || '本次采集') + ' 两次采集：评分由 ' + r.fromScore + ' 变为 ' + r.toScore + '（' + deltaTxt + '）。这是对系统实际状态的复核，不把“已标记”当成“已修复”。' +
      (r.remainingHandled > 0 ? '<b class="rc-alert">注意：有 ' + r.remainingHandled + ' 项曾标记处置，但系统复检仍然命中。</b>' : '') + '</p>' +
    '<div class="rc-stats">' +
      '<span class="rc-stat ok"><b>' + r.resolved.length + '</b><em>已消除</em></span>' +
      '<span class="rc-stat warn"><b>' + r.remaining.length + '</b><em>仍存在</em></span>' +
      '<span class="rc-stat"><b>' + r.added.length + '</b><em>新增</em></span>' +
    '</div>' +
    '<div class="rc-cols">' +
      colHTML('已消除', '上次存在、本次采集未再命中。', r.resolved, 'resolved') +
      colHTML('仍存在', remainSub, r.remaining, 'remaining') +
      colHTML('新增', '本次新出现、上次未记录。', r.added, 'remaining') +
    '</div>' +
  '</section>';
}

function pendingRecheckHTML() {
  if (!realMode() || !state.recheck || state.recheck.result || state.recheck.dismissed) return '';
  var handled = state.findings.filter(function (f) { return f.status !== 'open'; });
  if (!handled.length) return '';
  var can = canRescan();
  var btn = can
    ? '<button class="btn btn-dark btn-sm" type="button" data-action="rescan"><span>重新采集并复核</span></button>'
    : '<button class="btn btn-dark btn-sm" type="button" data-action="import-real"><span>导入新报告复核</span></button>';
  return '<div class="recheck-pending">' +
    '<span class="rc-dot" aria-hidden="true"></span>' +
    '<div><b>已记录 ' + handled.length + ' 项处置，尚未复检</b><span>重新采集同一台主机，确认已处理项是否真的从系统中消失。标记“已处理”不会改变系统，只有复检通过才算闭环。</span></div>' +
    btn + '</div>';
}
function realListLoad() {
  try {
    var a = JSON.parse(store(REAL_LIST_KEY) || '[]');
    if (Array.isArray(a)) return a.filter(function (x) { return x && x.report && x.report.tool === 'HOSTCHECK'; }).map(function (x) {
      return { key: x.key || realKey(x.report), report: x.report, savedAt: x.savedAt || '', id: x.id || '', source: x.source || 'local', hostKey: x.hostKey || hostKeyOf((x.report || {}).host) };
    });
  } catch (e) {}
  return [];
}
function realListSave() {
  if (serverHistoryOn()) return;
  try { store(REAL_LIST_KEY, JSON.stringify(REAL_LIST)); } catch (e) {}
}

function refreshHistoryFromServer(cb) {
  if (!serverHistoryOn()) { if (cb) cb(false); return null; }
  return fetch('/api/history').then(function (r) {
    return r.json().then(function (j) { return { ok: r.ok, body: j }; });
  }).then(function (res) {
    if (!res.ok || !res.body || !Array.isArray(res.body.records)) throw new Error((res.body && res.body.error) || '历史接口返回异常');
    var arr = res.body.records.map(function (rec) {
      var rep = normalizeReport(rec.report);
      return {
        key: realKey(rep), report: rep, savedAt: rec.savedAt || '', id: rec.id || '',
        source: rec.source || 'local', hostKey: rec.hostKey || hostKeyOf(rep.host)
      };
    });
    arr.sort(function (a, b) {
      var x = String((a.report || {}).scannedAt || ''), y = String((b.report || {}).scannedAt || '');
      return x < y ? -1 : (x > y ? 1 : 0);
    });
    REAL_LIST = arr;
    ensureHistHost();
    if (state.real) state.realViewIdx = realIndexOf(state.real);
    syncRealHistory();
    if (state.view === 'history') render();
    if (cb) cb(true);
    return true;
  }).catch(function (err) {
    if (cb) cb(false);
    showToast('历史记录读取失败：' + (err && err.message ? err.message : '本机服务不可用'));
    return false;
  });
}

function serverHistoryAdd(rep, source, cb) {
  if (!serverHistoryOn()) { if (cb) cb(false); return null; }
  return fetch('/api/history', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ report: rep, source: source || 'import' })
  }).then(function (r) {
    return r.json().then(function (j) { return { ok: r.ok, body: j }; });
  }).then(function (res) {
    if (!res.ok) throw new Error((res.body && res.body.error) || '保存历史失败');
    return refreshHistoryFromServer(cb);
  }).catch(function (err) {
    if (cb) cb(false);
    showToast('历史保存失败：' + (err && err.message ? err.message : '本机服务不可用'));
    return false;
  });
}

function clearServerHistory() {
  if (!serverHistoryOn()) return;
  fetch('/api/history/clear', { method: 'POST' }).catch(function () {});
}

function realRecord(rep) {
  if (REAL_LIST === null) REAL_LIST = realListLoad();
  var k = realKey(rep);
  var hostKey = hostKeyOf(rep.host);
  for (var i = 0; i < REAL_LIST.length; i++) {
    if (REAL_LIST[i].key === k) {
      REAL_LIST[i].report = rep;
      REAL_LIST[i].hostKey = hostKey;
      realListSave();
      return;
    }
  }
  var plain = JSON.parse(JSON.stringify(rep));
  REAL_LIST.push({ key: k, report: plain, savedAt: new Date().toISOString(), source: 'local', hostKey: hostKey });
  if (REAL_LIST.length > REAL_MAX) REAL_LIST.shift();
  if (state) state.realViewIdx = null;
  realListSave();
}

function realIndexOf(rep) {
  if (REAL_LIST === null) REAL_LIST = realListLoad();
  var k = realKey(rep);
  for (var i = 0; i < REAL_LIST.length; i++) if (REAL_LIST[i].key === k) return i;
  return REAL_LIST.length ? REAL_LIST.length - 1 : null;
}

function syncRealHistory() {
  if (REAL_LIST === null) REAL_LIST = realListLoad();
  ensureHistHost();
  var hostKey = state.histHost;
  HISTORY.length = 0;
  REAL_LIST.forEach(function (item, idx) {
    var r = item.report || {};
    var itemHostKey = item.hostKey || hostKeyOf(r.host);
    if (hostKey && itemHostKey !== hostKey) return;
    var c = { high: 0, medium: 0, low: 0, info: 0 };
    (r.findings || []).forEach(function (f) { if (c[f.severity] !== undefined) c[f.severity]++; });
    var st = String(r.scannedAt || '');
    var d = st.slice(0, 10), t = st.slice(11, 16);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) { d = String(item.savedAt || '').slice(0, 10); t = String(item.savedAt || '').slice(11, 16); }
    var h = r.host || {};
    HISTORY.push({
      date: d, time: t, score: r.score, high: c.high, medium: c.medium, low: c.low, info: c.info,
      note: (item.source === 'import' ? '导入报告' : '真机采集') + '：hostcheck v' + (r.version || '—') + ' · ' + (h.hostname || '本机') + (h.userName ? ' · ' + h.userName : '') + ' · ' + (r.findings || []).length + ' 项发现',
      current: idx === (state.realViewIdx !== null && state.realViewIdx !== undefined ? state.realViewIdx : REAL_LIST.length - 1),
      fresh: false, idx: idx
    });
  });
  state.histIndex = HISTORY.length - 1;
}

function loadRealReport(i) {
  if (REAL_LIST === null) REAL_LIST = realListLoad();
  var item = REAL_LIST[i];
  if (!item) return;
  try { localStorage.removeItem('hc-findings'); localStorage.removeItem('hc-disabled'); } catch (e) {}
  state.histHost = item.hostKey || hostKeyOf((item.report || {}).host);
  state.realViewIdx = i;
  var rep = JSON.parse(JSON.stringify(item.report));
  state.realViewIdx = i;
  applyRealReport(rep);
  saveState();
  closeDrawer(); closeModal(); hideToast(); go('report');
  showToast('正在查看历史采集：' + (rep.scannedAt || '第 ' + (i + 1) + ' 次') + ' · 评分 ' + rep.score);
}

function localMode() { return !!(window.__HC_LOCAL__ && window.__HC_LOCAL__.active); }
function canRescan() { return localMode() && window.__HC_LOCAL__.rescan !== false; }

function realRescan() {
  if (!localMode() || state.localScanning) return;
  var wasReady = !realMode();
  state.localScanning = true;
  render();
  showToast(wasReady ? '正在检查本机配置…' : '正在重新采集…');
  fetch('/api/rescan', { method: 'POST' }).then(function (r) {
    return r.json().then(function (j) { return { ok: r.ok, body: j }; });
  }).then(function (res) {
    if (!res.ok) throw new Error(res.body && res.body.error ? res.body.error : '服务返回错误');
    var rep = normalizeReport(res.body);
    state.localScanning = false;
    var rc = computeRecheck(rep);
    try { localStorage.removeItem('hc-findings'); localStorage.removeItem('hc-disabled'); } catch (e) {}
    state.realViewIdx = null;
    applyRealReport(rep);
    saveState();
    closeDrawer(); closeModal(); hideToast();
    go('report'); window.scrollTo(0, 0);
    showToast(rc
      ? ('复检完成 · 已消除 ' + rc.resolved.length + ' 项，仍存在 ' + rc.remaining.length + ' 项，新增 ' + rc.added.length + ' 项')
      : ((wasReady ? '检查完成' : '重新采集完成') + ' · 评分 ' + rep.score + '，已记入历史记录'));
    if (serverHistoryOn()) refreshHistoryFromServer();
  }).catch(function (err) {
    state.localScanning = false;
    render();
    showToast((wasReady ? '检查失败：' : '重新采集失败：') + (err && err.message ? err.message : '本机服务不可用'));
  });
}

function applyRealReport(rep) {
  var fnd = rep.findings.map(function (f, i) {
    var ev = Array.isArray(f.evidence) ? f.evidence.map(function (e) {
      return [String(e && e[0] !== undefined ? e[0] : ''), String(e && e[1] !== undefined ? e[1] : '')];
    }) : [];
    return {
      id: String(f.id || ('F-' + (i + 1))), rule: String(f.rule || ''), cat: String(f.category || 'trace'),
      sev: SEV[f.severity] ? f.severity : 'info', time: f.time || '',
      status: 'open', title: f.title || '', brief: f.brief || '', conclusion: f.conclusion || '',
      evidence: ev, basis: f.basis || '', actions: Array.isArray(f.actions) ? f.actions.map(String) : [],
      fix: false, fixLabel: '', related: Array.isArray(f.related) ? f.related : []
    };
  });
  var host = rep.host || {};
  state.real = {
    host: host, scannedAt: rep.scannedAt || '', score: Math.max(0, Math.min(100, Math.round(rep.score))),
    level: rep.level || '', summary: rep.summary || null, warnings: Array.isArray(rep.warnings) ? rep.warnings : [],
    version: rep.version || '', mode: rep.mode || '', tool: rep.tool, ruleHits: rep.ruleHits
  };
  state.findings = fnd;
  state.disabled = [];
  state.self = [null, null, null, null, null];
  state.activeFinding = null;

  RULES.length = 0;
  rep.ruleHits.forEach(function (r) {
    RULES.push({
      id: r.rule, cat: r.category, sev: SEV[r.severity] ? r.severity : 'info', name: r.name || r.rule,
      source: r.source || '—', desc: r.desc || '', attack: r.attack || '',
      implemented: r.implemented !== false, status: r.status || 'clean', note: r.note || ''
    });
  });
  CATS.forEach(function (c) {
    c.count = RULES.filter(function (r) { return r.cat === c.id; }).length;
  });

  var st = state.real.scannedAt || '';
  realRecord(rep);
  state.realViewIdx = realIndexOf(rep);
  syncRealHistory();
  state.scannedAt = st || '未知时间';
  state.ruleFilter = { cat: 'all', q: '', hitOnly: false };
  state.filter = { sev: 'all', cat: 'all', status: 'all', q: '', sort: 'sev' };
}

function serializeReal() {
  var r = state.real;
  return {
    tool: r.tool || 'HOSTCHECK', product: '电脑被黑了吗', version: r.version, scannedAt: r.scannedAt, mode: r.mode,
    host: r.host, score: r.score, level: r.level, summary: r.summary, warnings: r.warnings, ruleHits: r.ruleHits,
    findings: state.findings.map(function (f) {
      return {
        id: f.id, rule: f.rule, category: f.cat, categoryName: catName(f.cat), severity: f.sev, severityLabel: SEV[f.sev].label,
        status: 'open', time: f.time, title: f.title, brief: f.brief, conclusion: f.conclusion, evidence: f.evidence,
        basis: f.basis, actions: f.actions, fix: f.fix
      };
    })
  };
}

function rulesLead() {
  var base = RULES.length + ' 条规则覆盖 ' + CATS.length + ' 类系统位置，全部以只读方式采集。规则编号与报告中的发现一一对应，并标注对应的 MITRE ATT&CK 技术；点击任一规则可展开查看数据来源与本次命中情况。';
  if (!realMode()) return base;
  var s = state.real.summary || {};
  var skipped = s.skippedRules !== undefined ? s.skippedRules : RULES.filter(function (r) { return r.implemented === false; }).length;
  var checked = s.checkedRules !== undefined ? s.checkedRules : (RULES.length - skipped);
  var notApplicable = s.notApplicableRules || 0;
  if (skipped > 0 || notApplicable > 0) {
    var lead = '本次真机采集执行 ' + checked + ' 条规则';
    if (skipped > 0) lead += '，另有 ' + skipped + ' 条规则尚未接入、未检测即不计分';
    if (notApplicable > 0) lead += (skipped > 0 ? '；另有 ' : '，其中 ') + notApplicable + ' 条在当前 Windows 版本不适用（不计分）';
    return lead + '。' + base;
  }
  return '本次真机采集执行 ' + checked + ' 条规则，全部为只读采集与规则判定，无跳过项。' + base;
}

function restoreDemoData() {
  state.real = null;
  try { localStorage.removeItem('hc-real'); } catch (e) {}
  clearRecheck();
  state.findings = clone(BASE_FINDINGS);
  state.disabled = [];
  RULES.length = 0; DEMO_RULES.forEach(function (r) { RULES.push(clone(r)); });
  CATS.forEach(function (c, i) { if (DEMO_CATS[i]) c.count = DEMO_CATS[i].count; });
  HISTORY.length = 0; DEMO_HISTORY.forEach(function (h) { HISTORY.push(clone(h)); });
  state.histIndex = HISTORY.length - 1;
  state.scannedAt = DEMO_SCANNED_AT;
  state.self = [null, null, null, null, null];
  state.ruleFilter = { cat: 'all', q: '', hitOnly: false };
  state.filter = { sev: 'all', cat: 'all', status: 'all', q: '', sort: 'sev' };
  state.activeFinding = null;
  state.realViewIdx = null;
  state.histHost = null;
  REAL_LIST = null;
}

function exitRealMode() {
  if (!realMode()) return;
  restoreDemoData();
  clearState();
  closeDrawer(); closeModal(); hideToast();
  render();
  showToast('已退出真机模式，恢复示例数据');
}

function openImportReal() {
  var inp = $('#real-file');
  if (!inp) return;
  inp.value = '';
  inp.click();
}

function handleRealFile(file) {
  if (!file) return;
  if (file.size > 4 * 1024 * 1024) { showToast('文件超过 4 MB，不是本工具生成的报告'); return; }
  var fr = new FileReader();
  fr.onload = function () {
    try {
      var rep = normalizeReport(JSON.parse(String(fr.result)));
      var rc = computeRecheck(rep);
      try { localStorage.removeItem('hc-findings'); localStorage.removeItem('hc-disabled'); } catch (e) {}
      applyRealReport(rep);
      saveState();
      closeDrawer(); closeModal(); hideToast();
      if (location.hash === '#/report') { state.view = 'report'; render(); window.scrollTo(0, 0); }
      else { location.hash = '#/report'; }
      showToast(rc
        ? ('复检完成 · 已消除 ' + rc.resolved.length + ' 项，仍存在 ' + rc.remaining.length + ' 项，新增 ' + rc.added.length + ' 项')
        : ('已载入真机报告：' + (rep.host && rep.host.hostname ? rep.host.hostname : '本机') + ' · 评分 ' + rep.score));
      if (serverHistoryOn()) serverHistoryAdd(rep, 'import');
    } catch (err) {
      showToast('导入失败：' + (err && err.message ? err.message : '不是有效的报告文件'));
    }
  };
  fr.onerror = function () { showToast('读取文件失败，请重试'); };
  fr.readAsText(file);
}

function heroMetaHTML() {
  if (realMode()) {
    var s = state.real.summary || {};
    return '<span>真机报告</span><span>' + (s.checkedRules || 0) + ' 条规则已执行</span><span>' + (s.total !== undefined ? s.total : state.findings.length) + ' 项发现</span><span>采集于 ' + esc(state.scannedAt) + '</span>';
  }
  return '<span>约 20 秒</span><span>' + RULES.length + ' 条规则</span><span>覆盖 ' + CATS.length + ' 类位置</span><span>无需联网</span>';
}

function heroActionsHTML() {
  if (realMode()) {
    if (canRescan()) {
      return '<button class="btn btn-primary" data-action="rescan" type="button"><span>重新采集</span><span aria-hidden="true">→</span></button>' +
        '<button class="btn btn-ghost" data-go="report" type="button"><span>查看报告</span></button>' +
        '<button class="btn btn-quiet" data-action="import-real" type="button"><span>导入其他报告</span></button>';
    }
    return '<button class="btn btn-primary" data-action="import-real" type="button"><span>导入新的体检结果</span><span aria-hidden="true">→</span></button>' +
      '<button class="btn btn-ghost" data-go="report" type="button"><span>查看报告</span></button>' +
      '<button class="btn btn-quiet" data-action="exit-real" type="button"><span>退出真机模式</span></button>';
  }
  return '<button class="btn btn-primary" data-action="start-scan" type="button"><span>开始体检（演示）</span><span aria-hidden="true">→</span></button>' +
    '<button class="btn btn-ghost" data-action="import-real" type="button"><span>导入真机结果</span></button>' +
    '<button class="btn btn-quiet" data-go="report" type="button"><span>查看示例报告</span></button>';
}

function homeDataNote() {
  if (realMode()) {
    var h = state.real.host || {};
    return '真机采集：' + esc(h.hostname || '本机') + ' · ' + esc(h.windows || 'Windows') + ' · 采集时间 ' + esc(state.scannedAt) + ' · 权限：' + (h.elevated ? '管理员（全量）' : '普通用户（部分项目可能无法读取）') + '。';
  }
  return '以下为交互示例数据。在 Windows 上运行 HOSTCHECK 本机采集程序并点击“开始检查”，或导入已生成的 hostcheck-report.json，即可查看本机的真实体检结论。';
}

function homeScanBtnHTML() {
  if (realMode()) return canRescan()
    ? '<button class="btn btn-quiet btn-sm" data-action="rescan" type="button"><span>重新采集</span></button>'
    : '<button class="btn btn-quiet btn-sm" data-action="import-real" type="button"><span>导入新结果</span></button>';
  return '<button class="btn btn-quiet btn-sm" data-action="start-scan" type="button"><span>重新体检</span></button>';
}

function reportEyeHTML() {
  if (realMode()) return '<div class="eyebrow"><span class="dot"></span>REPORT · ' + esc(state.scannedAt) + ' · 真机采集 · ' + esc((state.real.host || {}).hostname || '本机') + '</div>';
  return '<div class="eyebrow"><span class="dot"></span>REPORT · ' + state.scannedAt + ' 完成 · 快速体检</div>';
}

function reportScanBtnHTML() {
  if (realMode()) {
    if (localMode()) {
      var rbtn = canRescan() ? '<button class="btn btn-primary btn-sm" data-action="rescan" type="button"><span>重新采集</span></button>' : '';
      return rbtn + '<button class="btn btn-quiet btn-sm" data-action="import-real" type="button"><span>导入其他报告</span></button>';
    }
    return '<button class="btn btn-quiet" data-action="import-real" type="button"><span>导入新的体检结果</span></button>';
  }
  return '<button class="btn btn-quiet" data-action="start-scan" type="button"><span>重新体检</span></button>';
}

function realBannerHTML() {
  if (!realMode()) return '';
  var r = state.real, h = r.host || {}, s = r.summary || {};
  var executed = (s.checkedRules || 0) + ' 条已执行';
  if ((s.skippedRules || 0) > 0) executed += ' · ' + s.skippedRules + ' 条未实现（不计分）';
  if ((s.notApplicableRules || 0) > 0) executed += ' · ' + s.notApplicableRules + ' 条不适用（不计分）';
  var rows = [
    '<span class="rb-item"><em>采集主机</em><span class="mono">' + esc(h.hostname || '—') + '</span></span>',
    '<span class="rb-item"><em>系统</em><span>' + esc(h.windows || '—') + ' · ' + esc(h.arch || '—') + '</span></span>',
    '<span class="rb-item"><em>采集权限</em><span>' + (h.elevated ? '管理员（全量采集）' : '普通用户（部分项目可能无法读取）') + '</span></span>',
    '<span class="rb-item"><em>采集时间</em><span>' + esc(r.scannedAt || '—') + '</span></span>',
    '<span class="rb-item"><em>采集工具</em><span>hostcheck v' + esc(r.version || '—') + ' · ' + esc(r.mode || '—') + '</span></span>',
    '<span class="rb-item"><em>规则执行</em><span>' + executed + '</span></span>'
  ];
  var errs = (r.ruleHits || []).filter(function (x) { return x.status === 'error'; });
  var extra = '';
  if (errs.length) {
    extra += '<p class="rb-warn"><b>未完成检查（不计分，结果不完整）</b>' + errs.map(function (x) { return esc(x.rule + ' ' + (x.name || '') + '：' + (x.note || '')); }).join('；') + '</p>';
  }
  if (r.warnings && r.warnings.length) {
    extra += '<p class="rb-warn"><b>采集警告</b>' + r.warnings.map(function (w) { return esc(w); }).join('；') + '</p>';
  }
  var head = '<div class="rb-head"><span class="rb-chip">真机报告</span><span>以下结论来自 ' + 'HOSTCHECK ' + (localMode() ? '本机 Python 只读采集程序' : '采集程序') + ' 对上述主机的只读采集，证据、判定依据与处置步骤均由规则引擎依据采集数据生成。</span>';
  if (localMode()) {
    head += '<span class="rb-local">本机服务 127.0.0.1</span>';
    if (canRescan()) head += '<button class="btn btn-ghost btn-sm rb-rescan" type="button" data-action="rescan"><span>重新采集</span></button>';
  }
  head += '</div>';
  return '<div class="real-banner">' + head + '<div class="rb-grid">' + rows.join('') + '</div>' + extra + '</div>';
}

function emptyRuleNote(r) {
  if (realMode()) {
    if (r.implemented === false) {
      var nt = r.note || '该规则尚未接入采集，未检测即不计分。';
      if (nt.indexOf('未实现') !== 0) nt = '未实现：' + nt;
      return '<div style="margin-top:10px;color:var(--ink-3)">' + esc(nt) + '</div>';
    }
    if (r.status === 'error') return '<div style="margin-top:10px;color:var(--med)">未完成检查：' + esc(r.note || '读取失败，未检测即不计分。') + '</div>';
    if (r.status === 'not-applicable') return '<div style="margin-top:10px;color:var(--ink-3)">' + esc(r.note || '当前 Windows 版本不适用该规则，未检测即不计分。') + '</div>';
    return '<div style="margin-top:10px;color:var(--ink-3)">本次真机采集中未命中该规则。</div>';
  }
  return '<div style="margin-top:10px;color:var(--ink-3)">本次体检未命中该规则。</div>';
}

function ruleBadgeHTML(r, hits) {
  if (realMode()) {
    var st = realRuleStatus(r);
    return '<span class="rule-hit' + (st.cls ? ' ' + st.cls : '') + '">' + st.txt + '</span>';
  }
  return '<span class="rule-hit' + (hits.length ? ' yes' : '') + '">' + (hits.length ? '命中 ' + hits.length : '未命中') + '</span>';
}

function emptyHistoryHTML() {
  var acts = '';
  if (canRescan()) acts += '<button class="btn btn-primary btn-sm" data-action="rescan" type="button"><span>重新采集本机</span></button>';
  acts += '<button class="btn btn-ghost btn-sm" data-action="import-real" type="button"><span>导入报告</span></button>';
  return '' +
  '<div class="wrap">' +
    '<div class="page-head">' +
      '<a class="back-link" href="#/home">← 返回概览</a>' +
      '<div class="eyebrow"><span class="dot"></span>HISTORY · 历史记录</div>' +
      '<h1 class="page-title">历史记录</h1>' +
      '<p class="page-lead">还没有历史记录。完成一次本机检查或导入一份 HOSTCHECK 报告后，记录会按主机与用户分开保存（' + historyStorageNote() + '）。</p>' +
      historyHostSelectHTML() +
    '</div>' +
    '<section style="padding:26px 0 8px">' +
      '<div class="chart-panel">' +
        '<div class="chart-top"><span class="t">综合评分 · 尚无采集</span><span class="v">—</span></div>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap;padding:18px 0 6px">' + acts + '</div>' +
        '<div class="chart-hint">历史记录不依赖浏览器缓存：更换端口或重启程序后仍会保留，同一主机最多保留最近 30 次。</div>' +
      '</div>' +
    '</section>' +
  '</div>';
}

function singleHistoryHTML() {
  var last = HISTORY[0] || { score: 0 };
  return '' +
  '<div class="wrap">' +
    '<div class="page-head">' +
      '<a class="back-link" href="#/home">← 返回概览</a>' +
      '<div class="eyebrow"><span class="dot"></span>HISTORY · 历史记录</div>' +
      '<h1 class="page-title">历史记录</h1>' +
      '<p class="page-lead">当前主机保留 1 次体检记录（评分 ' + last.score + '，' + historyStorageNote() + '）。多次采集后，折线会显示综合评分的变化趋势。</p>' +
      historyHostSelectHTML() +
    '</div>' +
    '<section style="padding:26px 0 8px">' +
      '<div class="chart-panel">' +
        '<div class="chart-top"><span class="t">综合评分 · 单次采集</span><span class="v">' + last.score + ' 分</span></div>' +
        histSVG() +
        '<div class="chart-hint">再次采集（在报告页点击“重新采集”，或导入新的体检报告）后，可在此对比两次采集的评分与差异</div>' +
      '</div>' +
      '<div class="hist-detail" id="hist-detail">' + histDetailHTML(0) + '</div>' +
    '</section>' +
    '<section class="sec">' +
      '<div class="sec-head">' +
        '<div><span class="kicker">Compare / 与上次对比</span><h2 class="sec-title">暂无可对比的上一次记录</h2></div>' +
        '<p class="sec-note">每个主机最多保留最近 30 次采集记录（' + historyStorageNote() + '）。完成两次以上采集后，这里会显示评分变化与新增、消除的发现；不同主机分开统计，不跨机比较。</p>' +
      '</div>' +
    '</section>' +
  '</div>';
}

function settingsLead() {
  if (realMode()) {
    var h = state.real.host || {};
    return '当前显示的是 ' + 'HOSTCHECK ' + (localMode() ? '本机 Python 采集程序' : '采集程序') + ' 在 ' + esc(h.hostname || '本机') + ' 上的真实采集结果（' + esc(state.scannedAt) + '）。处理状态、白名单与外观偏好保存在本机浏览器中；历史记录按主机与用户保存在程序目录 data\\history 中，不会上传。' + (localMode() ? '本机报告服务由 Python 程序在本机提供，退出程序后页面仍可离线查看已保存的报告。' : '');
  }
  return '外观、扫描深度与检测范围仅保存在本机浏览器中。当前页面尚未导入真机报告，展示的是交互示例数据。';
}

function resetNote() {
  if (realMode()) return '<p class="set-note">清除后退出真机模式，恢复示例发现与默认设置，并删除本机 data\\history 中的历史记录。</p>';
  return '<p class="set-note">清除后页面会恢复到初始的示例发现与默认设置，并删除本机 data\\history 中的历史记录。</p>';
}

function realSettingRowHTML() {
  if (realMode()) {
    var h = state.real.host || {};
    var lc = localMode();
    var btns = '';
    if (lc && canRescan()) btns += '<button class="btn btn-dark btn-sm" type="button" data-action="rescan"><span>重新采集</span></button>';
    btns += '<button class="btn btn-ghost btn-sm" type="button" data-action="import-real"><span>导入其他报告</span></button><button class="btn btn-quiet btn-sm" type="button" data-action="exit-real"><span>退出真机模式</span></button>';
    return '<div class="set-row">' +
      '<div><span class="set-label">真机报告</span><span class="set-sub">' + (lc ? '当前由本机 Python 采集程序提供，退出程序后仍可离线查看已保存的报告。' : '当前显示的是 HOSTCHECK 采集程序的真实体检结果，保存在本机浏览器中，不会上传。') + '</span></div>' +
      '<div><p class="set-note" style="margin-top:0">' + esc(h.hostname || '本机') + ' · ' + esc(h.windows || '') + ' · ' + esc(state.scannedAt) + ' · hostcheck v' + esc(state.real.version || '—') + (lc ? ' · 本机服务 127.0.0.1' : '') + '</p>' +
      '<div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">' + btns + '</div></div>' +
    '</div>';
  }
  return '<div class="set-row">' +
    '<div><span class="set-label">真机报告</span><span class="set-sub">导入 HOSTCHECK 采集程序生成的 hostcheck-report.json，页面会切换为真实体检结果。</span></div>' +
    '<div><button class="btn btn-dark btn-sm" type="button" data-action="import-real"><span>导入真机结果</span></button><p class="set-note">未导入时，页面展示的是交互示例数据。</p></div>' +
  '</div>';
}

/* ---------- 真机模式历史记录：折线、切换查看、两次报告对比 ---------- */
function realReportDiff(prev, last) {
  function key(f) { return (f.rule || '') + '|' + (f.title || ''); }
  var pm = {}, lm = {};
  (prev.findings || []).forEach(function (f) { pm[key(f)] = f; });
  (last.findings || []).forEach(function (f) { lm[key(f)] = f; });
  return {
    added: (last.findings || []).filter(function (f) { return !pm[key(f)]; }),
    resolved: (prev.findings || []).filter(function (f) { return !lm[key(f)]; })
  };
}

function realHistoryHTML() {
  if (!HISTORY.length) return emptyHistoryHTML();
  if (HISTORY.length < 2) return singleHistoryHTML();
  var last = HISTORY[HISTORY.length - 1], prev = HISTORY[HISTORY.length - 2];
  var lastIdx = last.idx, prevIdx = prev.idx;
  var lastRep = REAL_LIST[lastIdx].report, prevRep = REAL_LIST[prevIdx].report;
  var delta = last.score - prev.score;
  var d = realReportDiff(prevRep, lastRep);
  var viewing = state.realViewIdx !== null && state.realViewIdx !== undefined ? state.realViewIdx : lastIdx;
  function rowOf(f, sevCls, right) {
    return '<div class="cmp-item cmp-static">' +
      '<span class="sev-badge ' + sevCls + '">' + SEV[f.sev || f.severity || 'info'].label + '</span>' +
      '<span class="cmp-t">' + esc(f.title || '') + '</span>' +
      (right ? '<span class="prio-go">' + right + '</span>' : '') +
    '</div>';
  }
  var addedRows = d.added.length ? d.added.map(function (f) {
    var sev = SEV[f.severity] ? f.severity : 'info';
    var match = null;
    if (viewing === lastIdx) state.findings.forEach(function (x) { if (x.rule === f.rule && x.title === f.title) match = x; });
    if (match) {
      return '<button class="cmp-item" type="button" data-open="' + match.id + '">' +
        '<span class="sev-badge ' + SEV[match.sev].cls + '">' + SEV[match.sev].label + '</span>' +
        '<span class="cmp-t">' + esc(match.title) + '</span>' +
        '<span class="prio-go">查看 →</span></button>';
    }
    return rowOf(f, SEV[sev].cls, '');
  }).join('') : '<div class="cmp-empty">与上次相比，没有新增的发现。</div>';
  var resolvedRows = d.resolved.length ? d.resolved.map(function (f) {
    var sev = SEV[f.severity] ? f.severity : 'info';
    return rowOf(f, SEV[sev].cls, '已消除');
  }).join('') : '<div class="cmp-empty">与上次相比，没有项目被消除。</div>';
  return '' +
  '<div class="wrap">' +
    '<div class="page-head">' +
      '<a class="back-link" href="#/home">← 返回概览</a>' +
      '<div class="eyebrow"><span class="dot"></span>HISTORY · 历史记录</div>' +
      '<h1 class="page-title">历史记录</h1>' +
      '<p class="page-lead">当前主机保留 ' + HISTORY.length + ' 次真机采集记录（每个主机最多 30 次，' + historyStorageNote() + '）。折线表示综合评分的变化趋势；将指针移到节点上或点击节点，可查看当次摘要并切换查看该次报告。</p>' +
      historyHostSelectHTML() +
    '</div>' +
    '<section style="padding:26px 0 8px">' +
      '<div class="chart-panel">' +
        '<div class="chart-top"><span class="t">综合评分变化 · ' + HISTORY[0].date.slice(5) + ' ' + HISTORY[0].time + ' 至 ' + last.date.slice(5) + ' ' + last.time + '</span><span class="v">' + (delta === 0 ? '与上次持平' : '最近变化 ' + (delta > 0 ? '+' : '') + delta + ' 分') + '</span></div>' +
        histSVG() +
        '<div class="chart-hint">将指针移到节点上查看当次摘要，点击节点后在下方切换查看该次报告</div>' +
      '</div>' +
      '<div class="hist-detail" id="hist-detail">' + histDetailHTML(state.histIndex) + '</div>' +
    '</section>' +
    '<section class="sec">' +
      '<div class="sec-head">' +
        '<div><span class="kicker">Compare / 与上次对比</span><h2 class="sec-title">较上一次采集的变化</h2></div>' +
        '<p class="sec-note">评分由 ' + prev.score + ' 变为 ' + last.score + '（' + (delta === 0 ? '持平' : (delta > 0 ? '上升 ' : '下降 ') + Math.abs(delta) + ' 分') + '）。以下列出最近两次采集（' + prev.date.slice(5) + ' ' + prev.time + ' → ' + last.date.slice(5) + ' ' + last.time + '）之间的差异项。</p>' +
      '</div>' +
      '<div class="compare">' +
        '<div class="cmp-col"><h3><span>新增的发现</span><b>' + d.added.length + ' 项</b></h3>' + addedRows + '</div>' +
        '<div class="cmp-col"><h3><span>已消除的发现</span><b>' + d.resolved.length + ' 项</b></h3>' + resolvedRows + '</div>' +
      '</div>' +
    '</section>' +
  '</div>';
}
