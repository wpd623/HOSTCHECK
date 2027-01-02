/* 电脑被黑了吗 · HOSTCHECK —— 状态变更 / 导出 / 剪贴板与提示条 */
'use strict';

/* =====================================================================
   状态变更
/* =====================================================================
   状态变更
   ===================================================================== */

function confirmFix(id) {
  var f = getF(id);
  if (!f || f.status !== 'open') { closeModal(); return; }
  state.lastAction = { id: id, prev: f.status };
  f.status = 'fixed';
  if (realMode()) markRecheckBaseline();
  closeModal();
  refreshDrawer();
  render();
  saveState();
  showToast('已处理：' + (f.fixLabel || f.title) + (realMode() ? '，可重新采集复核' : ''), '撤销', undoLast);
}

function confirmWhitelist(id) {
  var f = getF(id);
  if (!f || f.status !== 'open') { closeModal(); return; }
  state.lastAction = { id: id, prev: f.status };
  f.status = 'whitelist';
  if (realMode()) markRecheckBaseline();
  closeModal();
  refreshDrawer();
  render();
  saveState();
  showToast('已加入白名单，该项不再计入评分' + (realMode() ? '，可重新采集复核' : ''), '撤销', undoLast);
}

function ackFinding(id) {
  var f = getF(id);
  if (!f || f.status !== 'open') return;
  state.lastAction = { id: id, prev: f.status };
  f.status = 'ack';
  if (realMode()) markRecheckBaseline();
  refreshDrawer();
  render();
  saveState();
  showToast('已标记为已确认，该项不再计入评分' + (realMode() ? '，可重新采集复核' : ''), '撤销', undoLast);
}

function restoreFinding(id) {
  var f = getF(id); if (!f) return;
  f.status = 'open';
  if (state.lastAction && state.lastAction.id === id) state.lastAction = null;
  if (realMode()) markRecheckBaseline();
  refreshDrawer();
  render();
  saveState();
  showToast('已恢复为待处理');
}

function undoLast() {
  if (!state.lastAction) return;
  var a = state.lastAction;
  var f = getF(a.id);
  if (f) f.status = a.prev;
  state.lastAction = null;
  if (realMode()) markRecheckBaseline();
  refreshDrawer();
  render();
  saveState();
  showToast('已撤销，评分已恢复');
}

function toggleCat(id) {
  var i = state.disabled.indexOf(id);
  if (i >= 0) state.disabled.splice(i, 1);
  else state.disabled.push(id);
  render();
  saveState();
  showToast(i >= 0 ? '已启用该检测类别' : '已关闭该检测类别，下次体检时生效');
}

function resetAll() {
  restoreDemoData();
  resetFilter();
  state.lastAction = null;
  state.depth = 'quick';
  store('hc-depth', 'quick');
  clearState();
  REAL_LIST = null;
  state.histHost = null;
  clearServerHistory();
  try { localStorage.removeItem('hc-real-list'); } catch (e) {}
  closeDrawer(); closeModal();
  render();
  showToast('已清除本地数据与历史记录，并恢复示例状态');
}

/* =====================================================================
   导出
   ===================================================================== */

function downloadBlob(blob, name) {
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
}

function currentReportData() {
  if (realMode()) return serializeReal();
  var score = scoreOf();
  return {
    tool: 'HOSTCHECK',
    product: '电脑被黑了吗',
    version: (window.__HC_LOCAL__ && window.__HC_LOCAL__.version) || '1.0.1',
    scannedAt: state.scannedAt,
    score: score,
    level: levelOf(score).t,
    summary: { total: state.findings.length, open: openList().length, openBySeverity: openCounts() },
    findings: state.findings.map(function (f) {
      return {
        id: f.id, rule: f.rule, category: catName(f.cat), severity: SEV[f.sev].label, status: STATUS_LABEL[f.status],
        title: f.title, conclusion: f.conclusion, evidence: f.evidence, basis: f.basis, actions: f.actions
      };
    })
  };
}

function currentReportDataWithStatus() {
  var data = currentReportData();
  if (Array.isArray(data.findings)) {
    data.findings.forEach(function (f, i) {
      var sf = state.findings[i];
      if (sf) {
        if (sf.status) f.status = sf.status;
        if (sf.sev) f.severity = sf.sev;
        if (sf.rule) f.rule = sf.rule;
      }
    });
  }
  return data;
}

function exportJSON() {
  var data = currentReportData();
  var name = realMode()
    ? 'hostcheck-report-' + (state.real.scannedAt || '').slice(0, 10) + '.json'
    : 'hostcheck-report-demo-' + state.scannedAt.slice(0, 10) + '.json';
  var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  downloadBlob(blob, name);
  showToast('JSON 报告已生成，请查看浏览器下载');
}

/* ---------- 脱敏离线 HTML 报告 / 报告摘要 ---------- */

function htmlEsc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function replaceLiteralCI(text, needle, label) {
  if (!needle || needle.length < 2) return text;
  var pat = needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  var ascii = /^[\x20-\x7E]+$/.test(needle);
  var re = ascii
    ? new RegExp('(^|[^A-Za-z0-9_-])' + pat + '(?=$|[^A-Za-z0-9_-])', 'gi')
    : new RegExp(pat, 'gi');
  return text.replace(re, function (m, p1) { return (p1 || '') + label; });
}

function redactText(text, hostname, username) {
  var s = String(text === null || text === undefined ? '' : text);
  s = s.replace(/([A-Za-z]:\\Users\\)([^\\\s"']+)/gi, '$1[已脱敏]');
  s = s.replace(/([A-Za-z]:\/Users\/)([^\/\s"']+)/gi, '$1[已脱敏]');
  s = s.replace(/(\/home\/)([^\/\s"']+)/g, '$1[已脱敏]');
  s = replaceLiteralCI(s, hostname, '[主机名已脱敏]');
  s = replaceLiteralCI(s, username, '[用户已脱敏]');
  return s;
}

function redactDeep(v, hostname, username) {
  if (typeof v === 'string') return redactText(v, hostname, username);
  if (Array.isArray(v)) return v.map(function (x) { return redactDeep(x, hostname, username); });
  if (v && typeof v === 'object') {
    var o = {};
    Object.keys(v).forEach(function (k) { o[k] = redactDeep(v[k], hostname, username); });
    return o;
  }
  return v;
}

function redactedReport(data) {
  var out = JSON.parse(JSON.stringify(data));
  var host = out.host || {};
  var hostname = String(host.hostname || '');
  var username = String(host.userName || '');
  out = redactDeep(out, hostname, username);
  if (!out.host || typeof out.host !== 'object') out.host = {};
  out.host.hostname = '[已脱敏主机]';
  out.host.userName = '[已脱敏用户]';
  return out;
}

function sha256Hex(text) {
  if (!(window.crypto && window.crypto.subtle && window.TextEncoder)) return Promise.resolve('');
  return window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)).then(function (buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }).catch(function () { return ''; });
}

function offlineFindingHTML(f, idx) {
  var sev = SEV[f.severity] ? f.severity : 'info';
  var guide = ruleGuide(f.rule);
  var fp = f.falsePositive || guide.falsePositive || '';
  var checks = (f.manualCheck && f.manualCheck.length) ? f.manualCheck : (guide.manualCheck || []);
  var status = STATUS_LABEL[f.status] || (f.status === 'open' ? '待处理' : f.status) || '待处理';
  var ev = (f.evidence || []).map(function (row) {
    return '<tr><th>' + htmlEsc(row[0]) + '</th><td>' + htmlEsc(row[1]) + '</td></tr>';
  }).join('');
  var actions = (f.actions || []).map(function (a) { return '<li>' + htmlEsc(a) + '</li>'; }).join('');
  var manual = checks.map(function (a) { return '<li>' + htmlEsc(a) + '</li>'; }).join('');
  return '<article class="finding sev-' + sev + '">' +
    '<div class="finding-head">' +
      '<span class="badge badge-' + sev + '">' + htmlEsc(SEV[sev] ? SEV[sev].label : sev) + '</span>' +
      '<span class="finding-rule">' + htmlEsc(f.rule || ('F-' + (idx + 1))) + '</span>' +
      '<span class="finding-status">' + htmlEsc(status) + '</span>' +
    '</div>' +
    '<h2>' + htmlEsc(f.title || '') + '</h2>' +
    (f.brief ? '<p class="brief">' + htmlEsc(f.brief) + '</p>' : '') +
    (f.conclusion ? '<section><h3>结论</h3><p>' + htmlEsc(f.conclusion) + '</p></section>' : '') +
    (ev ? '<section><h3>证据 · 只读采集</h3><table class="ev">' + ev + '</table></section>' : '') +
    (f.basis ? '<section><h3>判定依据</h3><p>' + htmlEsc(f.basis) + '</p></section>' : '') +
    (fp ? '<section><h3>误报说明</h3><p>' + htmlEsc(fp) + '</p></section>' : '') +
    (manual ? '<section><h3>人工复核（只读）</h3><ol>' + manual + '</ol></section>' : '') +
    (actions ? '<section><h3>处置建议</h3><ol>' + actions + '</ol></section>' : '') +
  '</article>';
}

function buildOfflineReportHTML(rep, digest) {
  var h = rep.host || {};
  var findings = (rep.findings || []).slice().sort(function (a, b) {
    var da = SEV_ORDER[a.severity] !== undefined ? SEV_ORDER[a.severity] : 9;
    var db = SEV_ORDER[b.severity] !== undefined ? SEV_ORDER[b.severity] : 9;
    return da - db;
  });
  var counts = { high: 0, medium: 0, low: 0, info: 0 };
  findings.forEach(function (f) { var s = SEV[f.severity] ? f.severity : 'info'; counts[s]++; });
  var score = rep.score !== undefined ? rep.score : 0;
  var lv = rep.level || (typeof levelOf === 'function' ? levelOf(score).t : '');
  var checked = rep.summary && rep.summary.checkedRules !== undefined ? rep.summary.checkedRules : '—';
  var skipped = rep.summary && rep.summary.skippedRules !== undefined ? rep.summary.skippedRules : 0;
  var notApplicable = rep.summary && rep.summary.notApplicableRules !== undefined ? rep.summary.notApplicableRules : 0;
  var generatedAt = new Date().toLocaleString('zh-CN', { hour12: false });
  var blocks = findings.length ? findings.map(offlineFindingHTML).join('') :
    '<div class="empty">本次报告中未记录需要列出的发现。</div>';
  var warnings = (rep.warnings && rep.warnings.length)
    ? '<section class="warn"><h3>采集警告</h3><ul>' + rep.warnings.map(function (w) { return '<li>' + htmlEsc(w) + '</li>'; }).join('') + '</ul></section>'
    : '';
  var css = '' +
    '*{box-sizing:border-box}body{margin:0;background:#f6f4ef;color:#24332b;font:15px/1.75 "Noto Sans SC","Microsoft YaHei",system-ui,sans-serif}' +
    '.page{max-width:940px;margin:0 auto;padding:42px 24px 60px}.top{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;border-bottom:1px solid #d9d6cd;padding-bottom:20px}' +
    '.brand{font-size:13px;letter-spacing:.14em;color:#426353;text-transform:uppercase}.title{font:600 32px/1.3 "Noto Serif SC","Songti SC",serif;margin:12px 0 8px}' +
    '.sub{color:#68766d;margin:0}.tag{display:inline-block;border:1px solid #b8cfc2;background:#edf5f0;color:#315c45;border-radius:999px;padding:5px 12px;font-size:12px}' +
    '.meta{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:24px 0}.card{background:#fff;border:1px solid #e1ded5;border-radius:14px;padding:14px 16px}' +
    '.card em{display:block;font-style:normal;color:#7b877f;font-size:12px;margin-bottom:4px}.card b{font-size:16px;font-weight:600}.score{font-size:30px;color:#1f4f38}' +
    '.summary{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 6px}.pill{border-radius:999px;padding:4px 11px;font-size:12px;background:#eeece6;color:#4e5d54}.pill.high{background:#fbe9e7;color:#a53d32}.pill.medium{background:#fff2df;color:#9a650e}.pill.low{background:#edf3e8;color:#53753e}.pill.info{background:#eaf1f5;color:#406478}' +
    '.digest{background:#f0eee7;border:1px solid #dedbd2;border-radius:12px;padding:12px 16px;font-size:12px;color:#536158;word-break:break-all}.digest code{font-family:ui-monospace,Consolas,monospace;color:#263f31}' +
    '.finding{background:#fff;border:1px solid #e1ded5;border-radius:18px;padding:22px 24px;margin:16px 0}.finding-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}' +
    '.badge-high{background:#a53d32;color:#fff}.badge-medium{background:#c17c12;color:#fff}.badge-low{background:#6d8b56;color:#fff}.badge-info{background:#5d7f92;color:#fff}' +
    '.finding-rule{font:12px ui-monospace,Consolas,monospace;color:#637268}.finding-status{margin-left:auto;font-size:12px;color:#5b6b60;background:#f1efe9;border-radius:999px;padding:3px 10px}' +
    'h2{font:600 19px/1.45 "Noto Serif SC","Songti SC",serif;margin:10px 0 6px}.brief{color:#5c6c61;margin:0 0 10px}' +
    'h3{font-size:12px;letter-spacing:.08em;color:#426353;margin:16px 0 6px;text-transform:uppercase}p{margin:4px 0}ol,ul{margin:4px 0;padding-left:22px}li{margin:4px 0}' +
    '.ev{width:100%;border-collapse:collapse;font-size:13px}.ev th{width:22%;text-align:left;color:#68766d;font-weight:500;padding:7px 10px 7px 0;vertical-align:top;border-bottom:1px solid #efede6}.ev td{padding:7px 0;border-bottom:1px solid #efede6;word-break:break-word}' +
    '.warn{background:#fff8e8;border:1px solid #f0dcae;border-radius:12px;padding:14px 18px;margin:16px 0}.empty{background:#fff;border:1px dashed #cfd8d1;border-radius:14px;padding:26px;text-align:center;color:#68766d}' +
    '.foot{margin-top:26px;padding-top:16px;border-top:1px solid #d9d6cd;color:#6d7a71;font-size:12px}.print-note{color:#8a958d;font-size:12px;margin-top:8px}' +
    '@media(max-width:720px){.page{padding:24px 14px 40px}.meta{grid-template-columns:repeat(2,minmax(0,1fr))}.title{font-size:26px}}' +
    '@media print{body{background:#fff}.page{max-width:none;padding:0}.finding{break-inside:avoid}}';
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<title>HOSTCHECK 脱敏体检报告 · ' + htmlEsc(rep.scannedAt || '') + '</title><style>' + css + '</style></head><body><main class="page">' +
    '<header class="top"><div><span class="brand">HOSTCHECK · 电脑被黑了吗</span><h1 class="title">主机痕迹体检报告</h1>' +
    '<p class="sub">本文件为脱敏离线副本：主机名、用户名与个人目录路径已替换；原始报告仅保存在本机，未上传。</p></div><span class="tag">脱敏离线报告</span></header>' +
    '<section class="meta">' +
      '<div class="card"><em>综合评分</em><b class="score">' + htmlEsc(score) + ' / 100</b></div>' +
      '<div class="card"><em>等级</em><b>' + htmlEsc(lv || '—') + '</b></div>' +
      '<div class="card"><em>发现数</em><b>' + findings.length + ' 项</b></div>' +
      '<div class="card"><em>规则执行</em><b>' + htmlEsc(checked) + ' 条' + (skipped ? ' · 未实现 ' + skipped : ' · 无跳过') + (notApplicable ? ' · 不适用 ' + notApplicable : '') + '</b></div>' +
    '</section>' +
    '<section class="summary">' +
      '<span class="pill high">高危 ' + counts.high + '</span><span class="pill medium">中危 ' + counts.medium + '</span>' +
      '<span class="pill low">低危 ' + counts.low + '</span><span class="pill info">提示 ' + counts.info + '</span>' +
      '<span class="pill">采集时间 ' + htmlEsc(rep.scannedAt || '—') + '</span>' +
      '<span class="pill">工具版本 hostcheck v' + htmlEsc(rep.version || '—') + '</span>' +
      '<span class="pill">主机 ' + htmlEsc(h.hostname || '[已脱敏主机]') + '</span>' +
      '<span class="pill">用户 ' + htmlEsc(h.userName || '[已脱敏用户]') + '</span>' +
      '<span class="pill">系统 ' + htmlEsc(h.windows || 'Windows') + (h.arch ? ' · ' + htmlEsc(h.arch) : '') + '</span>' +
      '<span class="pill">权限 ' + (h.elevated ? '管理员（全量采集）' : '普通用户（部分项目可能受限）') + '</span>' +
    '</section>' +
    '<div class="digest"><b>报告完整性标识</b>：生成时间 ' + htmlEsc(generatedAt) + ' · 工具版本 hostcheck v' + htmlEsc(rep.version || '—') +
      ' · 规则 ' + htmlEsc(checked) + ' 条 · 脱敏数据 SHA-256：<code>' + htmlEsc(digest || '当前环境不支持摘要计算') + '</code></div>' +
    warnings + blocks +
    '<footer class="foot">HOSTCHECK 为只读本机体检工具：不修改系统配置、不上传数据、不替代杀毒软件或专业安全鉴定。评分反映本次采集的主机配置与痕迹，处置前请结合证据位置人工复核。' +
      '<div class="print-note">报告摘要用于完整性核对；对脱敏后的报告数据计算，可随文件一起保存。</div></footer>' +
    '</main></body></html>';
}

function exportRedactedHTML() {
  var data = currentReportDataWithStatus();
  var red = redactedReport(data);
  var canonical = JSON.stringify(red);
  showToast('正在生成脱敏离线报告…');
  sha256Hex(canonical).then(function (digest) {
    var html = buildOfflineReportHTML(red, digest);
    var date = String(data.scannedAt || '').slice(0, 10) || new Date().toISOString().slice(0, 10);
    downloadBlob(new Blob([html], { type: 'text/html;charset=utf-8' }), 'hostcheck-report-redacted-' + date + '.html');
    closeModal();
    showToast('脱敏离线报告已生成：主机名、用户名与个人目录路径已隐藏');
  }).catch(function () {
    showToast('脱敏离线报告生成失败，请重试');
  });
}

function fillReportDigest() {
  var el = document.getElementById('report-digest');
  if (!el) return;
  var data = currentReportDataWithStatus();
  var text = JSON.stringify(data);
  el.textContent = 'SHA-256 计算中…';
  sha256Hex(text).then(function (digest) {
    var cur = document.getElementById('report-digest');
    if (!cur) return;
    if (digest) { cur.textContent = 'SHA-256 ' + digest.slice(0, 16) + '…'; cur.title = digest; }
    else { cur.textContent = '当前环境不支持摘要计算'; }
  });
}

function printReport() {
  closeModal();
  setTimeout(function () { window.print(); }, 80);
}

function exportChecklist() {
  var L = [];
  var rm = realMode();
  L.push('# 电脑被黑了吗 · 处置清单');
  L.push('');
  L.push('- 导出时间：' + new Date().toLocaleString());
  if (rm) {
    var h = state.real.host || {};
    L.push('- 主机：' + (h.hostname || '—') + '（' + (h.windows || 'Windows') + ' ' + (h.arch || '') + '）');
    L.push('- 采集时间：' + state.scannedAt + '（hostcheck v' + (state.real.version || '—') + '，' + (state.real.mode || '—') + '）');
    L.push('- 采集权限：' + (h.elevated ? '管理员（全量采集）' : '普通用户（部分项目可能无法读取）'));
  } else {
    L.push('- 说明：本清单来自交互示例数据，不是真实主机的采集结果。');
  }
  L.push('- 待处理项：' + openList().length + ' / 共 ' + state.findings.length + ' 项');
  L.push('');
  var groups = [['high', '高危（优先处理）'], ['medium', '中危（逐项核查）'], ['low', '低危（留意）'], ['info', '提示（核对即可）']];
  groups.forEach(function (g) {
    var arr = state.findings.filter(function (f) { return f.status === 'open' && f.sev === g[0]; }).map(function (f) { return f; }).sort(function (a, b) { return statusOrder(a.status) - statusOrder(b.status); });
    if (!arr.length) return;
    L.push('## ' + g[1] + ' · ' + arr.length + ' 项');
    L.push('');
    arr.forEach(function (f) {
      L.push('### ' + f.id + ' ' + f.title + '（规则 ' + f.rule + '）');
      L.push('');
      if (f.brief) L.push('- 摘要：' + f.brief);
      if (f.conclusion) L.push('- 结论：' + f.conclusion);
      (f.evidence || []).slice(0, 6).forEach(function (e) { L.push('- 证据 ' + e[0] + '：`' + String(e[1]).replace(/`/g, "'") + '`'); });
      if (f.basis) L.push('- 判定依据：' + f.basis);
      if (f.actions && f.actions.length) {
        L.push('- 处置步骤：');
        f.actions.forEach(function (a, i) { L.push('  ' + (i + 1) + '. ' + a); });
      }
      L.push('- 当前状态：待处理' + (f.rule && (state.real && state.real.ruleHits || []).some(function (r) { return r.rule === f.rule && r.status === 'error'; }) ? '（注意：该规则本次读取不完整）' : ''));
      L.push('');
    });
  });
  var closed = state.findings.filter(function (f) { return f.status !== 'open'; });
  if (closed.length) {
    L.push('## 已处置 / 已加白 · ' + closed.length + ' 项');
    L.push('');
    closed.forEach(function (f) { L.push('- ' + f.id + ' [' + SEV[f.sev].label + '] ' + f.title + ' —— ' + (STATUS_LABEL[f.status] || f.status)); });
    L.push('');
  }
  if (rm && state.real.warnings && state.real.warnings.length) {
    L.push('## 采集警告');
    state.real.warnings.forEach(function (w) { L.push('- ' + w); });
    L.push('');
  }
  L.push('---');
  L.push('只读体检工具不自动修改系统；处置后请重新运行 HOSTCHECK 采集并复核。');
  var blob = new Blob([L.join('\n')], { type: 'text/markdown;charset=utf-8' });
  downloadBlob(blob, 'hostcheck-checklist-' + String(state.scannedAt || '').slice(0, 10) + '.md');
  showToast('处置清单已生成，请查看浏览器下载');
}

function roundRect(g, x, y, w, h, r) {
  g.beginPath();
  g.moveTo(x + r, y);
  g.arcTo(x + w, y, x + w, y + h, r);
  g.arcTo(x + w, y + h, x, y + h, r);
  g.arcTo(x, y + h, x, y, r);
  g.arcTo(x, y, x + w, y, r);
  g.closePath();
}

function wrapText(g, text, maxWidth) {
  var lines = [], cur = '';
  for (var i = 0; i < text.length; i++) {
    var ch = text[i];
    if (g.measureText(cur + ch).width > maxWidth && cur) { lines.push(cur); cur = ch; }
    else cur += ch;
  }
  if (cur) lines.push(cur);
  return lines;
}

function drawShareCanvas() {
  var c = document.createElement('canvas');
  c.width = 720; c.height = 1040;
  var g = c.getContext('2d');
  var score = scoreOf(), lv = levelOf(score), oc = openCounts();
  var serif = '"Noto Serif SC", "Songti SC", serif';
  var sans = '"Noto Sans SC", "PingFang SC", sans-serif';
  var mono = 'ui-monospace, Menlo, Consolas, monospace';

  g.fillStyle = '#F3F0E8'; g.fillRect(0, 0, 720, 1040);
  var rg = g.createRadialGradient(600, 40, 20, 600, 40, 440);
  rg.addColorStop(0, 'rgba(45,119,89,.16)'); rg.addColorStop(1, 'rgba(45,119,89,0)');
  g.fillStyle = rg; g.fillRect(0, 0, 720, 620);

  g.textAlign = 'left'; g.textBaseline = 'alphabetic';
  g.fillStyle = '#141C17'; g.font = '600 28px ' + serif; g.fillText('电脑被黑了吗', 60, 84);
  g.fillStyle = '#7E8A81'; g.font = '500 12px ' + mono; g.fillText('H O S T C H E C K', 62, 108);
  g.textAlign = 'right'; g.fillStyle = '#7E8A81'; g.font = '400 15px ' + sans; g.fillText('体检摘要 · ' + state.scannedAt.slice(0, 10), 660, 96);
  g.textAlign = 'left';
  g.strokeStyle = 'rgba(20,28,23,.16)'; g.lineWidth = 1; g.beginPath(); g.moveTo(60, 136); g.lineTo(660, 136); g.stroke();

  g.fillStyle = '#7E8A81'; g.font = '500 15px ' + sans; g.fillText('综合评分 / 100', 60, 186);
  g.fillStyle = '#141C17'; g.font = '600 196px ' + serif; g.fillText(String(score), 50, 368);

  var lvBg = lv.cls === 'ok' ? '#E1ECE4' : (lv.cls === 'warn' ? '#F5E8D6' : '#F6E2DC');
  var lvFg = lv.cls === 'ok' ? '#1D5A43' : (lv.cls === 'warn' ? '#A9651A' : '#B23A2C');
  g.font = '500 24px ' + sans;
  var tw = g.measureText(lv.t).width;
  var px = 430, py = 296;
  roundRect(g, px, py, tw + 52, 48, 24); g.fillStyle = lvBg; g.fill();
  g.fillStyle = lvFg; g.fillText(lv.t, px + 26, py + 33);

  g.fillStyle = '#4B584F'; g.font = '400 19px ' + sans;
  g.fillText('待处理 ' + openList().length + ' 项 · 高危 ' + oc.high + ' · 中危 ' + oc.medium + ' · 低危 ' + oc.low + ' · 提示 ' + oc.info, 60, 410);

  g.strokeStyle = 'rgba(20,28,23,.16)'; g.beginPath(); g.moveTo(60, 458); g.lineTo(660, 458); g.stroke();
  g.fillStyle = '#7E8A81'; g.font = '500 14px ' + sans; g.fillText('优先处理', 60, 498);

  var top = sortBySev(openList()).slice(0, 3);
  var y = 548;
  top.forEach(function (f, i) {
    if (y > 866) return;
    var col = f.sev === 'high' ? '#B23A2C' : (f.sev === 'medium' ? '#A9651A' : (f.sev === 'low' ? '#3E6879' : '#66716A'));
    var bg  = f.sev === 'high' ? '#F6E2DC' : (f.sev === 'medium' ? '#F5E8D6' : (f.sev === 'low' ? '#E2ECF0' : '#EAE7DE'));
    g.font = '500 14px ' + sans;
    var lbl = SEV[f.sev].label, lw = g.measureText(lbl).width;
    roundRect(g, 60, y - 19, lw + 26, 28, 14); g.fillStyle = bg; g.fill();
    g.fillStyle = col; g.fillText(lbl, 73, y);
    g.textAlign = 'right'; g.fillStyle = '#7E8A81'; g.font = '500 13px ' + mono; g.fillText('0' + (i + 1), 660, y); g.textAlign = 'left';

    g.fillStyle = '#141C17'; g.font = '500 21px ' + sans;
    var lines = wrapText(g, f.title, 580).slice(0, 2);
    var ly = y + 42;
    lines.forEach(function (line) { g.fillText(line, 60, ly); ly += 33; });
    y = ly + 18;
    g.strokeStyle = 'rgba(20,28,23,.10)'; g.beginPath(); g.moveTo(60, y - 12); g.lineTo(660, y - 12); g.stroke();
    y += 22;
  });
  if (!top.length) {
    g.fillStyle = '#4B584F'; g.font = '400 20px ' + sans; g.fillText('当前没有待处理的发现。', 60, y + 10);
  }

  var fy = Math.max(904, Math.min(y + 4, 938));
  g.strokeStyle = 'rgba(20,28,23,.16)'; g.beginPath(); g.moveTo(60, fy); g.lineTo(660, fy); g.stroke();
  g.fillStyle = '#141C17'; g.font = '600 22px ' + serif; g.fillText('电脑被黑了吗', 60, fy + 46);
  g.fillStyle = '#4B584F'; g.font = '400 15px ' + sans; g.fillText('本地只读体检 · 数据不上传', 60, fy + 74);
  g.textAlign = 'right'; g.fillStyle = '#7E8A81'; g.font = '400 14px ' + sans;
  g.fillText('评分仅反映本机配置与痕迹，', 660, fy + 42);
  g.fillText('不构成安全鉴定。', 660, fy + 64);
  g.textAlign = 'left';
  return c;
}

function exportShare() {
  var zone = $('#share-zone'); if (!zone) return;
  var c = drawShareCanvas();
  state._shareCanvas = c;
  zone.innerHTML = '';
  c.className = 'share-canvas';
  zone.appendChild(c);
  var row = document.createElement('div');
  row.style.cssText = 'display:flex;justify-content:center;gap:8px;margin-top:12px;flex-wrap:wrap';
  row.innerHTML = '<button class="btn btn-dark btn-sm" type="button" data-action="save-share"><span>保存长图（PNG）</span></button><span class="m-note" style="margin-top:8px">长图不含账户名、路径与证据细节</span>';
  zone.appendChild(row);
  showToast('分享长图已生成');
}

function saveShare() {
  var c = state._shareCanvas; if (!c) return;
  if (c.toBlob) {
    c.toBlob(function (blob) {
      if (blob) { downloadBlob(blob, 'hostcheck-share-' + state.scannedAt.slice(0, 10) + '.png'); showToast('分享长图已开始下载'); }
    }, 'image/png');
  } else {
    showToast('当前浏览器不支持导出图片');
  }
}

/* =====================================================================
   剪贴板 / 提示条
   ===================================================================== */

function copyEvidence(id) {
  var f = getF(id); if (!f) return;
  var text = f.title + '\n规则：' + f.rule + ' · ' + catName(f.cat) + ' · ' + SEV[f.sev].label + '\n' + f.evidence.map(function (r) { return r[0] + '：' + r[1]; }).join('\n');
  function fallback() {
    try {
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.cssText = 'position:fixed;left:-999px;top:0';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      showToast('证据已复制到剪贴板');
    } catch (e) { showToast('复制失败，请手动选择文本'); }
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { showToast('证据已复制到剪贴板'); }, fallback);
  } else fallback();
}

function showToast(msg, actionLabel, actionFn) {
  var t = $('#toast'); if (!t) return;
  state.toastAction = actionFn || null;
  t.innerHTML = '<span>' + esc(msg) + '</span>' + (actionLabel ? '<button type="button" data-toast-action="1"><span>' + esc(actionLabel) + '</span></button>' : '');
  t.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { t.classList.remove('show'); state.toastAction = null; }, 4800);
}
function hideToast() {
  var t = $('#toast'); if (!t) return;
  t.classList.remove('show');
  state.toastAction = null;
  if (toastTimer) clearTimeout(toastTimer);
}
