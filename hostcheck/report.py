"""评分、报告组装与终端摘要。移植自 Go 版 internal/core/report.go。"""
from . import rules

BASE_SCORE = 100


def score_and_level(findings):
    score = BASE_SCORE
    for f in findings:
        score -= rules.SEV_DEDUCT.get(f.get("severity", ""), 0)
    if score < 0:
        score = 0
    if score >= 85:
        level = "良好"
    elif score >= 70:
        level = "需留意"
    elif score >= 50:
        level = "存在风险"
    else:
        level = "高风险"
    return score, level


def build_report(snap, findings, hits, version, mode="live（真实采集）"):
    score, level = score_and_level(findings)
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    checked = skipped = 0
    not_applicable = 0
    for h in hits:
        if h.get("implemented"):
            checked += 1
        else:
            skipped += 1
        if h.get("status") == "not-applicable":
            not_applicable += 1
    for f in findings:
        sev = f.get("severity", "")
        if sev in ("high", "medium", "low"):
            counts[sev] += 1
        else:
            counts["info"] += 1
    o = snap.get("os") or {}
    win = (o.get("productName") or "").strip()
    if o.get("displayVersion"):
        win = (win + " " + o["displayVersion"]).strip()
    if o.get("build"):
        win += "（Build " + o["build"]
        if o.get("ubr"):
            win += "." + o["ubr"]
        win += "）"
    if not win.strip():
        win = "未知系统"
    rep = {
        "tool": "HOSTCHECK",
        "product": "电脑被黑了吗",
        "version": version,
        "scannedAt": snap.get("collectedAt", ""),
        "mode": mode,
        "host": {
            "windows": win,
            "productName": o.get("productName", ""),
            "EditionID": o.get("EditionID", ""),
            "displayVersion": o.get("displayVersion", ""),
            "build": o.get("build", ""),
            "ubr": o.get("ubr", ""),
            "arch": o.get("arch", ""),
            "hostname": o.get("hostname", ""),
            "userName": o.get("userName", ""),
            "elevated": bool(o.get("elevated", False)),
        },
        "score": score,
        "level": level,
        "summary": {
            "total": len(findings),
            "open": len(findings),
            "bySeverity": counts,
            "checkedRules": checked,
            "skippedRules": skipped,
            "notApplicableRules": not_applicable,
            "baseScore": BASE_SCORE,
        },
        "findings": findings,
        "ruleHits": hits,
        "timeline": [],
    }
    if snap.get("warnings"):
        rep["warnings"] = list(snap["warnings"])
    return rep


def format_text(rep, con=False):
    """生成供命令行终端查看的中文摘要。"""
    def c(code, s):
        return ("\x1b[" + code + "m" + s + "\x1b[0m") if con else s

    lines = []
    lines.append("电脑被黑了吗 · HOSTCHECK v" + rep["version"])
    lines.append("────────────────────────────────────────────")
    h = rep["host"]
    elev = "管理员权限（全量采集）" if h.get("elevated") else "普通权限（部分项目可能无法读取）"
    lines.append("系统：" + h.get("windows", "") + " · " + h.get("arch", ""))
    lines.append("主机：" + (h.get("hostname") or "未知主机") + " · 用户：" + (h.get("userName") or "—") + " · " + elev)
    lines.append("时间：" + rep["scannedAt"] + " · 模式：" + rep["mode"])
    if rep["summary"]["skippedRules"]:
        lines.append("规则：已执行 %d 条，跳过 %d 条（未实现，不计分）" % (rep["summary"]["checkedRules"], rep["summary"]["skippedRules"]))
    else:
        lines.append("规则：%d 条全部执行（真实采集与判定）" % rep["summary"]["checkedRules"])
    not_applicable = [x for x in rep["ruleHits"] if x.get("status") == "not-applicable"]
    if not_applicable:
        lines.append("")
        lines.append("不适用当前系统的规则（未检测、不计分）：")
        for x in not_applicable:
            lines.append("  %s %s：%s" % (x["rule"], x["name"], x.get("note", "")))
    lines.append("")
    lt = "综合评分：%d / 100（%s）" % (rep["score"], rep["level"])
    lines.append(c("31;1", lt) if rep["score"] < 75 else c("32;1", lt))
    lines.append("")
    s = rep["summary"]["bySeverity"]
    lines.append("发现 %d 项：高危 %d · 中危 %d · 低危 %d · 提示 %d" % (rep["summary"]["total"], s["high"], s["medium"], s["low"], s["info"]))
    for f in rep["findings"]:
        tag = "[" + f["severityLabel"] + "]"
        line = "  %s %-4s %s" % (tag, f["rule"], f["title"])
        if f["severity"] == "high":
            lines.append(c("31", line))
        elif f["severity"] == "medium":
            lines.append(c("33", line))
        else:
            lines.append(line)
    if rep["summary"]["total"] == 0:
        lines.append("  未发现需要关注的项目。")
    errs = ["  " + x["rule"] + " " + x["name"] + "：" + x.get("note", "") for x in rep["ruleHits"] if x.get("status") == "error"]
    skips = [x["rule"] for x in rep["ruleHits"] if x.get("status") == "skipped"]
    if errs:
        lines.append("")
        lines.append("未完成检查（不计分，结果不完整）：")
        lines.extend(errs)
    if skips:
        lines.append("")
        lines.append("未实现而跳过的规则：" + "、".join(skips))
    if rep.get("warnings"):
        lines.append("")
        lines.append("采集警告：")
        for w in rep["warnings"]:
            lines.append("  - " + w)
    lines.append("")
    lines.append("说明：本工具只读、不联网、不上传；结果反映体检时刻的配置与痕迹，用于发现风险线索，不替代杀毒软件，也不直接证明设备已被入侵。")
    return "\n".join(lines) + "\n"
