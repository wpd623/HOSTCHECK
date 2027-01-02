# HOSTCHECK · Has my computer been compromised?

English | [中文](README_ZH.md)

![License](https://img.shields.io/badge/license-MIT-1D5A43?style=flat-square)
![Python](https://img.shields.io/badge/python-3.10%2B-1D5A43?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-4B584F?style=flat-square)
![Version](https://img.shields.io/badge/version-v1.0.0-A9651A?style=flat-square)

HOSTCHECK is a local, read-only host inspection tool for Windows 10 / 11. It is for the question every Windows user eventually asks: **“Has my computer been compromised?”** Version `v1.0.0` requires Python 3.10+ and uses only the standard library. MIT License.

It packages common intrusion traces and risky configurations into 18 explainable rules across startup persistence, accounts, remote access, network settings, browser extensions, certificates, and protection. Click “开始检查” (Start check) and HOSTCHECK collects data locally, evaluates every rule, and returns a score with evidence locations, reasoning, false-positive notes, and read-only manual verification steps. It does not modify system settings, auto-remediate, access the network, or upload data.

**Online demo**: https://wpd623.github.io/HOSTCHECK/ · [static demo source](docs/index.html). The demo uses built-in sample data and never reads the local machine.

![HOSTCHECK demo](docs/gif/demo.gif)

## Highlights

- **18 rules across 8 areas**: startup persistence, accounts and logon, remote access, network and hijacking, processes and services, browser extensions, certificates and protection, system artifacts.
- **Read-only collection**: reads the registry, scheduled task XML, process snapshots, local administrators, hosts file, certificate stores and Chrome / Edge configuration. It does not write to the registry, kill processes or change system settings.
- **Evidence for every finding**: each item includes evidence location, rule logic, false-positive notes and read-only verification steps.
- **Post-remediation recheck**: mark items as handled, whitelisted or acknowledged, run a new scan, and compare resolved, remaining and newly added findings.
- **Persistent local history**: stored per host and user under `data/history/`, so records survive port changes, restarts and new browser sessions.
- **Redacted offline report**: a single-file HTML report hides hostname, username and personal directories, includes a SHA-256 integrity digest, and opens offline or prints directly.
- **Pre-scan environment check**: the home page shows Python version, Windows version, architecture and current privilege level, including the R-16 limitation for standard users.
- **Zero third-party dependencies**: Python 3.10+ is enough; no `pip install` is required.

## Architecture and Inspection Flow

![HOSTCHECK architecture and inspection flow](docs/images/architecture-en.png)

The collection layer reads system configuration only. The rule engine evaluates 18 rules and computes the score. A local service exposes the page and API on `127.0.0.1`, and the frontend handles reports, rechecks and exports. Nothing in the flow writes to the system or calls the network.

## Screenshots

Screenshots are taken from the online demo with sample data.

| Overview | Report |
| :-: | :-: |
| ![Overview](docs/images/01-home.png) | ![Report](docs/images/03-report.png) |
| **Finding detail: false-positive notes and manual checks** | **Export** |
| ![Finding detail](docs/images/04-finding-detail.png) | ![Export](docs/images/06-export.png) |
| **Scan progress** | **History** |
| ![Scanning](docs/images/02-scanning.png) | ![History](docs/images/07-history.png) |

More screenshots are available in [`docs/images/`](docs/images/).

## Quick Start

Requirements: Windows 10 / 11 x64, Python 3.10 or newer. No third-party packages are required.

### Option 1: one-click launcher

Double-click `start.bat`. The script checks the Python version and page assets, starts the local service and opens the browser.

### Option 2: run in PyCharm

1. Open the release folder in PyCharm.
2. Select a Python 3.10+ interpreter. The standard library is sufficient.
3. Right-click `app.py` and choose Run.
4. The console prints the local address and opens the browser. Click “开始检查” on the page.

### Option 3: command line

```powershell
python app.py                    # start the local page and open the browser
python app.py --no-browser       # start the service only
python app.py --port 8765        # specify a port (a free port is chosen by default)
python app.py --json             # print the JSON report in the terminal
python app.py --json --out report.json
python app.py --version
```

The service listens on `127.0.0.1` only. The first page load does not start collection; you need to click “开始检查”.

## Workflow

1. **Environment check**: the home page shows Python version, Windows version, architecture and privileges. Standard users can run the other 17 rules normally; if R-16 cannot read Defender exclusions, that part is marked as not completed and does not deduct points.
2. **Start check**: collection and rule evaluation usually take 3–10 seconds.
3. **Review the report**: the report shows the overall score, risk distribution, per-category results, evidence, rule reasoning, false-positive notes and manual verification steps.
4. **Recheck after remediation**: after fixing an issue manually, run the scan again to confirm whether it is actually gone.
5. **Export**: redacted offline HTML, JSON, Markdown checklist, share image, or print to PDF through the browser.

Sample report: [`docs/samples/hostcheck-report-sample.html`](docs/samples/hostcheck-report-sample.html) (generated from sample data).

## Rule Overview

| ID | Area | Rule | Level |
|---|---|---|---|
| R-01 | Persistence | Normal software startup items | Info |
| R-02 | Persistence | Startup command points to script host or unusual arguments | Medium |
| R-03 | Persistence | Unsigned startup item in a temporary or writable directory | Medium |
| R-04 | Persistence | Encoded execution in scheduled tasks | High |
| R-05 | Accounts | Local administrators group review | Info |
| R-06 | Accounts | Autologon and stored credentials | Low |
| R-07 | Remote access | Remote Desktop and firewall allow rule | Medium |
| R-08 | Remote access | Remote control software detection | Low |
| R-09 | Network | hosts file mapping review | Low |
| R-10 | Network | System and browser proxy | Low |
| R-11 | Network | Listening ports and outbound connections | Medium |
| R-12 | Processes | Hidden-window script host processes | High |
| R-13 | Processes | Suspicious service or driver registration | Medium |
| R-14 | Browser | Extension permissions and load source | Medium |
| R-15 | Browser | Homepage and search hijacking | Low |
| R-16 | Protection | Defender exclusions and real-time protection | High |
| R-17 | Protection | Unknown root certificates and security components | Medium |
| R-18 | Artifacts | Windows version and patch level context | Info |

Detailed data sources and decision conditions for each rule are available in the “规则库” (Rule library) page. Info-level rules do not deduct points and are mainly for manual review. Configuration risks are not proof of compromise, and the report explains possible legitimate causes.

## Reports and Export

- **Redacted offline HTML**: single-file report; hides hostname, username and `C:\Users\...` / `/home/...` paths; includes score, findings, evidence, reasoning, false-positive notes, manual checks, recommendations and an integrity digest.
- **JSON report**: complete fields for archiving or further processing.
- **Markdown checklist**: pending items with evidence and recommended actions, one item at a time.
- **Share image**: score and risk titles only, without account names or local paths.
- **Print / Save as PDF**: uses browser printing and hides navigation and buttons.

## Project Layout

```text
hostcheck-release/
├─ app.py                  # entry point
├─ start.bat               # one-click launcher for Windows
├─ requirements.txt        # runtime note (no third-party packages)
├─ CHANGELOG.md            # release history (Chinese and English)
├─ ROADMAP.md              # maintenance direction and scope (Chinese and English)
├─ LICENSE                 # MIT License
├─ hostcheck/              # Python backend: collection, rules, history, report, local server
├─ html/                   # page entry
├─ css/                    # styles
├─ js/                     # frontend modules: router, views, scan, drawer, export
├─ docs/
│  ├─ index.html           # static online demo (GitHub Pages)
│  ├─ css/                 # demo styles
│  ├─ js/                  # demo scripts
│  ├─ images/              # README screenshots and architecture diagrams
│  ├─ gif/                 # demo GIF
│  └─ samples/             # standalone sample report
└─ .github/workflows/      # CI and Pages deployment
```

## Scope and Limitations

- Supports Windows 10 / 11 x64 only. Windows 7, macOS and Linux are not supported.
- This is a host trace and configuration inspection tool, not an antivirus product, EDR, memory forensics or disk forensics tool.
- Under a standard user account, R-16 may be blocked by tamper protection when reading Defender exclusions. The rule is marked as not completed and does not deduct points; the report explains this.
- R-18 reads the Windows version and UBR from the registry and compares them with a built-in version table. It does not check the latest patches online.
- Browser extension and homepage checks cover Chrome and Edge only.
- Rules rely on explicit configuration and command-line features. Normal administration scripts, enterprise policies or third-party tools can trigger findings; every finding includes false-positive notes and read-only verification steps.
- HOSTCHECK does not modify the registry, stop processes or delete files. Remediation is left to the user after manual confirmation.

## Privacy

- All collection happens locally; the service binds to `127.0.0.1` only.
- No telemetry, no external network requests, no report uploads.
- History and reports are stored in the program directory by default; `data/` and `hostcheck-report.json` are ignored by Git.
- The online demo is a static page using built-in sample data and does not access real system information.

## FAQ

**Why does R-16 show “not completed” under a standard user?**

Defender exclusions are protected by tamper protection, so reading them as a standard user is denied. The tool still checks real-time protection through a read-only query; the exclusions part is marked as not completed and does not deduct points.

**Does HOSTCHECK fix issues automatically?**

No. HOSTCHECK is read-only by design. Every recommendation requires manual confirmation and manual action, which avoids accidental deletion or configuration changes.

**What if a finding is a false positive?**

Read the “误报说明” (false-positive notes) and “人工复核（只读）” (read-only manual checks) in the finding detail, then verify task source, command line and installed software. If it is your own configuration, mark it as acknowledged or add it to the whitelist.

**Where is history stored?**

When running `app.py`, history is stored under `data/history/` in the program directory, separated by host and user. The static page falls back to browser local storage. Clearing local data also clears server-side history.

**Can I import an older result?**

Yes. Use “导入已有报告” on the page and select a JSON report generated by HOSTCHECK. JSON reports can also be exported from the settings page.

## Continuous Integration

Two GitHub Actions workflows are included:

- `ci.yml`: checks Python compilation, JavaScript syntax, static asset responses and the local health endpoint.
- `pages.yml`: deploys the static demo under `docs/` after Settings → Pages → Source is set to GitHub Actions.

## Changelog and Roadmap

- [CHANGELOG.md](CHANGELOG.md): release history.
- [ROADMAP.md](ROADMAP.md): maintenance direction and explicit non-goals.
- [CONTRIBUTING.md](CONTRIBUTING.md): local setup, checks and pull request guidelines.

## License

[MIT](LICENSE)