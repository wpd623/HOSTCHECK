# Contributing to HOSTCHECK

Contributions that fix real problems or make the tool easier to understand are welcome. HOSTCHECK is a small, read-only Windows inspection tool, so keeping changes focused and easy to verify matters more than adding features.

## Before you start

- Target Windows 10 / 11 x64 with Python 3.10 or newer.
- HOSTCHECK uses only the Python standard library. Do not add `pip install` steps or third-party runtime dependencies.
- Look through the open issues first. For anything larger than a small fix, open an issue or comment on an existing one to claim it before you start, so work does not overlap.
- Do not commit local scan output such as `data/` or `hostcheck-report.json`. They are ignored by Git and may contain host-specific information.

## Run locally

From the repository root, start the local service with either:

```powershell
start.bat
```

or:

```powershell
python app.py --no-browser
```

`python app.py` opens the browser automatically. `--no-browser` starts the service on `127.0.0.1` only and prints the address to open. Other supported options include `--port 8765`, `--json`, and `--version`.

Before opening a pull request, run the checks used by CI:

```powershell
python -m compileall -q app.py hostcheck
python -m unittest discover -s tests -v
```

CI also checks JavaScript syntax with `node --check` and runs a local service health smoke test. Node.js is only needed if you want to run the JavaScript syntax check locally; it is not a runtime dependency.

## Submit a pull request

1. Open an issue or claim an existing one, then branch from the latest `main` in your fork:

   ```powershell
   git fetch upstream
   git switch -c fix/short-description upstream/main
   ```

   Keep changes off `main` in the main repository and open a pull request from your branch.

2. Keep each pull request focused on one issue. Avoid mixing unrelated refactors, formatting changes, or extra features into the same PR.

3. Write commit messages in English using Conventional Commits, for example:

   ```text
   feat: add Windows EditionID to the OS snapshot
   fix: handle missing RDP configuration values
   docs: explain false positives for hidden-window processes
   test: cover Home edition R-07 behavior
   ci: run rule unit tests in CI
   ```

   Split commits by real logical changes; do not add empty or filler commits.

4. Push the branch to your fork and open the pull request against `wpd623/HOSTCHECK:main`.

5. In the pull request description, include:
   - what changed;
   - how you verified it, including the commands run and their results;
   - the related issue, using `Fixes #N` or `Closes #N`.

   For UI changes, add a sanitized screenshot when it helps review.

## Project constraints

- Keep collection read-only: do not write to the registry, stop processes, delete files, change system settings, or add automatic remediation.
- Do not add network access, telemetry, cloud checks, or report uploads. The local service must stay on `127.0.0.1`.
- Keep Python 3.10 compatibility and the Windows 10 / 11 scope.
- Add tests for rule or collection changes. Prefer synthetic snapshots in unit tests instead of depending on the real machine's registry or configuration.
- Keep rule findings explainable. If a rule becomes less noisy, update its false-positive notes and read-only manual verification steps where relevant.

## Documentation and README

- `README.md` is the primary English README. When a change affects user-facing documentation, update `README_ZH.md` in the same pull request so both versions stay in sync.
- Use relative links for files inside the repository, and check that image paths and anchors still work.

## Privacy and screenshots

- Never include hostnames, usernames, personal directory paths, tokens, or other sensitive data in commits, issues, or pull requests.
- Before adding a screenshot to `docs/images/` or a pull request, remove or mask account names, computer names, email addresses, and local paths.
- Test reports and fixtures must not contain real user or machine data.

## License

By contributing, you agree that your contributions are licensed under the repository's MIT License (see `LICENSE`).
