# Workspace context and conventions

## Two repositories, one workspace

This Kiro workspace covers two git repositories that form an open-core product:

### Public: `pqc-bench` (this repo)
- **Path:** `C:\Dev\pqc-bench`
- **Remote:** `https://github.com/jmrwilliams/pqc-bench.git`
- **License:** Apache-2.0
- **Purpose:** The free, open-source tool and community trust-building wedge. Everything here must be fully useful on its own.
- **Contains:** adversarial TLS engine, `probe`, `assure` core engine, `verify` one-shot, timing harness, TLS benchmarks, ML-KEM reference, combined report command.

### Private: `pqc-assure-private` (nested, independent git)
- **Path:** `C:\Dev\pqc-bench\pqc-assure-private`
- **Remote:** `https://github.com/jmrwilliams/pqc-assure-private.git`
- **License:** Proprietary
- **Purpose:** The commercial product layer. Strategy, fidelity database, estate simulator, enterprise adapters, continuous monitoring.
- **Contains:** `strategy/` (business docs, build prompts, dossier — never publish), `design/` (commercial architecture), `src/pqc_assure/` (commercial code).

### Hard rules
- **Dependencies point one way only: private → public.** The public repo never imports the private one.
- **No commercial logic in the public repo.** No references to pricing, acquisition strategy, or the private repo's existence (beyond the neutral "pqc-assure" name in the README description).
- **No strategy docs in the public repo.** The `research/` directory was removed. Strategy lives in `pqc-assure-private/strategy/`.
- **`pqc-assure-private/` is gitignored** in the public repo. It never enters the public git history.

### When working across both repos
- Run `git` commands from the correct directory. Each repo has its own `.git`.
- The public repo is SHA-256 object format. The private repo is SHA-1. This doesn't matter — they never share git objects.
- Install the public package editable in the private repo's venv: `uv pip install -e ..`

## Build status

Check `pqc-assure-private/strategy/PROMPT-assurance-suite.md` for the current checkpoint tracker. Public work happens in `pqc-bench`. Commercial work (starting with `plan`, Checkpoint D) happens in `pqc-assure-private`.

## Technical conventions

- **Python 3.15+**, uv for package management
- **uv path:** `C:\Users\jmrwi\.local\bin` — prepend to PATH in every shell command
- **CLI:** click, subcommands: `probe`, `assure` (`lab`, `decaps`, `client`), `timing`, `tls`, `report`, `vectors`, `kat`
- **Testing:** pytest + hypothesis, 245+ tests currently passing (the suite takes about a minute)
- **Reports:** self-contained HTML (inline CSS, no CDN), JSON, CycloneDX for probe
- **Authorization:** `probe` and `assure client --listen` require a scope file for non-loopback targets/peers (`engine/scope.py`; format: `version: 1` then an `allow:` list of exact hostnames, IPs or CIDRs, no wildcards or ports)
- **CI:** GitHub Actions on PR + manual trigger only (not on push)
