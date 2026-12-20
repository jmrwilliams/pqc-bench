"""``pqc-bench assure``: is this ML-KEM implementation correct on this hardware?"""

from __future__ import annotations

from pathlib import Path

import click

_POSITIONS = click.Choice(["all", "quick", "tail"])


def _env_dict() -> dict:
    from pqc_bench.timing.environment import capture
    return capture().to_dict()


def _write_reports(results, html_path, json_path, *, title, calibration=False) -> None:
    from pqc_bench.assure.output import to_html, to_json

    env = _env_dict()
    if html_path:
        Path(html_path).write_text(
            to_html(results, env, title=title, calibration=calibration),
            encoding="utf-8",
        )
        click.echo(f"HTML report: {html_path}")
    if json_path:
        Path(json_path).write_text(to_json(results, env), encoding="utf-8")
        click.echo(f"JSON report: {json_path}")


def _exit_code(results) -> int:
    """1 if any non-calibration target failed, or a calibration check misfired."""
    return 0 if all(r.behaved_as_expected for r in results) else 1


def _progress(label: str):
    state = {"last": -1}

    def tick(done: int, total: int) -> None:
        pct = 100 * done // total
        if pct // 10 != state["last"]:
            state["last"] = pct // 10
            click.echo(f"  {label}: {pct}%", err=True)
    return tick


@click.group()
def assure() -> None:
    """Check whether ML-KEM decapsulation really compares the whole ciphertext.

    Decapsulation must re-encrypt the message it recovers and compare the
    result, byte for byte, with the ciphertext it received. Code that
    compares too few bytes (wolfSSL's AVX2 and NEON paths did) returns the
    real key for ciphertexts an attacker modified. FIPS validation and
    constant-time analysis do not catch it, so the test has to run on the
    build and CPU you actually deploy.

    \b
      assure lab       prove the tool works (known-good and known-broken targets)
      assure decaps    test a library, HSM or KMS decapsulation directly
      assure client    test a TLS client with a modified ML-KEM ciphertext
    """


# ---------------------------------------------------------------------------
# assure lab
# ---------------------------------------------------------------------------

@assure.command()
@click.option("--positions", type=_POSITIONS, default="quick", show_default=True,
              help="Which ciphertext bytes to test (all is slower).")
@click.option("--html", "html_path", type=click.Path(), default=None,
              help="Write an HTML report.")
@click.option("--json", "json_path", type=click.Path(), default=None,
              help="Write a JSON report.")
def lab(positions: str, html_path: str | None, json_path: str | None) -> None:
    """Validate the tool against known-good and known-broken targets.

    Correct implementations (OpenSSL, the reference) must PASS. Deliberately
    broken ones, built to reproduce the wolfSSL bug, must be flagged with
    the right byte range. If either half fails, do not trust the tool.

    \b
    Examples:
      pqc-bench assure lab
      pqc-bench assure lab --positions all --html assure-lab.html
    """
    from pqc_bench.assure.lab import run_lab
    from pqc_bench.assure.output import format_terminal

    click.echo(f"Running the assure lab (positions: {positions})...", err=True)

    from pqc_bench.assure.output import label as result_label

    def show(name, r):
        click.echo(f"  done: {name} -> {result_label(r)[1]}", err=True)

    results = run_lab(positions, on_result=show)
    click.echo("")
    click.echo(format_terminal(results, calibration=True))
    _write_reports(results, html_path, json_path,
                   title="pqc-bench assure lab report", calibration=True)
    raise SystemExit(_exit_code(results))


# ---------------------------------------------------------------------------
# assure decaps
# ---------------------------------------------------------------------------

@assure.command()
@click.option("--target", "-t", "targets", multiple=True,
              type=click.Choice(["openssl-768", "openssl-1024", "openssl"]),
              help="Built-in target (repeatable). Default: openssl (768 and 1024).")
@click.option("--custom", "custom_path", type=click.Path(exists=True), default=None,
              help="Test your own library from a Python file.")
@click.option("--custom-template", is_flag=True, default=False,
              help="Print a template for a custom target and exit.")
@click.option("--positions", type=_POSITIONS, default="all", show_default=True,
              help="Which ciphertext bytes to test.")
@click.option("--html", "html_path", type=click.Path(), default=None)
@click.option("--json", "json_path", type=click.Path(), default=None)
def decaps(targets, custom_path, custom_template, positions, html_path, json_path) -> None:
    """Test a decapsulation function by modifying every ciphertext byte.

    For each byte, makes a change that cannot alter what the ciphertext
    decrypts to, then checks that decapsulation returns the decoy key and
    not the real one. A target that returns the real key skips that byte in
    its re-encryption comparison.

    Run it on the machine you deploy to: the bug can live in a CPU-specific
    code path (AVX2 vs scalar vs NEON).

    \b
    Examples:
      pqc-bench assure decaps                        # OpenSSL 768 and 1024
      pqc-bench assure decaps --custom my_lib.py     # your own library
      pqc-bench assure decaps --custom-template > my_lib.py
    """
    from pqc_bench.assure.output import format_terminal
    from pqc_bench.assure.sweep import run_decaps_sweep
    from pqc_bench.assure.targets import (
        CUSTOM_TEMPLATE,
        OpenSSLTarget,
        load_custom_target,
    )

    if custom_template:
        click.echo(CUSTOM_TEMPLATE)
        return

    built = []
    if custom_path:
        built.append(load_custom_target(custom_path))
    else:
        chosen = set(targets) or {"openssl"}
        if "openssl" in chosen:
            chosen |= {"openssl-768", "openssl-1024"}
        for level in (768, 1024):
            if f"openssl-{level}" in chosen:
                built.append(OpenSSLTarget(level))

    results = []
    for t in built:
        click.echo(f"Testing {t.name} ({t.layout.size} ciphertext bytes)...", err=True)
        results.append(run_decaps_sweep(
            t, positions_mode=positions, progress=_progress("sweep"),
        ))
    click.echo("")
    click.echo(format_terminal(results))
    _write_reports(results, html_path, json_path, title="pqc-bench assure: decapsulation")
    raise SystemExit(_exit_code(results))


# ---------------------------------------------------------------------------
# assure client
# ---------------------------------------------------------------------------

@assure.command()
@click.option("--lab", "use_lab", is_flag=True, default=False,
              help="Test an in-process OpenSSL client (no network).")
@click.option("--listen", "listen", metavar="HOST:PORT", default=None,
              help="Act as the TLS server and wait for your client to connect.")
@click.option("--scope", type=click.Path(exists=True), default=None,
              help="Scope file listing the client addresses you may test. "
                   "Required when listening on a non-loopback address.")
@click.option("--write-ca", "ca_path", type=click.Path(), default=None,
              help="Write the test CA certificate here so your client can trust it.")
@click.option("--connect-timeout", type=float, default=120.0, show_default=True,
              help="Seconds to wait for the client to connect before giving up.")
@click.option("--group", default="X25519MLKEM768", show_default=True,
              help="TLS group carrying the ML-KEM share.")
@click.option("--positions", type=_POSITIONS, default="quick", show_default=True,
              help="Which ciphertext bytes to test.")
@click.option("--trials", type=int, default=1, show_default=True,
              help="Handshakes per position; any success counts as accepted.")
@click.option("--html", "html_path", type=click.Path(), default=None)
@click.option("--json", "json_path", type=click.Path(), default=None)
def client(use_lab, listen, scope, ca_path, connect_timeout, group, positions,
           trials, html_path, json_path) -> None:
    """Test a TLS client by sending it a modified ML-KEM ciphertext.

    pqc-bench acts as the TLS server. It sends the client an ML-KEM
    ciphertext modified so that it still decrypts to the same message. A
    correct client notices in its re-encryption check, derives the decoy
    key, and cannot read the rest of the handshake. A client that skips
    that byte derives the real key and completes the handshake.

    No access to the client's code is needed. With --listen, point any TLS
    client at the printed address and have it connect repeatedly (a loop in
    a shell script is enough); the tool counts the handshakes it needs.

    \b
    Examples:
      pqc-bench assure client --lab
      pqc-bench assure client --listen 127.0.0.1:4433 --write-ca ca.pem
      pqc-bench assure client --listen 0.0.0.0:4433 --scope scope.yaml
    """
    from pqc_bench.assure.clients import GROUP_PARAMS, OpenSSLClient
    from pqc_bench.assure.output import format_terminal
    from pqc_bench.assure.sweep import run_client_sweep

    if group not in GROUP_PARAMS:
        raise click.UsageError(f"--group must be one of {', '.join(sorted(GROUP_PARAMS))}")
    if use_lab == bool(listen):
        raise click.UsageError("Use exactly one of --lab or --listen HOST:PORT.")

    if use_lab:
        c = OpenSSLClient(group)
        click.echo(f"Testing {c.name} ({c.layout.size} ciphertext bytes)...", err=True)
        result = run_client_sweep(
            c, positions_mode=positions, trials=trials, progress=_progress("sweep"),
        )
    else:
        result = _listen_and_sweep(
            listen, scope, ca_path, connect_timeout, group, positions, trials,
        )

    click.echo("")
    click.echo(format_terminal([result]))
    _write_reports([result], html_path, json_path, title="pqc-bench assure: TLS client")
    raise SystemExit(_exit_code([result]))


def _listen_and_sweep(listen, scope, ca_path, connect_timeout, group, positions, trials):
    from pqc_bench.assure.layout import select_positions
    from pqc_bench.assure.listener import (
        ClientStopped, ListeningClient, connections_needed, is_loopback,
    )
    from pqc_bench.assure.sweep import run_client_sweep
    from pqc_bench.engine.scope import ScopeConfig

    host, sep, port_text = listen.rpartition(":")
    if not sep or not port_text.isdigit():
        raise click.UsageError("--listen must look like HOST:PORT, e.g. 127.0.0.1:4433")
    if not is_loopback(host) and not scope:
        raise click.UsageError(
            "Listening on a non-loopback address requires --scope, so that only "
            "clients you are authorised to test are served."
        )
    scope_cfg = ScopeConfig.from_file(scope) if scope else None

    lc = ListeningClient(
        host, int(port_text), group, scope=scope_cfg, connect_timeout=connect_timeout,
        on_status=lambda m: click.echo(f"  {m}", err=True),
    )
    try:
        if ca_path:
            Path(ca_path).write_bytes(lc.chain.ca_cert_pem)
        chosen = select_positions(lc.layout, positions)
        need = connections_needed(len(chosen), trials)
        click.echo(f"Listening on {lc.host}:{lc.port} for a TLS 1.3 client offering {group}.",
                   err=True)
        click.echo(
            f"The client must connect at least {need} times: 1 unmodified handshake "
            f"first, then one per tested byte ({len(chosen)}), then 1 more at the end. "
            "A connection the client closes without answering is retried, so keep "
            "it connecting until a result is printed.",
            err=True,
        )
        if ca_path:
            click.echo(f"Test CA certificate written to {ca_path}; make the client "
                       "trust it, or have it skip certificate verification.", err=True)
        else:
            click.echo("The server certificate is self-signed; have the client skip "
                       "verification (use --write-ca to export the CA instead).", err=True)
        click.echo(f"Waiting up to {connect_timeout:.0f}s for each connection.", err=True)
        try:
            return run_client_sweep(
                lc, positions=chosen, trials=trials, positions_mode=positions,
                progress=_progress("sweep"),
            )
        except ClientStopped as e:
            raise click.ClickException(
                f"The client stopped connecting: {e}. Nothing can be concluded from "
                "an incomplete sweep, so no verdict was produced."
            ) from e
    finally:
        lc.close()
