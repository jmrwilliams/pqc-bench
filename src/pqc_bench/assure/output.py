"""Terminal, JSON and HTML output for assure results."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from pqc_bench import __version__
from pqc_bench.assure.sweep import SweepResult

SCOPE_NOTE = (
    "What a FAIL means: the code returned the real shared secret for a ciphertext "
    "that was modified in transit. Whether that lets an attacker recover the "
    "private key depends on the key. Static (reused) decapsulation keys, such as "
    "HPKE/ECH/OHTTP servers, KMS decapsulate APIs and keys embedded in devices, are "
    "exposed to key recovery. Ephemeral TLS keys (a fresh key per handshake) are "
    "only distinguishable, not recoverable. What a PASS means: every tested byte "
    "was rejected on this build and this CPU; it does not cover bytes that were "
    "not tested (see the coverage line) or other kinds of bugs."
)


def _pct(n: int, total: int) -> str:
    return f"{100 * n / total:.1f}%" if total else "0%"


def describe(r: SweepResult) -> str:
    """One plain-language sentence about the result."""
    if r.verdict == "ERROR":
        return r.control_detail or "no positions were tested"
    cov = f"{r.tested} of {r.ct_size} ciphertext bytes tested"
    if r.verdict == "FAIL":
        spans = ", ".join(f"{s}-{e}" if s != e else f"{s}" for s, e in r.unchecked_ranges)
        return (
            f"{r.mode_noun} accepted a modified ciphertext. At least {r.unchecked_bytes} "
            f"bytes ({_pct(r.unchecked_bytes, r.ct_size)} of the ciphertext) are not "
            f"covered by the comparison: bytes {spans}. ({cov})"
        )
    if r.verdict == "WARN":
        kinds = sorted({x.outcome for x in r.results if x.outcome != "rejected"})
        if kinds == ["no-answer"]:
            n = sum(1 for x in r.results if x.outcome == "no-answer")
            return (
                f"Nothing was accepted, but at {n} byte(s) the client closed the "
                "connection without sending anything, so those bytes are untested: a "
                f"rejection can't be told apart from a dropout. ({cov})"
            )
        return f"Modified ciphertexts were not accepted, but behaviour was irregular: {', '.join(kinds)}. ({cov})"
    return f"Every modified ciphertext was rejected. ({cov})"


def label(r: SweepResult) -> tuple[str, str]:
    """(icon, word) for a result.

    A target that is broken on purpose (``expect == "fail"``) is the tool's own
    calibration: flagging it is a success, so it reads CAUGHT, not FAIL.
    """
    if r.expect == "fail" and r.verdict != "ERROR":
        return ("\u2705", "CAUGHT") if r.verdict == "FAIL" else ("\u26d4", "MISSED")
    return {
        "PASS": ("\u2705", "PASS"),
        "FAIL": ("\u274c", "FAIL"),
        "WARN": ("\u26a0\ufe0f", "WARN"),
        "ERROR": ("\u26d4", "ERROR"),
    }[r.verdict]


def format_terminal(results: list[SweepResult], *, calibration: bool = False) -> str:
    lines: list[str] = []
    if calibration:
        ok = sum(1 for r in results if r.behaved_as_expected)
        lines.append(f"{ok} of {len(results)} checks behaved as expected: correct "
                     f"implementations passed, deliberately broken ones were caught.")
        if ok != len(results):
            lines.append("The tool itself is not behaving correctly; do not trust its verdicts.")
        lines.append("")
    for r in results:
        icon, word = label(r)
        tag = "  (broken on purpose)" if r.expect == "fail" else ""
        lines.append(f"{icon} {word:6s} {r.target}{tag}")
        lines.append(f"         {describe(r)}")
        if r.expect == "fail" and r.verdict == "PASS":
            lines.append("         The deliberately broken target was NOT flagged: the test missed it.")
    lines.append("")
    lines.append(SCOPE_NOTE)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def to_json(results: list[SweepResult], env: dict | None = None) -> str:
    data = {
        "tool": "pqc-bench assure",
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": env or {},
        "scope_note": SCOPE_NOTE,
        "results": [
            {
                "target": r.target,
                "mode": r.mode,
                "parameter_set": r.param,
                "verdict": r.verdict,
                "expected": r.expect,
                "behaved_as_expected": r.behaved_as_expected,
                "ciphertext_bytes": r.ct_size,
                "positions_tested": r.tested,
                "positions_mode": r.positions_mode,
                "unchecked_ranges": [[s, e] for s, e in r.unchecked_ranges],
                "unchecked_bytes": r.unchecked_bytes,
                "control_ok": r.control_ok,
                "control_detail": r.control_detail,
                "non_rejected": [
                    {"byte": x.byte_index, "region": x.region, "outcome": x.outcome,
                     "detail": x.detail}
                    for x in r.results if x.outcome != "rejected"
                ],
                "notes": r.notes,
                "elapsed_seconds": round(r.elapsed_seconds, 2),
                "summary": describe(r),
            }
            for r in results
        ],
    }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_EXTRA_CSS = """
.strip { display: flex; height: 18px; border-radius: 4px; overflow: hidden;
         margin: 10px 0 4px; border: 1px solid #ddd; }
.strip span { flex: 1; }
.strip .ok { background: #22c55e; } .strip .bad { background: #ef4444; }
.strip .none { background: #e5e7eb; }
.legend { font-size: 0.8rem; color: #666; margin-bottom: 10px; }
.tag { display: inline-block; font-size: 0.75rem; padding: 1px 8px; border-radius: 10px;
       background: #eef2ff; color: #3730a3; margin-left: 8px; }
.note { background: #f8f9fa; border-radius: 8px; padding: 14px 18px; margin: 20px 0;
        font-size: 0.9rem; color: #444; }
"""


def _strip(r: SweepResult, bins: int = 64) -> str:
    size = r.ct_size
    per = max(1, -(-size // bins))
    tested = {x.byte_index for x in r.results}
    bad = {x.byte_index for x in r.accepted}
    cells = []
    for b in range(0, size, per):
        span = range(b, min(size, b + per))
        if any(i in bad for i in span):
            cls = "bad"
        elif any(i in tested for i in span):
            cls = "ok"
        else:
            cls = "none"
        cells.append(f'<span class="{cls}" title="bytes {span.start}-{span.stop - 1}"></span>')
    return '<div class="strip">' + "".join(cells) + "</div>"


def to_html(results: list[SweepResult], env: dict | None = None, *,
            title: str = "pqc-bench assure report", calibration: bool = False) -> str:
    from pqc_bench.timing.report import _CSS

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    css_cls = {"PASS": "pass", "FAIL": "fail", "WARN": "warn", "ERROR": "fail"}
    cards = []
    for r in results:
        # A broken-on-purpose target that was caught is a success: show it green.
        c = "pass" if r.expect == "fail" and r.verdict == "FAIL" else css_cls[r.verdict]
        word = label(r)[1]
        tag = ('<span class="tag">calibration: broken on purpose</span>'
               if r.expect == "fail" else "")
        mode = "TLS client (adversarial server)" if r.mode == "tls-client" else "Decapsulation (direct call)"
        cards.append(f"""
    <div class="result-card {c}">
      <div class="verdict {c}">{html.escape(word)}: {html.escape(r.target)}{tag}</div>
      <div class="explanation">{html.escape(describe(r))}</div>
      {_strip(r)}
      <div class="legend">Ciphertext bytes, first to last. Green: tested and rejected.
        Red: accepted when modified. Grey: not tested.</div>
      <table>
        <tr><td>Mode</td><td>{mode}</td></tr>
        <tr><td>Parameter set</td><td>{html.escape(r.param)}</td></tr>
        <tr><td>Bytes tested</td><td class="num">{r.tested} of {r.ct_size}</td></tr>
        <tr><td>Time</td><td class="num">{r.elapsed_seconds:.1f}s</td></tr>
      </table>
    </div>""")

    summary = ""
    if calibration:
        ok = sum(1 for r in results if r.behaved_as_expected)
        summary = (f"<p><strong>{ok} of {len(results)}</strong> checks behaved as "
                   f"expected: correct implementations passed and the deliberately "
                   f"broken ones were flagged.</p>")
    env_rows = "".join(
        f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
        for k, v in (env or {}).items()
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{_CSS}{_EXTRA_CSS}</style></head>
<body>
  <h1>{html.escape(title)}</h1>
  <div class="subtitle">{now}</div>

  <h2>What this tests</h2>
  <p>ML-KEM decapsulation must re-encrypt the message it recovers and compare the
  result, byte for byte, with the ciphertext it received. If any byte differs it must
  return a decoy key instead of the real one. Some implementations compare too few
  bytes (wolfSSL's AVX2 and NEON code did). This report modifies each ciphertext byte
  in a way that does not change what the ciphertext decrypts to, so the only thing
  that can notice is that comparison, and records whether the code did.</p>
  {summary}

  <h2>Results</h2>
  {''.join(cards)}

  <div class="note">{html.escape(SCOPE_NOTE)}</div>

  <details><summary>Environment</summary>
    <table class="env-table">{env_rows}</table></details>
  <div class="footer">Generated by pqc-bench v{__version__}</div>
</body></html>"""
