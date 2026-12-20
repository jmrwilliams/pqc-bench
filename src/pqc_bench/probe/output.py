"""Probe output: CycloneDX JSON, self-contained HTML, terminal text."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from pqc_bench import __version__
from pqc_bench.probe import ProbeResult, ProbeTestResult


# ---------------------------------------------------------------------------
# (a) CycloneDX 1.6 JSON
# ---------------------------------------------------------------------------

def to_cyclonedx_json(result: ProbeResult) -> str:
    """Generate CycloneDX 1.6 compatible JSON from probe results."""
    components: list[dict] = []

    # Add supported groups as cryptographic-asset components
    for tr in result.test_results:
        if tr.test_name == 'group_negotiation':
            for group in tr.metadata.get('supported_groups', []):
                components.append({
                    'type': 'cryptographic-asset',
                    'name': group,
                    'cryptoProperties': {
                        'assetType': 'algorithm',
                        'algorithmProperties': {
                            'parameterSetIdentifier': group,
                        },
                    },
                })

    # Add each test result as a component with properties
    for tr in result.test_results:
        if tr.test_name == 'group_negotiation':
            continue  # Already handled above
        props = [
            {'name': f'pqc-bench:test:{tr.test_name}:passed',
             'value': str(tr.passed)},
            {'name': f'pqc-bench:test:{tr.test_name}:detail',
             'value': tr.detail},
        ]
        if tr.error:
            props.append({
                'name': f'pqc-bench:test:{tr.test_name}:error',
                'value': tr.error,
            })
        if tr.negotiated_group:
            props.append({
                'name': f'pqc-bench:test:{tr.test_name}:negotiated_group',
                'value': tr.negotiated_group,
            })
        for mk, mv in tr.metadata.items():
            props.append({
                'name': f'pqc-bench:test:{tr.test_name}:{mk}',
                'value': json.dumps(mv) if not isinstance(mv, str) else mv,
            })
        components.append({
            'type': 'cryptographic-asset',
            'name': f'probe-test:{tr.test_name}',
            'properties': props,
        })

    bom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.6',
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version': 1,
        'metadata': {
            'timestamp': result.timestamp,
            'tools': {
                'components': [{
                    'type': 'application',
                    'name': 'pqc-bench',
                    'version': __version__,
                }],
            },
            'component': {
                'type': 'application',
                'name': result.target,
                'version': '',
            },
            'properties': [{
                'name': 'pqc-bench:capability_statement',
                'value': result.capability_statement,
            }],
        },
        'components': components,
    }
    return json.dumps(bom, indent=2)


# ---------------------------------------------------------------------------
# (b) Self-contained HTML
# ---------------------------------------------------------------------------

def _result_icon(tr: ProbeTestResult) -> str:
    if tr.passed is None:
        return '\u26a0\ufe0f'  # ⚠️
    return '\u2705' if tr.passed else '\u274c'


def _result_class(tr: ProbeTestResult) -> str:
    if tr.passed is None:
        return 'warn'
    return 'pass' if tr.passed else 'fail'


def to_html(result: ProbeResult) -> str:
    """Generate a self-contained HTML report with inline CSS."""
    now = result.timestamp

    # Summary counts
    n_pass = sum(1 for t in result.test_results if t.passed is True)
    n_fail = sum(1 for t in result.test_results if t.passed is False)
    n_flag = sum(1 for t in result.test_results if t.passed is None)

    # Build result rows
    rows = ''
    for tr in result.test_results:
        icon = _result_icon(tr)
        cls = _result_class(tr)
        rows += (
            f'<tr class="{cls}">'
            f'<td>{icon} {tr.test_name}</td>'
            f'<td>{tr.detail}</td>'
            f'</tr>\n'
        )

    # Supported groups list
    groups_html = ''
    for tr in result.test_results:
        if tr.test_name == 'group_negotiation':
            supported = tr.metadata.get('supported_groups', [])
            unsupported = tr.metadata.get('unsupported_groups', [])
            if supported:
                groups_html += '<h3>Supported groups</h3><ul>'
                groups_html += ''.join(
                    f'<li class="supported">{g}</li>' for g in supported
                )
                groups_html += '</ul>'
            if unsupported:
                groups_html += '<h3>Unsupported groups</h3><ul>'
                groups_html += ''.join(
                    f'<li class="unsupported">{g}</li>' for g in unsupported
                )
                groups_html += '</ul>'

    # P-256 CA warning
    p256_warning = ''
    for tr in result.test_results:
        if tr.test_name == 'p256_ca_detection' and tr.metadata.get('p256_certs'):
            certs = tr.metadata['p256_certs']
            p256_warning = (
                '<div class="callout">\u26a0 P-256 CA keys detected: '
                + ', '.join(certs)
                + '. These are not quantum-resistant.</div>'
            )

    css = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
       max-width: 850px; margin: 40px auto; padding: 0 20px; color: #1a1a1a; line-height: 1.6; }
h1 { font-size: 1.6rem; margin-bottom: 4px; }
h2 { font-size: 1.2rem; margin: 24px 0 10px; border-bottom: 1px solid #e0e0e0; padding-bottom: 6px; }
h3 { font-size: 1rem; margin: 16px 0 8px; }
.subtitle { color: #666; font-size: 0.9rem; margin-bottom: 20px; }
.disclaimer { background: #fff8e1; border: 1px solid #ffc107; border-radius: 6px;
              padding: 12px 16px; margin-bottom: 20px; font-size: 0.9rem; }
.summary { background: #f8f9fa; border-radius: 8px; padding: 14px 18px; margin-bottom: 20px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #eee; }
th { color: #666; font-weight: 500; background: #fafafa; }
tr.pass td:first-child { color: #2e7d32; }
tr.fail td:first-child { color: #c62828; }
tr.warn td:first-child { color: #f57f17; }
ul { margin: 8px 0 8px 20px; }
li.supported { color: #2e7d32; }
li.unsupported { color: #c62828; }
.callout { background: #fff3cd; border: 1px solid #ffc107; border-radius: 6px;
           padding: 12px 16px; margin: 12px 0; }
.footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #e0e0e0;
          color: #999; font-size: 0.8rem; }
"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pqc-bench Probe Report</title>
<style>{css}</style>
</head>
<body>
  <h1>pqc-bench Probe Report</h1>
  <div class="subtitle">{now} &mdash; target: {result.target}</div>

  <div class="disclaimer">{result.capability_statement}</div>

  <div class="summary">
    {n_pass} passed, {n_fail} failed, {n_flag} flagged
    &mdash; {len(result.test_results)} tests total
  </div>

  <h2>Test Results</h2>
  <table>
    <tr><th>Test</th><th>Detail</th></tr>
    {rows}
  </table>

  {p256_warning}

  <h2>Group Support</h2>
  {groups_html}

  <div class="footer">
    Generated by <a href="https://github.com/jmrwilliams/pqc-bench">pqc-bench</a> v{__version__}
  </div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# (c) Terminal output
# ---------------------------------------------------------------------------

def format_terminal(result: ProbeResult) -> str:
    """Format probe results for terminal display."""
    lines: list[str] = []
    lines.append('')
    lines.append(f'pqc-bench probe \u2014 {result.target}')
    lines.append(f'{result.timestamp}')
    lines.append('')

    for tr in result.test_results:
        if tr.passed is True:
            icon = '\u2705'
        elif tr.passed is False:
            icon = '\u274c'
        else:
            icon = '\u26a0\ufe0f'
        lines.append(f'  {icon} {tr.test_name:25s} {tr.detail}')

    # Summary
    n_pass = sum(1 for t in result.test_results if t.passed is True)
    n_fail = sum(1 for t in result.test_results if t.passed is False)
    n_flag = sum(1 for t in result.test_results if t.passed is None)

    lines.append('')
    lines.append(
        f'  {n_pass} passed, {n_fail} failed, {n_flag} flagged'
        f' \u2014 {len(result.test_results)} tests'
    )
    lines.append('')
    lines.append(f'  {result.capability_statement}')
    lines.append('')

    return '\n'.join(lines)
