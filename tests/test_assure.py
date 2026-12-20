"""Tests for `assure`: the ciphertext-mutation checks for ML-KEM decapsulation.

The headline guarantees, each tested below:

* the single-bit "safe flip" never changes what a ciphertext decrypts to,
  for every byte of every parameter set (this is why the test is meaningful);
* a decapsulation whose comparison skips bytes is flagged, with the exact
  byte range, for all three parameter sets;
* correct implementations (OpenSSL, the reference) are not flagged;
* the same holds when the code under test is a TLS client.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest
from click.testing import CliRunner

from pqc_bench.assure.clients import (
    GROUP_PARAMS,
    EngineClient,
    OpenSSLClient,
    broken_decaps,
)
from pqc_bench.assure.layout import (
    CtLayout,
    apply_flip,
    layout_for,
    select_positions,
)
from pqc_bench.assure.output import describe, format_terminal, label, to_html, to_json
from pqc_bench.assure.sweep import (
    ACCEPTED,
    ERROR,
    NONDETERMINISTIC,
    BAD_REJECTION_KEY,
    SweepResult,
    run_client_sweep,
    run_decaps_sweep,
)
from pqc_bench.assure.targets import (
    DecapsTarget,
    OpenSSLTarget,
    ReferenceTarget,
    decaps_with_comparison,
    full_comparison,
    load_custom_target,
    truncated_half,
    truncated_tail,
)
from pqc_bench.cli import main
from pqc_bench.engine.handshake import Handshake, HandshakeResult
from pqc_bench.engine.transport import LoopbackPair
from pqc_bench.mlkem.kem import decaps_internal, encaps_internal, keygen_internal
from pqc_bench.mlkem.kpke import MLKEM512, MLKEM768, MLKEM1024, decrypt
from pqc_bench.tls.certs import ecdsa_chain

ALL_PARAMS = [MLKEM512, MLKEM768, MLKEM1024]


# ---------------------------------------------------------------------------
# A fast toy target for testing the sweep logic itself
# ---------------------------------------------------------------------------

class ToyTarget(DecapsTarget):
    """decaps(ct) = hash of ct with bytes [skip) ignored, so skipped bytes leak."""

    def __init__(self, layout: CtLayout, skip: tuple[int, int] | None = None, *,
                 mode: str = "ok"):
        self.layout = layout
        self.skip = skip
        self.mode = mode
        self.name = f"toy {layout.name} skip={skip} mode={mode}"
        self._first_ct: bytes | None = None

    def _mask(self, ct: bytes) -> bytes:
        if not self.skip:
            return ct
        s, e = self.skip
        return ct[:s] + b"\x00" * (e - s) + ct[e:]

    def encaps(self):
        ct = os.urandom(self.layout.size)
        self._first_ct = ct
        return hashlib.sha256(self._mask(ct)).digest(), ct

    def decaps(self, ct):
        if self.mode == "broken-control":
            return b"\x00" * 32
        if self.mode == "raises" and ct != self._first_ct:
            raise ValueError("invalid ciphertext")
        if self.mode == "random" and ct != self._first_ct:
            return os.urandom(32)
        return hashlib.sha256(self._mask(ct)).digest()

    def rejection_key(self, ct):
        if self.mode == "bad-oracle":
            return b"\x01" * 32
        return None


LAYOUT_768 = layout_for(MLKEM768)


# ---------------------------------------------------------------------------
# Layout and safe flips
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("params,size", [(MLKEM512, 768), (MLKEM768, 1088), (MLKEM1024, 1568)])
def test_layout_sizes_match_fips_203(params, size):
    """Ciphertext sizes from FIPS 203 Table 3."""
    lay = layout_for(params)
    assert lay.size == size
    assert lay.u_bytes + lay.v_bytes == size


def test_safe_flip_is_a_single_bit_and_in_range():
    for params in ALL_PARAMS:
        lay = layout_for(params)
        for p in range(lay.size):
            f = lay.safe_flip(p)
            assert f.byte_index == p
            assert f.mask in (1, 2, 4, 8, 16, 32, 64, 128)
            assert f.region == ("u" if p < lay.u_bytes else "v")
    with pytest.raises(IndexError):
        LAYOUT_768.safe_flip(LAYOUT_768.size)
    with pytest.raises(IndexError):
        LAYOUT_768.safe_flip(-1)


def test_safe_flip_shifts_are_tiny_compared_to_decoding_margin():
    """The decompressed coefficient moves by far less than q/4 = 832."""
    for params in ALL_PARAMS:
        lay = layout_for(params)
        for p in range(lay.size):
            assert lay.safe_flip(p).shift <= 208


@pytest.mark.parametrize("params", ALL_PARAMS, ids=lambda p: p.name)
def test_safe_flip_never_changes_what_the_ciphertext_decrypts_to(params):
    """The foundation of the whole test.

    If a flip changed the decrypted message, a correct implementation and a
    broken one would both return keys different from the real one and we
    could not tell them apart.  Checked at every byte of the ciphertext of
    every parameter set.
    """
    lay = layout_for(params)
    ek, dk = keygen_internal(os.urandom(32), os.urandom(32), params)
    dk_pke = dk[: params.k * 384]
    m = os.urandom(32)
    _, ct = encaps_internal(ek, m, params)
    for p in range(lay.size):
        assert decrypt(dk_pke, apply_flip(ct, lay.safe_flip(p)), params) == m, \
            f"{lay.name} byte {p} changed the decrypted message"


def test_select_positions_modes():
    n = LAYOUT_768.size
    assert select_positions(LAYOUT_768, "all") == list(range(n))
    tail = select_positions(LAYOUT_768, "tail")
    assert tail == list(range(n - 64, n))
    quick = select_positions(LAYOUT_768, "quick")
    assert set(tail) <= set(quick)                      # every tail byte
    assert LAYOUT_768.u_bytes in quick                  # the u/v seam
    assert 0 in quick and 16 in quick                   # the stride
    assert quick == sorted(set(quick))
    with pytest.raises(ValueError):
        select_positions(LAYOUT_768, "nonsense")


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------

def test_comparison_hook_matches_reference_decaps_when_comparison_is_full():
    """decaps_with_comparison(full) must equal the reference decaps exactly."""
    ek, dk = keygen_internal(os.urandom(32), os.urandom(32), MLKEM768)
    ss, ct = encaps_internal(ek, os.urandom(32), MLKEM768)
    assert decaps_with_comparison(dk, ct, MLKEM768, full_comparison) == ss
    assert decaps_with_comparison(dk, ct, MLKEM768, full_comparison) == \
        decaps_internal(dk, ct, MLKEM768)
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    assert decaps_with_comparison(dk, bad, MLKEM768, full_comparison) == \
        decaps_internal(dk, bad, MLKEM768)


def test_openssl_target_exposes_and_verifies_the_decoy_key():
    t = OpenSSLTarget(768)
    ss, ct = t.encaps()
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    assert t.rejection_key(bad) is not None
    assert t.decaps(bad) == t.rejection_key(bad)   # J(z||ct), per FIPS 203
    assert t.decaps(ct) == ss


def test_openssl_target_rejects_unsupported_level():
    with pytest.raises(ValueError):
        OpenSSLTarget(512)


# ---------------------------------------------------------------------------
# decaps sweep: the logic, on the toy target
# ---------------------------------------------------------------------------

def test_sweep_passes_a_target_that_checks_every_byte():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768), positions_mode="all")
    assert r.verdict == "PASS" and r.tested == LAYOUT_768.size
    assert r.unchecked_ranges == [] and r.unchecked_bytes == 0
    assert r.behaved_as_expected


@pytest.mark.parametrize("skip", [(1056, 1088), (544, 1088), (100, 140), (0, 1), (1087, 1088)])
def test_sweep_reports_the_exact_unchecked_range_at_full_resolution(skip):
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, skip=skip), positions_mode="all", expect="fail")
    assert r.verdict == "FAIL"
    assert r.unchecked_ranges == [(skip[0], skip[1] - 1)]
    assert r.unchecked_bytes == skip[1] - skip[0]
    assert r.behaved_as_expected          # expected to be caught, and it was


def test_sweep_reports_two_separate_ranges():
    class TwoGaps(ToyTarget):
        def _mask(self, ct):
            b = bytearray(ct)
            for lo, hi in ((10, 20), (500, 510)):
                b[lo:hi] = b"\x00" * (hi - lo)
            return bytes(b)
    r = run_decaps_sweep(TwoGaps(LAYOUT_768), positions_mode="all", expect="fail")
    assert r.unchecked_ranges == [(10, 19), (500, 509)]


def test_expect_fail_but_not_caught_is_not_as_expected():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768), positions_mode="tail", expect="fail")
    assert r.verdict == "PASS" and not r.behaved_as_expected
    assert label(r)[1] == "MISSED"


def test_a_failing_real_target_does_not_behave_as_expected():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, skip=(1056, 1088)), positions_mode="tail")
    assert r.verdict == "FAIL" and not r.behaved_as_expected
    assert label(r)[1] == "FAIL"


def test_broken_control_is_an_error_not_a_pass():
    """If an unmodified ciphertext does not round-trip, nothing else means anything."""
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, mode="broken-control"), positions_mode="tail")
    assert r.verdict == "ERROR" and not r.control_ok and r.results == []
    assert "did not decapsulate" in r.control_detail


def test_a_target_that_raises_on_modified_ciphertexts_is_flagged_not_passed():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, mode="raises"), positions_mode="tail")
    assert r.verdict == "WARN"
    assert all(x.outcome == ERROR for x in r.results)


def test_nondeterministic_rejection_is_flagged():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, mode="random"), positions_mode="tail")
    assert r.verdict == "WARN"
    assert all(x.outcome == NONDETERMINISTIC for x in r.results)


def test_wrong_decoy_key_is_flagged():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, mode="bad-oracle"), positions_mode="tail")
    assert r.verdict == "WARN"
    assert all(x.outcome == BAD_REJECTION_KEY for x in r.results)


def test_accepted_beats_other_warnings():
    r = SweepResult(mode="decaps", target="t", param="p", ct_size=10)
    r.results = []
    from pqc_bench.assure.sweep import PositionResult
    r.results = [PositionResult(0, "u", 0, 3, ERROR), PositionResult(1, "u", 0, 3, ACCEPTED)]
    assert r.verdict == "FAIL"


# ---------------------------------------------------------------------------
# decaps sweep: real implementations
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("level", [768, 1024])
def test_openssl_passes_a_full_sweep_with_the_decoy_key_verified(level):
    """No false positives: every byte rejected, decoy key == J(z||ct) throughout."""
    r = run_decaps_sweep(OpenSSLTarget(level), positions_mode="all")
    assert r.verdict == "PASS", describe(r)
    assert r.tested == r.ct_size
    assert any("J(z||ciphertext)" in n for n in r.notes)


@pytest.mark.parametrize("params", ALL_PARAMS, ids=lambda p: p.name)
def test_reference_implementation_passes(params):
    r = run_decaps_sweep(ReferenceTarget(params), positions_mode="tail")
    assert r.verdict == "PASS", describe(r)


@pytest.mark.parametrize("params", ALL_PARAMS, ids=lambda p: p.name)
def test_truncated_tail_is_detected_for_every_parameter_set(params):
    """The wolfSSL AVX2 pattern: last 32 bytes never compared."""
    size = layout_for(params).size
    r = run_decaps_sweep(truncated_tail(params, 32), positions_mode="tail", expect="fail")
    assert r.verdict == "FAIL"
    assert r.unchecked_ranges == [(size - 32, size - 1)]


def test_second_half_skipped_is_detected_like_the_wolfssl_neon_bug():
    r = run_decaps_sweep(truncated_half(MLKEM768), positions_mode="quick", expect="fail")
    assert r.verdict == "FAIL"
    start = MLKEM768 and layout_for(MLKEM768).size // 2
    assert r.unchecked_ranges == [(start, layout_for(MLKEM768).size - 1)]


def test_a_single_skipped_byte_is_found_with_a_full_sweep():
    t = ReferenceTarget(MLKEM512, ignore=(300, 301))
    r = run_decaps_sweep(t, positions=[298, 299, 300, 301, 302], expect="fail")
    assert r.unchecked_ranges == [(300, 300)]


# ---------------------------------------------------------------------------
# Engine changes that assure depends on
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("group", sorted(GROUP_PARAMS))
def test_every_ml_kem_server_branch_honours_the_ciphertext_mutator(group):
    """Regression: the pure MLKEM768/MLKEM1024 branches used to ignore it."""
    client = OpenSSLClient(group)
    seen = []

    def spy(ct):
        seen.append(len(ct))
        return bytes([ct[0] ^ 1]) + ct[1:]

    res = client.handshake(spy)
    assert seen == [client.layout.size], "mutator was not applied to the ML-KEM ciphertext"
    assert res.success is False


@pytest.mark.parametrize("group", ["X25519MLKEM768", "MLKEM768", "MLKEM1024"])
def test_engine_talks_to_itself_over_the_loopback(group):
    chain = ecdsa_chain()
    client, server = LoopbackPair().run(
        lambda t: Handshake(transport=t, role="client", groups=[group]).execute(),
        lambda t: Handshake(transport=t, role="server", groups=[group],
                            cert_chain=chain).execute(),
    )
    assert client.success and server.success
    assert client.negotiated_group == group


def test_engine_decaps_hook_is_used_by_the_client():
    calls = []

    def spy(dk, ct, params):
        calls.append(len(ct))
        from pqc_bench.mlkem.kem import decaps
        return decaps(dk, ct, params)

    res = EngineClient("X25519MLKEM768", decaps_fn=spy).handshake(None)
    assert res.success and calls == [1088]


# ---------------------------------------------------------------------------
# TLS client sweep
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("group", ["X25519MLKEM768", "MLKEM768", "MLKEM1024"])
def test_openssl_tls_client_passes(group):
    r = run_client_sweep(OpenSSLClient(group), positions_mode="quick")
    assert r.verdict == "PASS", describe(r)
    assert r.control_ok and r.tested > 100


def test_correct_engine_client_passes():
    r = run_client_sweep(EngineClient("X25519MLKEM768"), positions_mode="tail")
    assert r.verdict == "PASS", describe(r)


def test_client_patched_to_compare_half_the_ciphertext_is_flagged():
    """Checkpoint C: a client comparing half the ciphertext is caught, OpenSSL is not."""
    patched = EngineClient("X25519MLKEM768", decaps_fn=broken_decaps(None))
    r = run_client_sweep(patched, positions_mode="quick", expect="fail")
    assert r.verdict == "FAIL"
    assert r.unchecked_ranges == [(544, 1087)]
    assert run_client_sweep(OpenSSLClient("X25519MLKEM768"), positions_mode="quick").verdict == "PASS"


def test_client_patched_to_ignore_the_last_32_bytes_is_flagged():
    patched = EngineClient("MLKEM1024", decaps_fn=broken_decaps(32))
    r = run_client_sweep(patched, positions_mode="tail", expect="fail")
    assert r.unchecked_ranges == [(1536, 1567)]


class _AlwaysFailsClient:
    layout = LAYOUT_768
    name = "client that cannot handshake"

    def handshake(self, mutator):
        return HandshakeResult(success=False, error="nope")


def test_client_that_cannot_handshake_is_an_error_not_a_pass():
    """Without a working control, 'handshake failed' proves nothing."""
    r = run_client_sweep(_AlwaysFailsClient(), positions_mode="tail")
    assert r.verdict == "ERROR" and not r.control_ok and r.results == []
    assert "prove nothing" in r.control_detail


class _FlakyAfterwards:
    """Passes the first control and every modified handshake, then dies."""
    layout = layout_for(MLKEM768)
    name = "client that dies mid-sweep"

    def __init__(self):
        self.n = 0

    def handshake(self, mutator):
        self.n += 1
        if mutator is None and self.n > 1:
            return HandshakeResult(success=False, error="gone")
        return HandshakeResult(success=mutator is None)


def test_final_control_catches_a_client_that_died_during_the_sweep():
    r = run_client_sweep(_FlakyAfterwards(), positions_mode="tail")
    assert r.verdict == "ERROR" and "no longer" in r.control_detail


def test_trials_count_any_success_as_accepted():
    class SometimesAccepts:
        layout = LAYOUT_768
        name = "flaky"
        calls = 0

        def handshake(self, mutator):
            if mutator is None:
                return HandshakeResult(success=True)
            SometimesAccepts.calls += 1
            return HandshakeResult(success=SometimesAccepts.calls % 3 == 0)

    r = run_client_sweep(SometimesAccepts(), positions=[5], trials=3)
    assert r.verdict == "FAIL"


# ---------------------------------------------------------------------------
# Custom targets
# ---------------------------------------------------------------------------

def test_custom_template_loads_and_passes(tmp_path):
    from pqc_bench.assure.targets import CUSTOM_TEMPLATE
    f = tmp_path / "t.py"
    f.write_text(CUSTOM_TEMPLATE, encoding="utf-8")
    t = load_custom_target(str(f))
    assert t.layout.name == "ML-KEM-768"
    assert run_decaps_sweep(t, positions_mode="tail").verdict == "PASS"


def test_custom_target_missing_functions_is_a_clear_error(tmp_path):
    f = tmp_path / "t.py"
    f.write_text('target_name = "x"\nparam = "ML-KEM-768"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="missing"):
        load_custom_target(str(f))


def test_custom_target_with_unknown_parameter_set(tmp_path):
    f = tmp_path / "t.py"
    f.write_text(
        'target_name="x"\nparam="ML-KEM-999"\n'
        "def setup(): return None\ndef encaps(c): return b'', b''\n"
        "def decaps(c, ct): return b''\n", encoding="utf-8")
    with pytest.raises(ValueError, match="param must be one of"):
        load_custom_target(str(f))


def test_custom_target_that_skips_bytes_is_caught(tmp_path):
    """A user's own (broken) library, through the --custom path."""
    f = tmp_path / "t.py"
    f.write_text(
        'import hashlib, os\n'
        'target_name = "my broken lib"\nparam = "ML-KEM-512"\n'
        "def setup(): return {}\n"
        "def _k(ct): return hashlib.sha256(ct[:700]).digest()\n"
        "def encaps(c):\n    ct = os.urandom(768)\n    return _k(ct), ct\n"
        "def decaps(c, ct): return _k(ct)\n", encoding="utf-8")
    r = run_decaps_sweep(load_custom_target(str(f)), positions_mode="all", expect="fail")
    assert r.unchecked_ranges == [(700, 767)]


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _two_results():
    good = run_decaps_sweep(ToyTarget(LAYOUT_768), positions_mode="tail")
    bad = run_decaps_sweep(ToyTarget(LAYOUT_768, skip=(1056, 1088)),
                           positions_mode="tail", expect="fail")
    return [good, bad]


def test_terminal_output_names_the_range_and_says_caught():
    text = format_terminal(_two_results(), calibration=True)
    assert "2 of 2 checks behaved as expected" in text.splitlines()[0]
    assert "CAUGHT" in text and "bytes 1056-1087" in text
    assert "static (reused) decapsulation keys" in text.lower()


def test_terminal_output_warns_loudly_when_calibration_is_missed():
    missed = run_decaps_sweep(ToyTarget(LAYOUT_768), positions_mode="tail", expect="fail")
    text = format_terminal([missed], calibration=True)
    assert "MISSED" in text and "NOT flagged" in text
    assert "do not trust its verdicts" in text


def test_json_is_valid_and_complete():
    data = json.loads(to_json(_two_results(), {"python": "3.15"}))
    assert data["tool"] == "pqc-bench assure"
    assert data["environment"] == {"python": "3.15"}
    bad = data["results"][1]
    assert bad["verdict"] == "FAIL" and bad["unchecked_ranges"] == [[1056, 1087]]
    assert bad["behaved_as_expected"] is True
    assert bad["non_rejected"] and bad["non_rejected"][0]["outcome"] == ACCEPTED
    assert "scope_note" in data


def test_html_is_self_contained_and_escapes_names():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768), positions_mode="tail")
    r.target = "<script>alert(1)</script> lib"
    page = to_html([r], {"host": "<b>x</b>"})
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "&lt;b&gt;x&lt;/b&gt;" in page
    for external in ("<link", "src=", "http://", "https://cdn"):
        assert external not in page
    assert 'class="strip"' in page and "Green: tested and rejected" in page


def test_html_coverage_strip_marks_untested_tested_and_bad_bytes():
    r = run_decaps_sweep(ToyTarget(LAYOUT_768, skip=(1056, 1088)),
                         positions_mode="tail", expect="fail")
    page = to_html([r])
    assert 'class="bad"' in page and 'class="none"' in page


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_help_lists_assure():
    runner = CliRunner()
    assert "assure" in runner.invoke(main, ["--help"]).output
    out = runner.invoke(main, ["assure", "--help"]).output
    for sub in ("lab", "decaps", "client"):
        assert sub in out


def test_cli_custom_template_is_valid_python():
    out = CliRunner().invoke(main, ["assure", "decaps", "--custom-template"]).output
    compile(out, "template.py", "exec")
    assert "def decaps(ctx, ct)" in out


def test_cli_decaps_default_passes_openssl_and_writes_reports(tmp_path):
    html, js = tmp_path / "r.html", tmp_path / "r.json"
    res = CliRunner().invoke(main, ["assure", "decaps", "--html", str(html), "--json", str(js)])
    assert res.exit_code == 0, res.output
    assert "OpenSSL ML-KEM-768" in res.output and "OpenSSL ML-KEM-1024" in res.output
    assert json.loads(js.read_text(encoding="utf-8"))["results"][0]["verdict"] == "PASS"
    assert "<html" in html.read_text(encoding="utf-8")


def test_cli_decaps_exits_nonzero_when_a_custom_target_fails(tmp_path):
    """Exit code 1 lets CI gate on this."""
    f = tmp_path / "t.py"
    f.write_text(
        'import hashlib, os\n'
        'target_name = "broken"\nparam = "ML-KEM-512"\n'
        "def setup(): return {}\n"
        "def _k(ct): return hashlib.sha256(ct[:700]).digest()\n"
        "def encaps(c):\n    ct = os.urandom(768)\n    return _k(ct), ct\n"
        "def decaps(c, ct): return _k(ct)\n", encoding="utf-8")
    # --positions all, so the reported range is exact (a sampled sweep reports
    # "at least" the bytes it saw accepted, e.g. 704-767 for --positions tail).
    res = CliRunner().invoke(main, ["assure", "decaps", "--custom", str(f), "--positions", "all"])
    assert res.exit_code == 1
    assert "FAIL" in res.output and "bytes 700-767" in res.output


def test_cli_client_lab_passes():
    res = CliRunner().invoke(main, ["assure", "client", "--lab", "--positions", "tail"])
    assert res.exit_code == 0, res.output
    assert "OpenSSL TLS client" in res.output


def test_cli_client_requires_lab_for_now():
    res = CliRunner().invoke(main, ["assure", "client"])
    assert res.exit_code != 0


def test_cli_client_rejects_unknown_group():
    res = CliRunner().invoke(main, ["assure", "client", "--lab", "--group", "X25519"])
    assert res.exit_code != 0 and "--group must be one of" in res.output


def test_full_lab_behaves_as_expected():
    """Everything in `assure lab`: correct targets pass, broken ones are caught."""
    res = CliRunner().invoke(main, ["assure", "lab", "--positions", "tail"])
    assert res.exit_code == 0, res.output
    assert "14 of 14 checks behaved as expected" in res.output
    # Count result lines, not occurrences of the word: progress lines say it too.
    caught = [ln for ln in res.output.splitlines() if ln.startswith("\u2705 CAUGHT")]
    assert len(caught) == 6
    assert "MISSED" not in res.output


# ---------------------------------------------------------------------------
# Listener mode: a real TCP client connects to us
# ---------------------------------------------------------------------------

import socket
import ssl
import threading
import time

from pqc_bench.assure.listener import (
    ClientStopped,
    ListeningClient,
    connections_needed,
    is_loopback,
)
from pqc_bench.engine.scope import ScopeConfig
from pqc_bench.engine.transport import SocketTransport


def _sweep_in_thread(lc, positions, *, trials=1, expect="pass"):
    box: dict = {}

    def go():
        try:
            box["result"] = run_client_sweep(
                lc, positions=positions, trials=trials, expect=expect,
            )
        except Exception as e:  # noqa: BLE001
            box["error"] = e

    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t, box


def _openssl_client_loop(lc, n, group="X25519MLKEM768"):
    """A real OpenSSL client (Python ssl over TCP) that connects exactly n times.

    n comes from ``connections_needed``: the tool announces how many
    connections it wants, and a client connecting more than that would just
    sit in the accept queue until its own timeout.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=lc.chain.ca_cert_pem.decode())
    ctx.set_groups(group)
    for _ in range(n):
        try:
            with socket.create_connection(("127.0.0.1", lc.port), timeout=10) as s:
                with ctx.wrap_socket(s, server_hostname="localhost"):
                    pass
        except (ssl.SSLError, OSError):
            pass


def _engine_client_loop(lc, n, decaps_fn, group="X25519MLKEM768"):
    """The engine as a TCP client (n connections), optionally with a broken decapsulation."""
    for _ in range(n):
        try:
            sock = socket.create_connection(("127.0.0.1", lc.port), timeout=10)
        except OSError:
            continue
        tr = SocketTransport(sock)
        try:
            Handshake(transport=tr, role="client", groups=[group],
                      decaps_fn=decaps_fn).execute()
        finally:
            tr.close()


def test_loopback_detection():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("10.0.0.5") and not is_loopback("example.com")


def test_connections_needed_counts_both_controls():
    assert connections_needed(10) == 12
    assert connections_needed(10, trials=3) == 32


def test_non_loopback_listener_requires_a_scope():
    with pytest.raises(ValueError, match="scope"):
        ListeningClient("0.0.0.0", 0)


def test_peer_authorisation_follows_the_scope_file():
    scope = ScopeConfig(allow=["10.0.0.0/8"])
    lc = ListeningClient("127.0.0.1", 0, scope=scope)
    try:
        assert lc.peer_allowed("127.0.0.1")         # loopback is always the operator
        assert lc.peer_allowed("10.1.2.3")          # in scope
        assert not lc.peer_allowed("192.168.1.9")   # not in scope
    finally:
        lc.close()
    bare = ListeningClient("127.0.0.1", 0)
    try:
        assert not bare.peer_allowed("10.1.2.3")    # no scope file: remote peers refused
    finally:
        bare.close()


def test_correct_openssl_client_passes_over_real_tcp():
    lc = ListeningClient("127.0.0.1", 0, connect_timeout=20)
    try:
        positions = [0, 17, 500, 959, 960, 1000, 1056, 1087]
        t, box = _sweep_in_thread(lc, positions)
        _openssl_client_loop(lc, connections_needed(len(positions)))
        t.join(30)
        r = box["result"]
        assert r.verdict == "PASS", describe(r)
        assert r.tested == len(positions) and r.control_ok
        assert lc.connections == connections_needed(len(positions))
    finally:
        lc.close()


def test_correct_engine_client_passes_over_real_tcp():
    lc = ListeningClient("127.0.0.1", 0, connect_timeout=20)
    try:
        t, box = _sweep_in_thread(lc, [3, 700, 1087])
        _engine_client_loop(lc, connections_needed(3), decaps_fn=None)
        t.join(30)
        assert box["result"].verdict == "PASS"
    finally:
        lc.close()


def test_broken_client_is_flagged_over_real_tcp():
    """A client with a truncated comparison, reached over a real socket."""
    lc = ListeningClient("127.0.0.1", 0, connect_timeout=20)
    try:
        t, box = _sweep_in_thread(lc, [1000, 1055, 1056, 1070, 1087], expect="fail")
        _engine_client_loop(lc, connections_needed(5), decaps_fn=broken_decaps(32))
        t.join(30)
        r = box["result"]
        assert r.verdict == "FAIL" and r.behaved_as_expected
        assert r.unchecked_ranges == [(1056, 1087)]
    finally:
        lc.close()


def test_no_client_at_all_is_an_error_never_a_pass():
    lc = ListeningClient("127.0.0.1", 0, connect_timeout=0.5)
    try:
        with pytest.raises(ClientStopped, match="no connection"):
            run_client_sweep(lc, positions=[1, 2, 3])
    finally:
        lc.close()


def test_client_that_stops_mid_sweep_is_an_error_never_a_pass():
    """If 'nothing connected' counted as 'rejected', a dead client would look safe."""
    lc = ListeningClient("127.0.0.1", 0, connect_timeout=1.0)
    try:
        t, box = _sweep_in_thread(lc, [1, 2, 3, 4])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cadata=lc.chain.ca_cert_pem.decode())
        ctx.set_groups("X25519MLKEM768")
        with socket.create_connection(("127.0.0.1", lc.port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname="localhost"):
                pass                      # the control handshake succeeds ...
        t.join(15)                        # ... then the client goes away
        assert "result" not in box, "an incomplete sweep must not produce a verdict"
        assert isinstance(box.get("error"), ClientStopped)
    finally:
        lc.close()


def test_unauthorised_peer_is_refused_without_a_handshake(monkeypatch):
    lc = ListeningClient("127.0.0.1", 0, connect_timeout=20)
    try:
        calls = {"n": 0}
        real = lc.peer_allowed

        def refuse_first(ip):
            calls["n"] += 1
            return False if calls["n"] == 1 else real(ip)

        monkeypatch.setattr(lc, "peer_allowed", refuse_first)
        t, box = _sweep_in_thread(lc, [5])
        _openssl_client_loop(lc, connections_needed(1) + 1)   # +1: the refused one
        t.join(30)
        assert lc.refused == 1
        assert box["result"].verdict == "PASS"
        assert lc.connections == connections_needed(1)   # the refused one was not served
    finally:
        lc.close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_cli_listen_end_to_end(tmp_path):
    port = _free_port()
    ca = tmp_path / "ca.pem"
    out = {}

    def run_cli():
        out["res"] = CliRunner().invoke(main, [
            "assure", "client", "--listen", f"127.0.0.1:{port}", "--group", "MLKEM768",
            "--positions", "tail", "--write-ca", str(ca), "--connect-timeout", "20",
            "--json", str(tmp_path / "r.json"),
        ])

    t = threading.Thread(target=run_cli, daemon=True)
    t.start()
    deadline = time.time() + 20
    while not ca.exists() and time.time() < deadline:
        time.sleep(0.05)
    assert ca.exists(), "the CLI did not write the CA certificate"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(str(ca))
    ctx.set_groups("MLKEM768")
    for _ in range(connections_needed(64)):          # 'tail' = 64 positions
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                with ctx.wrap_socket(s, server_hostname="localhost"):
                    pass
        except (ssl.SSLError, OSError):
            pass
    t.join(30)
    res = out["res"]
    assert res.exit_code == 0, res.output
    assert "PASS" in res.output
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert data["results"][0]["mode"] == "tls-client"
    assert data["results"][0]["positions_tested"] == 64


def test_cli_listen_validation():
    run = CliRunner().invoke
    assert run(main, ["assure", "client"]).exit_code != 0                         # neither
    both = run(main, ["assure", "client", "--lab", "--listen", "127.0.0.1:1"])
    assert both.exit_code != 0 and "exactly one" in both.output
    bad = run(main, ["assure", "client", "--listen", "nonsense"])
    assert bad.exit_code != 0 and "HOST:PORT" in bad.output
    open_ = run(main, ["assure", "client", "--listen", "0.0.0.0:4433"])
    assert open_.exit_code != 0 and "--scope" in open_.output


# ---------------------------------------------------------------------------
# Evidence: a rejection must be seen, not inferred from silence
# ---------------------------------------------------------------------------

from pqc_bench.engine.handshake import (  # noqa: E402
    CLIENT_ALERT,
    CLIENT_KEY_DIFFERENT,
    CLIENT_KEY_EXPECTED,
    HandshakeResult,
)
from pqc_bench.assure.sweep import NO_ANSWER, NO_ANSWER_RETRIES, REJECTED  # noqa: E402


class _ScriptedClient:
    """A client double: controls succeed, modified handshakes return *result*."""

    def __init__(self, result: HandshakeResult, group: str = "X25519MLKEM768"):
        self.layout = layout_for(GROUP_PARAMS[group])
        self.name = "scripted client"
        self._result = result
        self.calls = 0

    def handshake(self, mutator):
        self.calls += 1
        if mutator is None:
            return HandshakeResult(success=True, client_key=CLIENT_KEY_EXPECTED)
        return self._result


def test_silent_client_is_a_warning_never_a_pass():
    # A client that closes without sending anything might have rejected the
    # ciphertext or might have crashed; the sweep must not call that a PASS.
    c = _ScriptedClient(HandshakeResult(success=False, error="closed", client_key=None))
    r = run_client_sweep(c, positions=[0, 500, 1087])
    assert r.verdict == "WARN"
    assert {x.outcome for x in r.results} == {NO_ANSWER}
    assert c.calls == 2 + 3 * NO_ANSWER_RETRIES     # each position retried
    assert "dropout" in describe(r)


def test_client_that_derives_real_key_but_aborts_is_a_fail():
    # Its next record decrypted under the real key: it accepted the modified
    # ciphertext, even though it didn't finish the handshake.
    c = _ScriptedClient(HandshakeResult(
        success=False, error="Client sent alert 42 under the expected key",
        client_key=CLIENT_KEY_EXPECTED,
    ))
    r = run_client_sweep(c, positions=[0, 1087])
    assert r.verdict == "FAIL"


@pytest.mark.parametrize("evidence", [CLIENT_KEY_DIFFERENT, CLIENT_ALERT])
def test_alert_or_other_key_counts_as_rejection(evidence):
    c = _ScriptedClient(HandshakeResult(success=False, error="x", client_key=evidence))
    r = run_client_sweep(c, positions=[0, 1087])
    assert r.verdict == "PASS"
    assert c.calls == 2 + 2                          # no retries needed


def test_server_sees_decoy_key_from_engine_client():
    # The engine client, given a modified ciphertext, derives the decoy key,
    # sends an encrypted bad_record_mac, and the server reports "different".
    flip = layout_for(GROUP_PARAMS["X25519MLKEM768"]).safe_flip(100)
    res = EngineClient().handshake(lambda ct: apply_flip(ct, flip))
    assert not res.success
    assert res.client_key == CLIENT_KEY_DIFFERENT


def test_server_sees_openssl_alert():
    flip = layout_for(GROUP_PARAMS["X25519MLKEM768"]).safe_flip(100)
    res = OpenSSLClient().handshake(lambda ct: apply_flip(ct, flip))
    assert not res.success
    assert res.client_key in (CLIENT_KEY_DIFFERENT, CLIENT_ALERT)


def test_rejections_over_real_tcp_carry_evidence():
    # Over TCP a client that aborts with unread data in its socket sends a
    # reset that can destroy its alert; the server sends EncryptedExtensions
    # alone first so the alert survives.  Every position must show evidence.
    import threading
    from pqc_bench.assure.listener import ListeningClient

    lc = ListeningClient("127.0.0.1", 0, connect_timeout=20)
    results = []

    def serve():
        for pos in range(0, 1088, 40):
            flip = lc.layout.safe_flip(pos)
            results.append(lc.handshake(lambda ct, f=flip: apply_flip(ct, f)))

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cadata=lc.chain.ca_cert_pem.decode())
        ctx.set_groups("X25519MLKEM768")
        for _ in range(len(range(0, 1088, 40))):
            try:
                with socket.create_connection(("127.0.0.1", lc.port), timeout=10) as s:
                    with ctx.wrap_socket(s, server_hostname="localhost"):
                        pass
            except (ssl.SSLError, OSError):
                pass
        t.join(30)
    finally:
        lc.close()
    assert len(results) == len(range(0, 1088, 40))
    assert all(r.client_key in (CLIENT_KEY_DIFFERENT, CLIENT_ALERT) for r in results), \
        [r.error for r in results]


def test_test_ca_passes_strict_x509_verification():
    # Python 3.13+'s default context sets VERIFY_X509_STRICT, which rejects
    # certificates without key identifiers.  Clients using it must be able
    # to complete the control handshake.
    from cryptography import x509

    from pqc_bench.tls.certs import ecdsa_chain

    ch = ecdsa_chain()
    ctx = ssl.create_default_context(cadata=ch.ca_cert_pem.decode())
    leaf = x509.load_pem_x509_certificate(ch.leaf_cert_pem)
    ca = x509.load_pem_x509_certificate(ch.ca_cert_pem)
    assert ctx.verify_flags & ssl.VERIFY_X509_STRICT
    for cert in (leaf, ca):
        cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    # A full strict handshake over memory BIOs.
    import tempfile
    from pathlib import Path
    d = Path(tempfile.mkdtemp())
    (d / "chain.pem").write_bytes(ch.chain_pem)
    (d / "key.pem").write_bytes(ch.leaf_key_pem)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(d / "chain.pem"), str(d / "key.pem"))
    a_in, a_out, b_in, b_out = (ssl.MemoryBIO() for _ in range(4))
    c = ctx.wrap_bio(a_in, a_out, server_hostname="localhost")
    s = sctx.wrap_bio(b_in, b_out, server_side=True)
    done = set()
    for _ in range(10):
        for name, obj in (("c", c), ("s", s)):
            try:
                obj.do_handshake()
                done.add(name)
            except ssl.SSLWantReadError:
                pass
        b_in.write(a_out.read())
        a_in.write(b_out.read())
    assert done == {"c", "s"}
