"""Load and run user-provided timing tests.

Users create a Python file that follows a simple pattern, and the tool
runs it through the same measurement engine and reporting as the built-in
tests.

Example custom test file (my_test.py):

    # Metadata
    target_name = "My PQC Library v2.1"
    operation_name = "ML-KEM-768 Decaps"
    class_a_name = "Valid ciphertexts"
    class_b_name = "Tampered ciphertexts"

    # Called once before measurement
    def setup():
        from my_library import KeyPair
        return KeyPair.generate()

    # Generate one input for each class
    def make_class_a(ctx):
        _, ct = ctx.public_key.encapsulate()
        return ct

    def make_class_b(ctx):
        _, ct = ctx.public_key.encapsulate()
        return bytes([ct[0] ^ 1]) + ct[1:]

    # The operation to time (called with one input from either class)
    def operation(ctx, inp):
        return ctx.decapsulate(inp)

Run with:
    pqc-bench timing --custom my_test.py
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from pqc_bench.timing.measure import TimingConfig, TimingResult, run_timing_test


def load_custom_test(path: str) -> dict:
    """Load a custom test file and validate it has the required interface."""
    p = Path(path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Custom test file not found: {path}")

    # Load the module
    spec = importlib.util.spec_from_file_location("custom_timing_test", p)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load {path} as a Python module")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Validate required attributes
    required = ["target_name", "operation_name", "class_a_name", "class_b_name",
                "setup", "make_class_a", "make_class_b", "operation"]
    missing = [r for r in required if not hasattr(mod, r)]
    if missing:
        raise ValueError(
            f"Custom test {path} is missing required attributes: {', '.join(missing)}\n"
            f"See 'pqc-bench timing --custom-template' for an example."
        )

    return {
        "module": mod,
        "path": str(p),
    }


def run_custom_test(test: dict, config: TimingConfig | None = None) -> TimingResult:
    """Run a loaded custom test through the measurement engine."""
    mod = test["module"]

    # Run setup
    ctx = mod.setup()

    # Wrap the user's functions to match our interface
    def make_a():
        return mod.make_class_a(ctx)

    def make_b():
        return mod.make_class_b(ctx)

    def op(inp):
        return mod.operation(ctx, inp)

    return run_timing_test(
        target_name=mod.target_name,
        operation_name=mod.operation_name,
        class_a_name=mod.class_a_name,
        class_b_name=mod.class_b_name,
        operation=op,
        make_class_a=make_a,
        make_class_b=make_b,
        config=config,
    )


CUSTOM_TEST_TEMPLATE = '''\
"""Custom timing test for pqc-bench.

Save this file, edit it to test your library, then run:
    pqc-bench timing --custom this_file.py

The tool will:
  1. Call setup() once to initialize your library
  2. Call make_class_a() and make_class_b() to generate inputs
  3. Time operation() thousands of times with inputs from both classes
  4. Report whether the two classes have different timing
"""

# ---- Metadata (shown in the report) ----

target_name = "My Library Name"
operation_name = "ML-KEM-768 Decaps"
class_a_name = "Valid ciphertexts"
class_b_name = "Tampered ciphertexts"


# ---- Test logic ----

def setup():
    """Called once before measurement. Return any state you need."""
    # Example using pyca/cryptography:
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    sk = MLKEM768PrivateKey.generate()
    return {"sk": sk, "pk": sk.public_key()}


def make_class_a(ctx):
    """Generate one class-A input. Called many times before timing starts."""
    _ss, ct = ctx["pk"].encapsulate()
    return ct


def make_class_b(ctx):
    """Generate one class-B input. Called many times before timing starts."""
    _ss, ct = ctx["pk"].encapsulate()
    bad = bytearray(ct)
    bad[0] ^= 0x01
    return bytes(bad)


def operation(ctx, inp):
    """The operation to time. Called once per measurement."""
    try:
        return ctx["sk"].decapsulate(inp)
    except Exception:
        return None
'''
