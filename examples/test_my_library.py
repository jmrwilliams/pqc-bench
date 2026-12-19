"""Example: test your own PQC library with pqc-bench.

This file shows how to write a custom timing test. Edit it to test your
own library, then run:

    pqc-bench timing --custom examples/test_my_library.py
    pqc-bench timing --custom examples/test_my_library.py --html report.html

You need four things:
  1. Metadata (target_name, operation_name, class names)
  2. setup() — initialize your library, generate keys, etc.
  3. make_class_a() / make_class_b() — generate the two types of input
  4. operation() — the function to time

The tool handles everything else: measurement, statistics, reporting.
"""

# ---- Metadata ----
# These show up in the report so people know what was tested.

target_name = "pyca/cryptography (example)"
operation_name = "ML-KEM-768 Decaps"
class_a_name = "Valid ciphertexts"
class_b_name = "Tampered ciphertexts"


# ---- Test logic ----

def setup():
    """Called once before measurement starts.

    Generate keys, load your library, do whatever setup you need.
    Return anything — it gets passed to the other functions as 'ctx'.
    """
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

    sk = MLKEM768PrivateKey.generate()
    pk = sk.public_key()
    return {"sk": sk, "pk": pk}


def make_class_a(ctx):
    """Generate one 'class A' input (e.g., a valid ciphertext).

    Called many times before timing starts. All inputs are pre-generated
    so input creation doesn't affect the timing measurement.
    """
    _shared_secret, ciphertext = ctx["pk"].encapsulate()
    return ciphertext


def make_class_b(ctx):
    """Generate one 'class B' input (e.g., a tampered ciphertext).

    If the library is constant-time, class A and class B should take
    the same amount of time. If they don't, there's a timing leak.
    """
    _shared_secret, ciphertext = ctx["pk"].encapsulate()
    # Flip one bit — this makes the ciphertext invalid
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    return bytes(tampered)


def operation(ctx, inp):
    """The operation to time. Called once per measurement.

    This is what the tool actually measures. Keep it minimal —
    just the cryptographic operation, nothing else.
    """
    try:
        return ctx["sk"].decapsulate(inp)
    except Exception:
        return None
