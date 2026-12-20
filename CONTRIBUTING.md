# Contributing to pqc-bench

Thanks for your interest in contributing.

## Developer Certificate of Origin (DCO)

All contributions must be signed off under the [Developer Certificate of Origin](DCO). This certifies that you have the right to submit the work under the project's open-source license.

To sign off, add a `Signed-off-by` line to your commit message:

```
git commit -s -m "your commit message"
```

This adds a line like:

```
Signed-off-by: Your Name <your.email@example.com>
```

Every commit in a pull request must include this sign-off. If you forget, you can amend:

```
git commit --amend -s
```

## How to contribute

1. Fork the repository
2. Create a branch (`git checkout -b my-change`)
3. Make your changes
4. Run the tests (`uv run pytest`)
5. Commit with sign-off (`git commit -s`)
6. Push and open a pull request

## What to work on

- Bug reports and fixes
- New timing test targets (additional PQC libraries)
- New TLS configurations
- Documentation improvements
- Test coverage

Check [GitHub Issues](https://github.com/jmrwilliams/pqc-bench/issues) for open items.

## Code style

- Python 3.15+
- Type hints on public functions
- Docstrings on modules and public functions
- Tests for new functionality

## Security issues

If you find a security vulnerability, do NOT open a public issue. See [SECURITY.md](SECURITY.md).
