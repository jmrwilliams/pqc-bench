# Documentation standards

The public repo's documentation is a primary growth driver. It's how potential users decide whether to try the tool, how new contributors decide whether to get involved, and how an acquirer's corp-dev scout evaluates the project. Every doc is marketing, whether we call it that or not.

## The audience (in priority order)

1. **The engineer who just found this repo.** They're evaluating PQC migration tools, or they heard about a timing bug and want to test their library, or their CISO asked them to benchmark PQC TLS costs. They need to go from "what is this?" to running it in under 2 minutes. If they can't, they leave.

2. **The user who already runs it.** They need reference docs: what each option does, what the output means, what the limitations are. These people file issues and write blog posts about the tool. Treat them well.

3. **The potential contributor.** They want to add a test target, fix a bug, or extend the probe. They need to understand the architecture and conventions without reading the entire codebase.

4. **The security researcher.** They want to validate the adversarial tests, extend the attack surface, or cite the tool. They need precise technical detail and honest scoping of what the tool can and can't claim.

## Rules

### Every new feature gets documentation before it ships

If a command, option, or test is added, the following must be updated in the same commit or PR:

- **README.md** — the feature appears with sample output if it's user-facing
- **The relevant guide** (`docs/timing-guide.md`, `docs/tls-guide.md`, `docs/probe-guide.md`) — full explanation of what it does, why it matters, how to read the output, and limitations
- **`--help` text** — the CLI help string is complete and has examples

A feature without documentation is an undiscoverable feature. Undiscoverable features don't build community.

### Write for the engineer, not the cryptographer

- Lead with what the tool does and why someone would care, not how it works internally
- Explain jargon the first time it appears. "HelloRetryRequest" means nothing to most engineers. "The server silently accepted a weaker key exchange instead of asking for the stronger one" does.
- Use concrete examples with real output, not abstract descriptions
- State limitations honestly. "This test, at this sample count, did not detect a leak" is more useful than "PASS."

### README structure

The README is the landing page. Its job is conversion: visitor → user → contributor. Structure:

1. **One-line description** — what this is, in terms of what it does for you
2. **Install** — copy-paste commands, nothing else
3. **What you can do** — each capability with sample output. The reader should see value before they install.
4. **Options and customization** — for users who are already running it
5. **Authorization** — for probe, because security tooling trust matters
6. **Documentation links** — the deep-dive guides
7. **Architecture** — brief, for contributors
8. **License**

Do not put implementation details, design history, or layer numbering in the README. Those go in docs/ or in code comments.

### Sample output is mandatory

Every command shown in the README or a guide must include real sample output — not "example output" written by hand, but actual output from running the command. Hand-written output drifts from reality and erodes trust.

If the output changes (new tests, different numbers), regenerate the samples. This is part of the release checklist.

### Guides follow a consistent structure

Each guide (`docs/{probe,timing,tls}-guide.md`) covers:

1. What the tool does (plain language)
2. Quick start (the one command to run)
3. Each test/configuration explained (what it does, why the failure mode is real, how to read the result)
4. Output formats
5. Command reference
6. Limitations (honest)

### Design decisions are recorded

Every choice with real alternatives goes in `docs/decisions.md` with:
- Context (why this decision came up)
- Alternatives considered
- Decision and reasoning

This is for contributors and future-us, not for end users.

### Tone

- Direct, not academic. "This test catches X" not "This test is designed to evaluate the conformance of implementations with respect to X."
- Confident but honest. State what the tool does. State what it doesn't. Don't hedge everything and don't overclaim anything.
- The tool finds real problems. Let the results speak. No hype, no "revolutionary", no "cutting-edge."
