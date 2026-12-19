# agentlint

A zero-dependency linter for the files that configure your coding agent:
`CLAUDE.md`, `AGENTS.md`, and `.claude/settings.json` / `settings.local.json`.

One Python file. Standard library only. Python 3.8+.

```bash
python3 agentlint.py check .          # scan, print findings and a score
python3 agentlint.py fix .            # dry run: show the diff
python3 agentlint.py fix . --apply    # write changes (a .bak copy is kept)
```

Try it on the included samples:

```bash
python3 agentlint.py check examples/messy    # a deliberately bad setup
python3 agentlint.py check examples/clean    # 100/100
```

## What it checks

| ID | Severity | What | Auto-fixed |
|----|----------|------|:---:|
| L001 | low to high | Long instruction file (>150 / >300 / >600 lines, heuristic) | no |
| L002 | low | SHOUTING: `IMPORTANT`, `CRITICAL`, `NEVER`, `ALWAYS`, `MUST`, `DO NOT` in caps | yes |
| L003 | medium | Dead path: a `` `path/to/file.ext` `` that does not exist | no |
| L004 | low | Duplicate lines | yes |
| L005 | info | Filler rules ("write clean code", "follow best practices", ...) | yes |
| L006 | high | Something that looks like a secret in an instruction file | no |
| S001 | high | `Bash` / `Bash(*)` in the allow list | no |
| S002 | medium / low | Broad allow rules on risky commands (`git push *`, `rm *`, `git checkout *`, `curl *`, ...) | no |
| S003 | medium | No deny rule for `.env` files | no |
| S004 | low | Many saved "Yes, don't ask again" rules in `settings.local.json` | no |
| S005 | high | Invalid JSON in a settings file | no |

The score starts at 100 and loses points per finding. Each check has a cap, so one noisy
rule cannot zero the score. `check --min-score 80` exits with code 1 when the score is lower,
which makes it usable in CI. `--json` prints machine-readable output.

## What `fix` does (and does not do)

It only does mechanical, meaning-preserving edits: removes exact duplicate lines, removes
bullet lines that are pure filler, strips `IMPORTANT:`-style labels and lowercases
`NEVER` / `ALWAYS` / `MUST`. Code blocks are never touched. It never edits dead paths,
secrets or settings files, because those need a human decision.

## Why these checks

- Anthropic's Claude Code playbook ("Rethinking Claude Code best practices", Dec 16, 2026)
  recommends keeping `CLAUDE.md` to what the agent cannot see in your code, warns that
  emphatic IMPORTANT/NEVER lines can send newer models off track, and points out that old
  allow rules such as `Bash(git push *)` also match `git push --force`.
- A HackerNoon experiment (Pavel Kuzin, Dec 3, 2026) found that trimming a bloated rules layout
  cut cost by 42% across 8 real bugs. That is one experiment on one codebase, not a law.

## Limits (please read)

- Line-count thresholds and the filler list are heuristics, not official limits.
- Token numbers are estimates (about 4 characters per token), good for comparing before and
  after, not for billing.
- Dead-path detection only looks at inline code in backticks that looks like a file
  (known extension, or a trailing slash).
- A `Read(./.env)` deny rule covers the agent's file tools; commands run through the shell can
  still open files. Use a sandbox for real isolation.
- agentlint reads your files locally and sends nothing anywhere.
- Not affiliated with Anthropic or OpenAI.

## Tests

```bash
python3 -m unittest -v
```

MIT licensed.
