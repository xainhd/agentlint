#!/usr/bin/env python3
"""agentlint - zero-dependency linter for agent instruction files and Claude Code permissions.

Scans a project for CLAUDE.md / AGENTS.md and .claude/settings*.json, flags things that
waste startup tokens or weaken your setup, and can safely strip the mechanical bloat.

    python3 agentlint.py check .          # scan, print findings and a score
    python3 agentlint.py fix .            # dry run: show the diff
    python3 agentlint.py fix . --apply    # write changes (keeps a .bak copy)
    python3 agentlint.py demo             # see it work on built-in sample projects

Pure standard library. Python 3.8+. MIT licensed.
"""
import argparse
import difflib
import json
import math
import os
import re
import sys
from pathlib import Path

__version__ = "0.1.0"

MEMORY_NAMES = {"CLAUDE.md", "AGENTS.md", "CLAUDE.local.md"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target"}
MAX_DEPTH = 6

SEVERITY_PENALTY = {"high": 10, "medium": 5, "low": 2, "info": 1}
CHECK_CAP = {"L001": 15, "L002": 12, "L003": 15, "L004": 6, "L005": 6, "L006": 20,
             "S001": 15, "S002": 15, "S003": 8, "S004": 6, "S005": 10}

KNOWN_EXT = {"md", "json", "yml", "yaml", "toml", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go",
             "rs", "rb", "java", "kt", "swift", "c", "h", "cpp", "cs", "php", "sh", "sql", "html",
             "css", "scss", "txt", "env", "lock", "cfg", "ini", "xml"}
NOT_FILES = {"node.js", "next.js", "nuxt.js", "vue.js", "react.js", "express.js", "three.js",
             "d3.js", "nest.js", "p5.js", "chart.js", "socket.io", "asp.net"}

SHOUT_RE = re.compile(r"\b(VERY IMPORTANT|IMPORTANT|CRITICAL|NON-NEGOTIABLE|YOU MUST|MUST NOT|MUST|DO NOT|NEVER|ALWAYS)\b")
LABEL_RE = re.compile(r"\b(?:VERY IMPORTANT|IMPORTANT|CRITICAL)\b\s*[:\-\u2013\u2014]\s*")
FILLER_RES = [re.compile(p, re.I) for p in (
    r"\bwrite (clean|readable|maintainable|high[- ]quality|good) code\b",
    r"\bfollow (the )?(best|good) practices\b",
    r"\buse meaningful (variable |function )?names\b",
    r"\bbe (careful|thorough|concise|helpful)\b",
    r"\bthink step[- ]by[- ]step\b",
    r"\bdouble[- ]check (your|all|everything)\b",
)]
SECRET_RES = [
    ("API key (sk-...)", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("hard-coded credential", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password)\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}")),
]
RISKY_ALLOW = [
    ("git push", "also matches `git push --force`, and a broad allow skips the prompt"),
    ("git reset", "can discard work (`git reset --hard`)"),
    ("git checkout", "can discard uncommitted changes (`git checkout .`)"),
    ("git clean", "deletes untracked files"),
    ("rm", "wildcard allow on a destructive command"),
    ("sudo", "runs commands as root"),
    ("curl", "can send local data to any host"),
    ("wget", "can send local data to any host"),
]


def est_tokens(text):
    """Rough estimate: ~4 characters per token. Good for comparing, not for billing."""
    return int(math.ceil(len(text) / 4.0))


class Finding:
    def __init__(self, cid, severity, path, line, message, tokens=0):
        self.cid, self.severity, self.path, self.line = cid, severity, path, line
        self.message, self.tokens = message, tokens

    def as_dict(self):
        return {"id": self.cid, "severity": self.severity, "file": str(self.path),
                "line": self.line, "message": self.message, "reclaimable_tokens": self.tokens}


# ---------- helpers ----------
def find_files(root):
    root = Path(root).resolve()
    memory, settings = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and depth < MAX_DEPTH]
        for name in filenames:
            if name in MEMORY_NAMES:
                memory.append(Path(dirpath) / name)
    for name in ("settings.json", "settings.local.json"):
        p = root / ".claude" / name
        if p.is_file():
            settings.append(p)
    return root, sorted(memory), settings


def is_root_file(root, path):
    rel = path.relative_to(root)
    return len(rel.parts) == 1 or (len(rel.parts) == 2 and rel.parts[0] == ".claude")


def iter_lines(text):
    """Yield (lineno, line, in_fence). Fence marker lines themselves count as in_fence."""
    fence = False
    for i, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            fence = not fence
            yield i, line, True
            continue
        yield i, line, fence


def normalize(line):
    return re.sub(r"^[\s>*\-+\d.)]+", "", line).strip().lower()


def is_filler(line):
    return len(line.strip()) < 120 and any(r.search(line) for r in FILLER_RES)


def check_dead_paths(root, path, line, findings, lineno):
    for tok in re.findall(r"`([^`\n]+)`", line):
        t = tok.strip()
        if (" " in t or t.startswith(("http", "~", "$", "-", "/", "@")) or "://" in t
                or any(c in t for c in "*?[]{}<>|=,;()")):
            continue
        t = re.sub(r"#[\w\-]+$", "", t)
        t = re.sub(r":\d+(?::\d+)?$", "", t)
        if t.lower() in NOT_FILES:
            continue
        ext = t.rsplit(".", 1)[-1].lower() if "." in t.rsplit("/", 1)[-1] else ""
        looks_like_path = ("/" in t and (t.endswith("/") or ext in KNOWN_EXT)) or ext in KNOWN_EXT
        if not looks_like_path:
            continue
        clean = t[2:] if t.startswith("./") else t
        if (path.parent / clean).exists() or (root / clean).exists():
            continue
        findings.append(Finding("L003", "medium", path, lineno,
                                "dead path `%s` does not exist, so the agent goes looking for it" % tok,
                                est_tokens(line)))


# ---------- checks ----------
def lint_memory(root, path):
    findings = []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    n = len(lines)
    if n > 600:
        sev = "high"
    elif n > 300:
        sev = "medium"
    elif n > 150:
        sev = "low"
    else:
        sev = None
    if sev:
        findings.append(Finding("L001", sev, path, 0,
                                "%d lines (~%d tokens). Long rule files are costly to carry; keep only what the "
                                "agent cannot see in your code (heuristic thresholds)" % (n, est_tokens(text))))
    seen = {}
    for lineno, line, in_fence in iter_lines(text):
        if not line.strip():
            continue
        for label, rx in SECRET_RES:
            m = rx.search(line)
            if m:
                shown = m.group(0)[:6] + "..."
                findings.append(Finding("L006", "high", path, lineno,
                                        "possible %s (%s) in an instruction file; these are sent to the model" % (label, shown)))
                break
        if in_fence:
            continue
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("|"):
            continue
        words = sorted(set(SHOUT_RE.findall(line)))
        letters = [c for c in line if c.isalpha()]
        all_caps = len(letters) >= 15 and sum(c.isupper() for c in letters) / len(letters) > 0.8
        if words or all_caps:
            what = ", ".join(words) if words else "ALL CAPS line"
            findings.append(Finding("L002", "low", path, lineno,
                                    "shouting (%s). Plain wording works better on newer models" % what))
        if is_filler(line):
            findings.append(Finding("L005", "info", path, lineno,
                                    "filler rule the model already follows: \"%s\"" % stripped[:60], est_tokens(line)))
        key = normalize(line)
        if len(key) >= 12:
            if key in seen:
                findings.append(Finding("L004", "low", path, lineno,
                                        "duplicate of line %d" % seen[key], est_tokens(line)))
            else:
                seen[key] = lineno
        check_dead_paths(root, path, line, findings, lineno)
    return findings


def lint_settings(path):
    findings = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [Finding("S005", "high", path, 0, "invalid JSON: %s" % exc)]
    perms = data.get("permissions", {}) if isinstance(data, dict) else {}
    allow = [r for r in perms.get("allow", []) if isinstance(r, str)] if isinstance(perms, dict) else []
    deny = [r for r in perms.get("deny", []) if isinstance(r, str)] if isinstance(perms, dict) else []
    for rule in allow:
        if rule in ("Bash", "Bash(*)"):
            findings.append(Finding("S001", "high", path, 0,
                                    "allow rule `%s` lets every shell command run without a prompt" % rule))
            continue
        m = re.match(r"^Bash\((.+)\)$", rule)
        if not m:
            continue
        body = m.group(1).strip()
        for prefix, why in RISKY_ALLOW:
            if (body == prefix or body.startswith(prefix + " ")) and "*" in body:
                sev = "medium" if prefix.startswith("git") or prefix in ("rm", "sudo") else "low"
                findings.append(Finding("S002", sev, path, 0, "allow rule `%s`: %s" % (rule, why)))
                break
    if path.name == "settings.json" and not any(".env" in r for r in deny):
        findings.append(Finding("S003", "medium", path, 0,
                                "no deny rule for .env files, e.g. \"Read(./.env)\". Read denies cover the file "
                                "tools; commands run through Bash can still open files, so pair with a sandbox"))
    if path.name == "settings.local.json" and len(allow) > 15:
        findings.append(Finding("S004", "low", path, 0,
                                "%d saved allow rules (from \"Yes, don't ask again\"). Review and delete old ones" % len(allow)))
    return findings


def score_of(findings):
    totals = {}
    for f in findings:
        totals[f.cid] = totals.get(f.cid, 0) + SEVERITY_PENALTY[f.severity]
    penalty = sum(min(v, CHECK_CAP.get(k, 20)) for k, v in totals.items())
    return max(0, 100 - penalty)


def scan(root_arg):
    root, memory, settings = find_files(root_arg)
    results, all_findings = [], []
    root_tokens = 0
    for p in memory:
        f = lint_memory(root, p)
        text = p.read_text(encoding="utf-8", errors="replace")
        rootfile = is_root_file(root, p)
        if rootfile:
            root_tokens += est_tokens(text)
        results.append((p, f, {"lines": len(text.splitlines()), "tokens": est_tokens(text), "root": rootfile}))
        all_findings += f
    for p in settings:
        f = lint_settings(p)
        results.append((p, f, None))
        all_findings += f
    auto, manual = {}, {}
    for f in all_findings:
        if f.path.suffix != ".md" or not f.line or not is_root_file(root, f.path):
            continue
        if f.cid in ("L004", "L005"):
            auto[(f.path, f.line)] = f.tokens
        elif f.cid == "L003":
            manual[(f.path, f.line)] = f.tokens
    manual = {k: v for k, v in manual.items() if k not in auto}
    return root, results, all_findings, root_tokens, sum(auto.values()), sum(manual.values())


# ---------- output ----------
class Style:
    def __init__(self, on):
        self.on = on
    def c(self, code, s):
        return "\033[%sm%s\033[0m" % (code, s) if self.on else s
    def sev(self, sev):
        col = {"high": "31;1", "medium": "33", "low": "36", "info": "90"}[sev]
        return self.c(col, "%-6s" % sev)


def cmd_check(args):
    root, results, findings, root_tokens, auto_tokens, manual_tokens = scan(args.path)
    score = score_of(findings)
    if args.json:
        print(json.dumps({"version": __version__, "root": str(root), "score": score,
                          "root_file_tokens": root_tokens, "auto_fixable_tokens": auto_tokens,
                          "needs_review_tokens": manual_tokens,
                          "findings": [f.as_dict() for f in findings]}, indent=2))
        return 0 if score >= args.min_score else 1
    st = Style(sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
    print(st.c("1", "agentlint %s" % __version__) + "  " + st.c("90", str(root)))
    if not results:
        print("\nNo CLAUDE.md, AGENTS.md or .claude/settings*.json found.")
        return 0
    for path, flist, meta in results:
        rel = path.relative_to(root)
        extra = ""
        if meta:
            extra = st.c("90", "  (%d lines, ~%d tokens%s)" % (meta["lines"], meta["tokens"],
                                                           "" if meta["root"] else ", nested"))
        print("\n" + st.c("1", str(rel)) + extra)
        if not flist:
            print("  " + st.c("32", "clean"))
        rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
        by_id = {}
        for f in flist:
            by_id.setdefault(f.cid, []).append(f)
        groups = sorted(by_id.values(), key=lambda g: (min(rank[x.severity] for x in g), g[0].cid))
        for g in groups:
            g = sorted(g, key=lambda x: x.line)
            shown = g if args.all else g[:args.per_check]
            for f in shown:
                where = ("line %-4d" % f.line) if f.line else "         "
                print("  %s %s %s  %s" % (st.c("90", f.cid), st.sev(f.severity), st.c("90", where), f.message))
            if len(g) > len(shown):
                print(st.c("90", "  %s        +%d more %s findings (use --all)" % (g[0].cid, len(g) - len(shown), g[0].cid)))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_PENALTY}
    apct = (100.0 * auto_tokens / root_tokens) if root_tokens else 0.0
    print("\n" + "-" * 60)
    colour = "32" if score >= 80 else ("33" if score >= 50 else "31")
    print("score             " + st.c(colour + ";1", "%d/100" % score))
    print("root file tokens  ~%d" % root_tokens)
    print("auto-fixable      ~%d tokens (%.1f%%): `fix` removes duplicates and filler" % (auto_tokens, apct))
    print("needs your review ~%d tokens in lines pointing at paths that do not exist" % manual_tokens)
    print("findings          high %d | medium %d | low %d | info %d" %
          (counts["high"], counts["medium"], counts["low"], counts["info"]))
    print(st.c("90", "token numbers are estimates (~4 chars per token)"))
    return 0 if score >= args.min_score else 1


def fix_text(text):
    """Mechanical, meaning-preserving cleanup. Returns new text."""
    out, seen = [], set()
    for lineno, line, in_fence in iter_lines(text):
        if in_fence or not line.strip() or line.strip().startswith(("#", "|")):
            out.append(line)
            continue
        key = normalize(line)
        if len(key) >= 12 and key in seen:
            continue
        if is_filler(line) and re.match(r"^\s*(?:[-*+]|\d+[.)])\s", line):
            continue
        if len(key) >= 12:
            seen.add(key)
        prefix = re.match(r"^(\s*(?:[-*+]|\d+[.)])?\s*(?:>\s*)?)", line).group(0)
        body = line[len(prefix):]
        orig_first_upper = body[:1].isupper()
        body = LABEL_RE.sub("", body)
        body = SHOUT_RE.sub(lambda m: m.group(0).lower(), body)
        if orig_first_upper and body[:1].islower():
            body = body[:1].upper() + body[1:]
        out.append(prefix + body)
    new = "\n".join(out)
    return new + "\n" if text.endswith("\n") else new


def cmd_fix(args):
    root, memory, _ = find_files(args.path)
    changed = 0
    saved = 0
    for p in memory:
        old = p.read_text(encoding="utf-8", errors="replace")
        new = fix_text(old)
        if new == old:
            continue
        changed += 1
        saved += est_tokens(old) - est_tokens(new)
        rel = str(p.relative_to(root))
        diff = difflib.unified_diff(old.splitlines(), new.splitlines(), "a/" + rel, "b/" + rel, lineterm="")
        if not getattr(args, "quiet", False):
            print("\n".join(diff))
        if args.apply:
            bak = p.with_name(p.name + ".bak")
            if not bak.exists():
                bak.write_text(old, encoding="utf-8")
            p.write_text(new, encoding="utf-8")
    if not changed:
        print("Nothing to fix automatically.")
        return 0
    print("\n%d file(s), ~%d tokens saved (estimate)." % (changed, saved))
    if args.apply:
        print("Written. Originals kept as *.bak")
    else:
        print("Dry run. Re-run with --apply to write (a .bak copy is kept).")
    print("Dead paths, secrets and settings issues are never auto-fixed; review them by hand.")
    return 0


# ---------- built-in demo projects (no example folders needed) ----------
SAMPLE_HEAD = """# Project rules

IMPORTANT: ALWAYS read this whole file before touching any code.
CRITICAL: NEVER commit directly to main.

## General
- Write clean code
- Follow best practices
- Use meaningful variable names
- Be careful and thorough
- Think step by step before answering
- Double-check your work before you reply
- NEVER delete files without asking first
- Write clean code
- The entry point is `src/app.ts` and the config lives in `package.json`
- Older auth lives in `src/legacy/auth.js`, read it before editing login
- Architecture notes are in `docs/ARCHITECTURE.md`
- Deploy with `scripts/deploy_v2.sh` and never skip the checklist
- YOU MUST run the tests with `npm test` before saying you are done
- API access uses the staging token: token = {FAKEKEY} (demo value, not real)
- ALWAYS use two spaces for indentation
- ALWAYS use two spaces for indentation
- Use Node.js 20 and keep `console.log` out of production code
"""
SAMPLE_MODULES = ["billing", "auth", "search", "notifications", "reports", "exports", "profiles", "teams",
                  "webhooks", "audit", "onboarding", "settings", "invoices", "imports", "analytics", "admin"]


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def build_messy(root):
    """Write a deliberately bad sample project (fake key, dead paths, shouting, risky permissions)."""
    root = Path(root)
    head = SAMPLE_HEAD.replace("{FAKEKEY}", "sk-" + "FAKE" * 6 + "1234")
    body = []
    for i, m in enumerate(SAMPLE_MODULES):
        body.append("\n## %s module" % m.capitalize())
        if i < 3:
            body.append("- Handlers for %s live in `src/%s/handlers.ts`" % (m, m))
        if i < 2:
            body.append("- IMPORTANT: %s changes need a migration note in `docs/%s.md`" % (m.capitalize(), m))
        elif i % 3 == 0:
            body.append("- IMPORTANT: %s changes need a migration note in the PR description" % m.capitalize())
        body.append("- Keep %s functions under 40 lines and name them after what they return" % m)
        body.append("- Errors in %s are wrapped with the shared AppError class" % m)
        if i % 2 == 0:
            body.append("- NEVER call the %s service directly from a controller" % m)
        body.append("- Cache %s reads for 60 seconds unless the ticket says otherwise" % m)
        if i % 4 == 0:
            body.append("- Write clean code")
        body.append("- Each %s endpoint returns the same envelope: data, error, meta" % m)
        body.append("- Log %s failures with the request id and the user id" % m)
        body.append("- Add a test for every new %s branch" % m)
    _write(root / "CLAUDE.md", head + "\n".join(body) + "\n")
    _write(root / "package.json", '{ "name": "messy-demo", "version": "1.0.0" }\n')
    _write(root / "src" / "app.ts", 'export const start = () => console.log("app started");\n')
    _write(root / ".claude" / "settings.json", json.dumps(
        {"permissions": {"allow": ["Bash(npm run *)", "Bash(git push *)", "Bash(rm *)"],
                         "deny": ["Bash(git push --force *)"]}}, indent=2))
    local = ["Bash(npm test)", "Bash(npm run build)", "Bash(git status)", "Bash(git diff *)", "Bash(git checkout *)",
             "Bash(curl *)", "Bash(ls *)", "Bash(cat *)", "Bash(node scripts/a.js)", "Bash(node scripts/b.js)",
             "Bash(npm install *)", "Bash(python3 *)", "Bash(mkdir *)", "Bash(touch *)", "Bash(mv *)",
             "Bash(cp *)", "Bash(find *)", "Bash(grep *)"]
    _write(root / ".claude" / "settings.local.json", json.dumps({"permissions": {"allow": local}}, indent=2))


def build_clean(root):
    """Write a small, healthy sample project that scores 100."""
    root = Path(root)
    _write(root / "CLAUDE.md", "# Project rules\n\n"
           "- Entry point is `src/app.ts`; scripts are in `package.json`.\n"
           "- Run `npm test` before you say a task is done.\n"
           "- Never commit directly to main; open a PR.\n"
           "- Errors are wrapped with the shared AppError class.\n"
           "- The billing service depends on a legacy batch job that is not in this repo: "
           "ask before changing invoice rounding.\n")
    _write(root / "package.json", '{ "name": "clean-demo", "version": "1.0.0" }\n')
    _write(root / "src" / "app.ts", 'export const start = () => "ok";\n')
    _write(root / ".claude" / "settings.json", json.dumps(
        {"permissions": {"allow": ["Bash(npm run *)", "Bash(git status)", "Bash(git diff *)"],
                         "deny": ["Read(./.env)", "Bash(git push --force *)"]}}, indent=2))


def cmd_demo(args):
    import tempfile
    base = Path(tempfile.mkdtemp(prefix="agentlint-demo-"))
    messy, clean = base / "messy", base / "clean"
    build_messy(messy)
    build_clean(clean)
    print("Demo projects written to %s (your own files are not touched)\n" % base)
    print(">>> agentlint check  (deliberately messy sample)\n")
    cmd_check(argparse.Namespace(path=str(messy), json=False, min_score=0, all=False, per_check=4))
    before = score_of(scan(str(messy))[2])
    print("\n>>> agentlint fix --apply\n")
    cmd_fix(argparse.Namespace(path=str(messy), apply=True, quiet=True))
    after = score_of(scan(str(messy))[2])
    print("\nscore: %d/100 -> %d/100 after one fix pass" % (before, after))
    print("what is left (dead paths, the key, permissions) needs a human decision")
    healthy = score_of(scan(str(clean))[2])
    print("a healthy sample project scores %d/100" % healthy)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agentlint", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version="agentlint " + __version__)
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check", help="scan a project and print findings")
    c.add_argument("path", nargs="?", default=".")
    c.add_argument("--json", action="store_true")
    c.add_argument("--min-score", type=int, default=0, help="exit 1 if the score is lower")
    c.add_argument("--all", action="store_true", help="show every finding (default: 4 per check)")
    c.add_argument("--per-check", type=int, default=4, help=argparse.SUPPRESS)
    f = sub.add_parser("fix", help="strip duplicates, filler rules and shouting")
    f.add_argument("path", nargs="?", default=".")
    f.add_argument("--apply", action="store_true", help="write changes (default is a dry run)")
    sub.add_parser("demo", help="run the built-in messy and clean sample projects")
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        return cmd_demo(args)
    if args.cmd == "fix":
        return cmd_fix(args)
    if args.cmd is None:
        args = ap.parse_args(["check"] + (argv or []))
    return cmd_check(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:  # noqa: BLE001
            pass
        sys.exit(0)
