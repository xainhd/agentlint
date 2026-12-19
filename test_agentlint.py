import json
import tempfile
import unittest
from pathlib import Path

import agentlint as al


def project(files):
    d = Path(tempfile.mkdtemp())
    for name, content in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return d


def ids(root):
    _, _, findings, *_ = al.scan(root)
    return [f.cid for f in findings]


class MemoryChecks(unittest.TestCase):
    def test_shouting_and_duplicates(self):
        d = project({"CLAUDE.md": "- IMPORTANT: NEVER skip tests\n- Use two spaces for indentation\n- Use two spaces for indentation\n"})
        got = ids(d)
        self.assertIn("L002", got)
        self.assertIn("L004", got)

    def test_dead_path_only_for_real_file_like_tokens(self):
        d = project({"CLAUDE.md": "- see `src/missing.ts`, call `console.log`, run `npm test`, use `Node.js`\n- ok: `real.md`\n", "real.md": "x"})
        _, _, findings, *_ = al.scan(d)
        dead = [f for f in findings if f.cid == "L003"]
        self.assertEqual(len(dead), 1)
        self.assertIn("src/missing.ts", dead[0].message)

    def test_secret_is_masked(self):
        d = project({"CLAUDE.md": "token = sk-" + "a" * 30 + "\n"})
        _, _, findings, *_ = al.scan(d)
        sec = [f for f in findings if f.cid == "L006"]
        self.assertEqual(len(sec), 1)
        self.assertNotIn("a" * 30, sec[0].message)

    def test_code_fences_are_ignored(self):
        d = project({"CLAUDE.md": "```\nNEVER = 1\nWRITE_CLEAN_CODE = True\n```\n"})
        self.assertNotIn("L002", ids(d))


class FixText(unittest.TestCase):
    def test_fix_is_safe_and_idempotent(self):
        src = "IMPORTANT: ALWAYS run tests\n- Write clean code\n- Keep `src/a.ts` small\n- Keep `src/a.ts` small\n"
        once = al.fix_text(src)
        self.assertEqual(once, "Always run tests\n- Keep `src/a.ts` small\n")
        self.assertEqual(al.fix_text(once), once)

    def test_code_blocks_untouched(self):
        src = "```\nNEVER = 1\n```\n"
        self.assertEqual(al.fix_text(src), src)


class SettingsChecks(unittest.TestCase):
    def test_broad_allow_and_missing_env_deny(self):
        d = project({".claude/settings.json": json.dumps({"permissions": {"allow": ["Bash(git push *)", "Bash(*)"]}})})
        got = ids(d)
        self.assertEqual(got.count("S001"), 1)
        self.assertIn("S002", got)
        self.assertIn("S003", got)

    def test_clean_settings(self):
        d = project({".claude/settings.json": json.dumps({"permissions": {"allow": ["Bash(npm run *)"], "deny": ["Read(./.env)"]}})})
        self.assertEqual(ids(d), [])

    def test_invalid_json(self):
        d = project({".claude/settings.json": "{nope"})
        self.assertEqual(ids(d), ["S005"])


class Scoring(unittest.TestCase):
    def test_clean_sample_scores_100_and_messy_scores_low(self):
        d = Path(tempfile.mkdtemp())
        al.build_clean(d / "clean")
        al.build_messy(d / "messy")
        self.assertEqual(al.score_of(al.scan(d / "clean")[2]), 100)
        before = al.score_of(al.scan(d / "messy")[2])
        self.assertLess(before, 50)
        for p in al.find_files(d / "messy")[1]:
            p.write_text(al.fix_text(p.read_text(encoding="utf-8")), encoding="utf-8")
        self.assertGreater(al.score_of(al.scan(d / "messy")[2]), before)


if __name__ == "__main__":
    unittest.main()
