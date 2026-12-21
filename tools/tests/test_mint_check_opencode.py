import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "mint_check_opencode.py"
spec = importlib.util.spec_from_file_location("mint_check_opencode", TOOL)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

CONFIG = {"$schema": "https://opencode.ai/config.json", "default_agent": "lead",
          "permissions": [{"action": "skill", "resource": "*", "effect": "allow"}]}


class Wiring(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write(".opencode/opencode.jsonc", json.dumps(CONFIG))
        self.agent("lead", "primary", "Leads work", permissions=[
            {"action": "subagent", "resource": "*", "effect": "deny"},
            {"action": "subagent", "resource": "worker", "effect": "allow"},
        ])
        self.agent("worker", "subagent", "Does one task", permissions=[
            {"action": "edit", "resource": "*", "effect": "allow"},
        ])
        self.skill("roadmap-orchestration", "Protocol")
        self.command("next", "Show next", agent="lead", body="Dispatch it.\n\n!`python3 tools/mint_roadmap.py next`")

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def agent(self, name, mode, description, permissions=(), body="Body."):
        rules = "".join(
            f"\n  - action: {rule['action']}\n    resource: {rule['resource']}\n    effect: {rule['effect']}"
            for rule in permissions)
        text = f"---\ndescription: {description}\nmode: {mode}\npermissions:{rules}\n---\n\n{body}\n"
        return self.write(f".opencode/agents/{name}.md", text)

    def skill(self, name, description):
        return self.write(f".opencode/skills/{name}/SKILL.md", f"---\nname: {name}\ndescription: {description}\n---\n\nBody.\n")

    def command(self, name, description, agent, body="Do it."):
        fields = f"description: {description}\n" + (f"agent: {agent}\n" if agent else "")
        return self.write(f".opencode/commands/{name}.md", f"---\n{fields}---\n\n{body}\n")

    def fails(self, fragment):
        with self.assertRaises(checker.ConfigError) as caught:
            checker.check_root(self.root)
        self.assertIn(fragment, str(caught.exception))

    def test_valid_fixture_passes(self):
        self.assertEqual(checker.check_root(self.root), (2, 1, 1))

    def test_missing_frontmatter_fails(self):
        self.write(".opencode/agents/bare.md", "just text\n")
        self.fails("missing frontmatter")

    def test_invalid_mode_and_effect_fail(self):
        self.agent("odd", "sometimes", "Odd")
        self.fails("invalid mode")
        self.agent("odd", "primary", "Odd", permissions=[
            {"action": "edit", "resource": "*", "effect": "maybe"}])
        self.fails("unknown effect")

    def test_command_with_unknown_agent_fails(self):
        self.command("close", "Close", agent="ghost")
        self.fails("unknown agent")

    def test_command_without_agent_is_allowed(self):
        self.command("free", "Free form", agent=None)
        checker.check_root(self.root)

    def test_missing_shell_script_fails(self):
        self.command("broken", "Broken", agent="lead", body="!`python3 tools/nope.py run`")
        self.fails("missing tools/nope.py")

    def test_stdlib_module_command_is_allowed(self):
        self.command("tests", "Tests", agent="lead", body="!`python3 -m unittest`")
        checker.check_root(self.root)

    def test_missing_repository_module_fails(self):
        self.command("tests", "Tests", agent="lead", body="!`python3 -m tools.gone.test`")
        self.fails("missing tools/gone/test.py")

    def test_invalid_jsonc_fails(self):
        self.write(".opencode/opencode.jsonc", "{ nope")
        self.fails("invalid JSONC")

    def test_default_agent_must_exist_and_be_primary(self):
        self.write(".opencode/opencode.jsonc", json.dumps({**CONFIG, "default_agent": "ghost"}))
        self.fails("does not exist")
        self.write(".opencode/opencode.jsonc", json.dumps({**CONFIG, "default_agent": "worker"}))
        self.fails("primary-capable")

    def test_orchestrator_needs_worker(self):
        (self.root / ".opencode/agents/worker.md").unlink()
        self.fails("allows missing subagent worker")

    def test_skill_citation_needs_permission(self):
        self.write(".opencode/opencode.jsonc", json.dumps(
            {**CONFIG, "permissions": [{"action": "skill", "resource": "*", "effect": "deny"}]}))
        self.agent("lead", "primary", "Lead", body="Load `roadmap-orchestration`.")
        self.fails("without skill permission")
        self.agent("lead", "primary", "Lead", permissions=[
            {"action": "subagent", "resource": "*", "effect": "deny"},
            {"action": "subagent", "resource": "worker", "effect": "allow"},
            {"action": "skill", "resource": "roadmap-orchestration", "effect": "allow"}],
            body="Load `roadmap-orchestration`.")
        checker.check_root(self.root)

    def test_duplicate_agent_name_fails(self):
        self.agent("lead", "primary", "Second lead")
        self.write(".opencode/agents/other.md",
                   "---\nname: lead\ndescription: Duplicate\nmode: primary\n---\n")
        self.fails("duplicate agent")

    def test_real_repository_passes(self):
        agents, commands, skills = checker.check_root(TOOL.parents[1])
        self.assertGreaterEqual(agents, 2)
        self.assertGreaterEqual(commands, 1)
        self.assertGreaterEqual(skills, 1)


if __name__ == "__main__":
    unittest.main()
