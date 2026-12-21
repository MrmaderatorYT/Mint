#!/usr/bin/env python3
"""Validate the project OpenCode orchestration wiring in `.opencode`.

Checks that agents, commands, skills and permissions reference each other consistently and that
shell snippets point at existing repository files. It parses only the Markdown frontmatter subset
used by this project, so it stays dependency-free.
"""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
OPENCODE = ROOT / ".opencode"
ACTIONS = {"*", "read", "edit", "glob", "grep", "shell", "subagent", "skill", "webfetch",
           "websearch", "browser"}
EFFECTS = {"allow", "ask", "deny"}
MODES = {"primary", "subagent", "all"}
SHELL_BLOCK = re.compile(r"!`([^`]+)`")


class ConfigError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ConfigError(message)


def strip_jsonc(text):
    text = re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*', lambda m: m.group(1) or "", text)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def frontmatter(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    require(lines and lines[0].strip() == "---", f"{path}: missing frontmatter")
    require("---" in lines[1:], f"{path}: unterminated frontmatter")
    end = lines.index("---", 1)
    fields, current = {}, None
    for raw in lines[1:end]:
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key = re.match(r"^([a-z_]+):\s*(.*)$", line)
        item = re.match(r"^\s+-\s*([a-z_]+):\s*(.*)$", line)
        nested = re.match(r"^\s+([a-z_]+):\s*(.*)$", line)
        if item:
            require(current is not None, f"{path}: list item outside a list field")
            fields[current].append({item.group(1): item.group(2)})
        elif key:
            current = key.group(1)
            fields[current] = [] if not key.group(2) else key.group(2)
        elif nested and isinstance(fields.get(current), list) and fields[current]:
            fields[current][-1][nested.group(1)] = nested.group(2)
        else:
            raise ConfigError(f"{path}: unparsed frontmatter line {line!r}")
    body = "\n".join(lines[end + 1:])
    return fields, body


def permissions(path, fields):
    rules = fields.get("permissions", [])
    require(isinstance(rules, list), f"{path}: permissions must be a list")
    for rule in rules:
        require(set(rule) == {"action", "resource", "effect"}, f"{path}: malformed permission {rule}")
        require(rule["action"] in ACTIONS, f"{path}: unknown action {rule['action']!r}")
        require(rule["effect"] in EFFECTS, f"{path}: unknown effect {rule['effect']!r}")
        require(rule["resource"].strip(), f"{path}: empty permission resource")
    return rules


def shell_scripts(path, body):
    for block in SHELL_BLOCK.findall(body):
        for segment in re.split(r"\s*(?:;|&&|\|\|)\s*", block):
            words = segment.split()
            if not words:
                continue
            if words[0] in {"python3", "python"} and len(words) > 1:
                if words[1] == "-m" and len(words) > 2:
                    module = words[2]
                    if module.startswith("tools."):
                        script = module.replace(".", "/") + ".py"
                    else:
                        continue
                else:
                    script = words[1]
            elif words[0] in {"git", "ls", "cat", "cmake"}:
                continue
            else:
                continue
            require((ROOT / script).is_file(), f"{path}: shell block references missing {script}")


def load_agents(root):
    directory = root / ".opencode/agents"
    agents = {}
    for path in sorted(directory.glob("**/*.md")) if directory.exists() else []:
        fields, body = frontmatter(path)
        agent_id = fields.get("name") or path.relative_to(directory).with_suffix("").as_posix()
        require(agent_id not in agents, f"duplicate agent {agent_id}")
        require(str(fields.get("description", "")).strip(), f"{path}: missing description")
        mode = fields.get("mode", "primary")
        require(mode in MODES, f"{path}: invalid mode {mode!r}")
        steps = fields.get("steps")
        if steps is not None:
            require(str(steps).isdigit() and int(steps) > 0, f"{path}: steps must be a positive integer")
        agents[agent_id] = {
            "path": path, "fields": fields, "mode": mode, "body": body,
            "permissions": permissions(path, fields),
        }
    return agents


def load_commands(root, agents):
    directory = root / ".opencode/commands"
    commands = {}
    for path in sorted(directory.glob("**/*.md")) if directory.exists() else []:
        fields, body = frontmatter(path)
        name = path.relative_to(directory).with_suffix("").as_posix()
        require(name not in commands, f"duplicate command /{name}")
        require(str(fields.get("description", "")).strip(), f"{path}: missing description")
        agent = fields.get("agent")
        if agent is not None:
            require(agent in agents, f"{path}: unknown agent {agent!r}")
        shell_scripts(path, body)
        commands[name] = {"path": path, "agent": agent, "body": body}
    return commands


def load_skills(root):
    directory = root / ".opencode/skills"
    skills = {}
    for path in sorted(directory.glob("**/SKILL.md")) if directory.exists() else []:
        fields, body = frontmatter(path)
        skill_id = path.relative_to(directory).parent.as_posix()
        require(str(fields.get("description", "")).strip(), f"{path}: missing description")
        skills[skill_id] = {"path": path, "body": body}
    return skills


def check_config(root, agents, skills):
    path = root / ".opencode/opencode.jsonc"
    require(path.is_file(), f"missing {path}")
    try:
        config = json.loads(strip_jsonc(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError as error:
        raise ConfigError(f"{path}: invalid JSONC: {error}")
    require(config.get("$schema") == "https://opencode.ai/config.json", f"{path}: unexpected schema")
    default = config.get("default_agent")
    if default is not None:
        require(default in agents, f"{path}: default_agent {default!r} does not exist")
        require(agents[default]["mode"] in {"primary", "all"}, f"{path}: default_agent must be primary-capable")
    global_rules = config.get("permissions", [])
    for rule in global_rules:
        require(rule.get("action") in ACTIONS, f"{path}: unknown global action {rule}")
        require(rule.get("effect") in EFFECTS, f"{path}: unknown global effect {rule}")
    for agent_id, agent in agents.items():
        for cited in re.findall(r"`([a-z]+(?:-[a-z]+)+)`", agent["body"]):
            if cited not in skills:
                continue
            effect = None
            for rule in [*global_rules, *agent["permissions"]]:
                if rule["action"] == "skill" and rule["resource"] in {cited, "*"}:
                    effect = rule["effect"]
            require(effect in {"allow", "ask"}, f"{agent_id}: cites skill {cited} without skill permission")


def check_root(root):
    require(root.is_dir(), f"not a directory: {root}")
    agents = load_agents(root)
    skills = load_skills(root)
    commands = load_commands(root, agents)
    check_config(root, agents, skills)
    for agent_id, agent in agents.items():
        for rule in agent["permissions"]:
            if rule["action"] == "subagent" and rule["effect"] == "allow" and rule["resource"] != "*":
                require(rule["resource"] in agents,
                        f"{agent_id}: allows missing subagent {rule['resource']}")
    require(any(rule["action"] == "subagent" and rule["effect"] == "allow"
                for agent in agents.values() for rule in agent["permissions"]),
            "no agent can dispatch a subagent")
    return len(agents), len(commands), len(skills)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        agents, commands, skills = check_root(args.root.resolve())
    except (ConfigError, OSError, UnicodeError) as error:
        print(f"invalid OpenCode wiring: {error}", file=sys.stderr)
        return 1
    print(f"OpenCode wiring: {agents} agents, {commands} commands, {skills} skills")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
