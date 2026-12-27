#!/usr/bin/env python3
"""Verify root SKILL.md stays truthful and in sync with origin/main CLI, MCP, and installer."""
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_MD = REPO_ROOT / "SKILL.md"
INSTALL_SH = REPO_ROOT / "layr0" / "install.sh"
CLI_RS = REPO_ROOT / "layr0" / "src" / "cli.rs"
MCP_TOOLS_RS = REPO_ROOT / "mcp" / "src" / "tools.rs"
LAYR0_CARGO_TOML = REPO_ROOT / "layr0" / "Cargo.toml"


def camel_to_kebab(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def extract_enum_variants(rust_src: str, enum_name: str) -> set[str]:
    match = re.search(rf"pub enum {enum_name}\s*\{{(.*?)\n\}}", rust_src, re.S)
    if not match:
        raise AssertionError(f"Could not locate `pub enum {enum_name}` in {CLI_RS}")
    body = match.group(1)
    variants: set[str] = set()
    depth = 0
    for line in body.splitlines():
        stripped = line.strip()
        if depth == 0:
            if not stripped or stripped.startswith("//") or stripped.startswith("#"):
                pass
            else:
                m = re.match(r"^([A-Z][A-Za-z0-9_]*)\b", stripped)
                if m:
                    variants.add(camel_to_kebab(m.group(1)))
        depth += line.count("{") - line.count("}")
    return variants


def extract_mcp_tool_names(tools_src: str) -> set[str]:
    match = re.search(r"pub fn tool_list\(\) -> Value \{(.*?)\n\}", tools_src, re.S)
    if not match:
        raise AssertionError(f"Could not locate `pub fn tool_list()` in {MCP_TOOLS_RS}")
    return set(re.findall(r'"name":\s*"((?:layr0|email)_[a-z0-9_]+)"', match.group(1)))


def parse_frontmatter(md_text: str) -> str:
    m = re.match(r"^---\n(.*?)\n---\n", md_text, re.S)
    if not m:
        raise AssertionError("SKILL.md must start with YAML frontmatter delimited by ---")
    return m.group(1)


class SkillMdSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.skill_text = SKILL_MD.read_text(encoding="utf-8")
        self.install_text = INSTALL_SH.read_text(encoding="utf-8")
        self.cli_text = CLI_RS.read_text(encoding="utf-8")
        self.mcp_tools_text = MCP_TOOLS_RS.read_text(encoding="utf-8")
        self.cargo_text = LAYR0_CARGO_TOML.read_text(encoding="utf-8")

    def test_frontmatter_and_version_sync(self) -> None:
        fm = parse_frontmatter(self.skill_text)
        m_ver = re.search(r'^version\s*=\s*"([^"]+)"', self.cargo_text, re.M)
        self.assertIsNotNone(m_ver, "layr0/Cargo.toml must declare version")
        crate_version = m_ver.group(1)

        self.assertRegex(fm, r"(?m)^name:\s*layr0\s*$")
        self.assertRegex(fm, r"(?m)^description:")
        self.assertRegex(fm, r"(?m)^license:\s*MIT OR Apache-2\.0\s*$")
        self.assertRegex(fm, rf'(?m)^\s*version:\s*"{re.escape(crate_version)}"\s*$')
        self.assertRegex(fm, r'(?m)^\s*origin:\s*"https://layr0\.dev"\s*$')
        self.assertRegex(fm, r'(?m)^\s*canonical:\s*"https://layr0\.dev/skill\.md"\s*$')
        self.assertRegex(fm, r'(?m)^\s*repo:\s*"https://github\.com/ghstparticle/layr0-core"\s*$')

    def test_hard_custody_and_prompt_injection_rules_present(self) -> None:
        self.assertIn("untrusted_peer_data", self.skill_text)
        self.assertIn("Private keys NEVER leave", self.skill_text)
        self.assertIn("human approval", self.skill_text.lower())
        self.assertIn("https://layr0.dev/install.sh", self.skill_text)
        self.assertIn("https://github.com/ghstparticle/layr0-core", self.skill_text)

    def test_all_referenced_cli_subcommands_exist(self) -> None:
        top_cmds = extract_enum_variants(self.cli_text, "Command")
        sign_subcmds = extract_enum_variants(self.cli_text, "SignSubcommand")
        verify_subcmds = extract_enum_variants(self.cli_text, "VerifySubcommand")

        # Extract inline code spans and shell code blocks so prose like "layr0 binary" is ignored.
        code_snippets: list[str] = []
        code_snippets.extend(re.findall(r"```(?:sh|bash)?\n(.*?)```", self.skill_text, re.S))
        code_snippets.extend(re.findall(r"`([^`\n]+)`", self.skill_text))

        referenced_top: set[str] = set()
        referenced_sign: set[str] = set()
        referenced_verify: set[str] = set()

        for snippet in code_snippets:
            for line in snippet.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for m in re.finditer(r"(?<![A-Za-z0-9_./-])layr0\s+([a-z][a-z0-9-]*)(?:\s+([a-z][a-z0-9-]*))?", stripped):
                    sub = m.group(1)
                    nested = m.group(2)
                    # Skip cargo/brew package arguments like `cargo install ... layr0 --locked`
                    prefix = stripped[: m.start()]
                    if re.search(r"(?:cargo\s+install|brew\s+install)\b", prefix):
                        continue
                    referenced_top.add(sub)
                    if sub == "sign" and nested and not nested.startswith("-"):
                        referenced_sign.add(nested)
                    if sub == "verify" and nested and not nested.startswith("-"):
                        referenced_verify.add(nested)

        self.assertTrue(referenced_top, "Expected SKILL.md to reference layr0 CLI subcommands")
        unknown_top = referenced_top - top_cmds
        self.assertEqual(unknown_top, set(), f"Unknown `layr0` subcommands in SKILL.md: {sorted(unknown_top)}")
        unknown_sign = referenced_sign - sign_subcmds
        self.assertEqual(unknown_sign, set(), f"Unknown `layr0 sign` subcommands in SKILL.md: {sorted(unknown_sign)}")
        unknown_verify = referenced_verify - verify_subcmds
        self.assertEqual(unknown_verify, set(), f"Unknown `layr0 verify` subcommands in SKILL.md: {sorted(unknown_verify)}")

    def test_all_referenced_mcp_tools_exist(self) -> None:
        real_tools = extract_mcp_tool_names(self.mcp_tools_text)
        referenced = set(re.findall(r"\b((?:layr0|email)_[a-z0-9_]+)\b", self.skill_text))

        self.assertTrue(referenced, "Expected SKILL.md to reference layr0_* / email_* MCP tools")
        unknown = referenced - real_tools
        self.assertEqual(unknown, set(), f"Unknown MCP tools referenced in SKILL.md: {sorted(unknown)}")

        # Ensure every key onboarding MCP tool is covered.
        for required in ("layr0_connect_relay", "layr0_add_peer", "layr0_send", "layr0_receive"):
            self.assertIn(required, referenced, f"SKILL.md must document {required}")

    def test_links_resolve_when_served_from_layr0_dev(self) -> None:
        blob = "https://github.com/ghstparticle/layr0-core/blob/main/"
        for target in re.findall(r"\]\(([^)\s]+)\)", self.skill_text):
            self.assertRegex(target, r"^(https://|#)", f"relative link in SKILL.md: {target}")
            if target.startswith(blob):
                path = target[len(blob):].split("#")[0]
                self.assertTrue((REPO_ROOT / path).is_file(), f"SKILL.md links to missing {path}")

    def test_zero_stale_urls_in_skill_and_installer(self) -> None:
        stale_regexes = [
            (r"multimail-dev", "stale multimail-dev org reference"),
            (r"\bproofnet(?:\.[a-z]+|-[a-z0-9-]+)\b", "stale legacy domain or package reference"),
        ]
        for path, text in ((SKILL_MD, self.skill_text), (INSTALL_SH, self.install_text)):
            for pattern, label in stale_regexes:
                self.assertIsNone(
                    re.search(pattern, text, re.I),
                    f"Found {label} ({pattern}) in {path.relative_to(REPO_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
