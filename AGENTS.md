# Repository Guidelines for Coding Agents

- Keep `.chainguard/scripts/agent_rule_guard.py` dependency-free (Python 3 standard library only) so the Check runs with zero network egress.
- Pin all MCP server packages to exact versions and reference secrets through environment variable placeholders instead of hardcoded keys.
- Run `chainctl checks validate .` and `python3 -m unittest discover -s tests -v` before opening a pull request.
