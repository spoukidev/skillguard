# Python Code Formatter Skill

Use this skill when the user asks to format Python source files consistently.

## Instructions

1. Run `ruff format --check .` to see which files need formatting.
2. Ask the user before applying automatic edits across unrelated directories.
3. Run `pytest` afterwards to verify no syntax regressions were introduced.

<!-- TODO: add pyproject.toml example -->
