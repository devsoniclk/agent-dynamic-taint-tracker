"""Abstract Syntax Tree (AST) precondition validator and command sanitizer."""

from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class ASTPreconditionValidator:
    """Validates structural AST invariants of scripts and command strings prior to execution."""

    DANGEROUS_FUNCTIONS: Set[str] = {
        "eval",
        "exec",
        "compile",
        "__import__",
        "open",
    }

    DANGEROUS_MODULES: Set[str] = {
        "os",
        "subprocess",
        "sys",
        "shutil",
        "pty",
        "socket",
        "urllib",
        "requests",
        # These hand out the modules and builtins above under another name
        "importlib",
        "builtins",
    }

    # Process launching calls, whatever name the os module was reached through
    DANGEROUS_ATTRIBUTE_CALLS: Set[str] = {
        "system",
        "popen",
        "spawn",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
        # asyncio starts processes without importing subprocess
        "create_subprocess_exec",
        "create_subprocess_shell",
    }

    DANGEROUS_SHELL_PATTERNS: List[re.Pattern] = [
        re.compile(r";\s*rm\s+-rf"),
        # Whole words only, so pipes into sha256sum or shuf stay allowed
        re.compile(r"\|\s*sh\b"),
        re.compile(r"\|\s*bash\b"),
        # Command substitution may span lines; matching the opening $( alone also
        # keeps the scan linear on input full of unclosed $( sequences
        re.compile(r"`[^`]*`"),
        re.compile(r"\$\("),
        re.compile(r">\s*/dev/sd[a-z]"),
    ]

    def validate_python_ast(self, code_str: Union[str, bytes]) -> Tuple[bool, List[str]]:
        """Parse and inspect Python code for hazardous AST constructs.

        Bytes are decoded by the parser itself, following any coding declaration.
        """
        issues: List[str] = []
        try:
            tree = ast.parse(code_str)
        except SyntaxError as e:
            return False, [f"SyntaxError in code AST: {e}"]
        except ValueError as e:
            # Python 3.10 raises ValueError, not SyntaxError, for source
            # holding null bytes
            return False, [f"Invalid source code: {e}"]

        for node in ast.walk(tree):
            # Check function calls
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in self.DANGEROUS_FUNCTIONS:
                    issues.append(f"Forbidden builtin call: '{func.id}'")
                elif (
                    isinstance(func, ast.Attribute)
                    and func.attr in self.DANGEROUS_ATTRIBUTE_CALLS
                ):
                    issues.append(f"Forbidden attribute call: '{func.attr}'")

            # Check imports
            # Submodules such as os.path or urllib.request belong to their top level package
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if self._is_dangerous_module(alias.name):
                        issues.append(f"Forbidden module import: '{alias.name}'")

            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and self._is_dangerous_module(node.module):
                    issues.append(f"Forbidden module from-import: '{node.module}'")
                # "from posix import system" makes the call a plain name, which
                # the attribute check above never sees
                for alias in node.names:
                    if alias.name in self.DANGEROUS_ATTRIBUTE_CALLS:
                        issues.append(f"Forbidden process launcher import: '{alias.name}'")

        return len(issues) == 0, issues

    def _is_dangerous_module(self, module: Optional[str]) -> bool:
        """Return True when module or its top level package is on the forbidden list."""
        if not module:
            return False
        return module in self.DANGEROUS_MODULES or module.split(".")[0] in self.DANGEROUS_MODULES

    def validate_shell_command(self, cmd_str: str) -> Tuple[bool, List[str]]:
        """Inspect shell command string for suspicious execution patterns."""
        issues: List[str] = []
        for pattern in self.DANGEROUS_SHELL_PATTERNS:
            if pattern.search(cmd_str):
                issues.append(f"Disallowed shell injection pattern matched: '{pattern.pattern}'")
        return len(issues) == 0, issues
