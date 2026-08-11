"""Safety policy for replaying repository-provided compiler arguments.

Compilation databases are data only when their arguments cannot load native
plugins or expand response/config files. Both the AST mapper and optional
Clang Analyzer use this shared guard before invoking Clang.
"""

from __future__ import annotations

from collections.abc import Sequence


class UnsafeCompileArgument(ValueError):
    """Raised when an untrusted compilation profile can execute local code."""


_UNSAFE_EXACT = {
    "-Xclang",
    "-load",
    "-plugin",
    "-add-plugin",
    "-fplugin",
    "-fpass-plugin",
    "-cc1",
    "--config",
}
_UNSAFE_PREFIXES = (
    "-fplugin=",
    "-fpass-plugin=",
    "-load=",
    "-plugin=",
    "-add-plugin=",
    "--config=",
)


def validate_compile_arguments(arguments: Sequence[str]) -> None:
    """Reject arguments that can load code or recursively inject options."""

    for argument in arguments:
        if not isinstance(argument, str):
            raise UnsafeCompileArgument("compiler arguments must be strings")
        if argument.startswith("@"):
            raise UnsafeCompileArgument("compiler response files are not allowed")
        if argument in _UNSAFE_EXACT or argument.startswith(_UNSAFE_PREFIXES):
            raise UnsafeCompileArgument(
                f"unsafe compiler option is not allowed: {argument}"
            )
