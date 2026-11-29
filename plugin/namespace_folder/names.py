"""Folder paths derived from qualified C++ function names.

Pure string functions, importable without IDA.
"""

from __future__ import annotations

import re
from typing import List, Optional

# Consumed literally after an `operator` keyword inside template arguments:
# their `<`/`>` are not template brackets and would unbalance angle-depth.
_OPERATOR_SYMBOL_CHARS = frozenset('<>=!+-*/%^&|~,')

# IDA's PDB import spells the unnamed namespace as the first, its demangler as
# the second; without the rewrite one class gets two folders.
_ANONYMOUS_NAMESPACE_ALIAS = '_anonymous_namespace_'
_ANONYMOUS_NAMESPACE = "`anonymous namespace'"

# Stands in for `/` inside a folder name, where `/` separates folders.
_FOLDER_SLASH = '\u2215'

# IDA prints a variable's type before its name. MSVC-ABI exception funclets
# are functions named as `int` variables, as in
# "int `ns::f(void)'::`1'::dtor$2".
_FUNCLET_TYPE = 'int '

# An Itanium local entity's enclosing function, by its length-prefixed name;
# behind the `.` IDA gives a PLT stub, the `_` that Mach-O and i386 COFF
# prepend, and an adjustor thunk's call offsets.
_CALL_OFFSET = r'(?:hn?\d+_|vn?\d+_n?\d+_)'
_ITANIUM_LOCAL = re.compile(
    rf'\.?_?_Z(?:Tc{_CALL_OFFSET}{_CALL_OFFSET}|T{_CALL_OFFSET})?Z+L?(\d+)'
)

# Itanium phrases as IDA's demangler quotes them, then MSVC's; the
# space-bearing MSVC prefix precedes its shorter form because stripping
# returns on the first match.
_THUNK_PREFIXES = (
    "`non-virtual thunk to'",
    "`virtual thunk to'",
    "`covariant return thunk to'",
    '[thunk]: ',
    '[thunk]:',
)


def strip_thunk_prefix(name: str) -> str:
    """`name` without one leading adjustor-thunk phrase."""
    for prefix in _THUNK_PREFIXES:
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name


def split_qualified_name(qualified: str) -> List[str]:
    """Splits a qualified C++ name into its scopes and its own name.

    Only a top-level `::` splits. The walk ends at the argument list, or at a
    top-level `operator` keyword: the rest is the operator's own name, its
    template arguments included.
    """
    components: List[str] = []
    angle_depth = 0
    brace_depth = 0
    buf: List[str] = []
    idx = 0
    length = len(qualified)

    while idx < length:
        ch = qualified[idx]

        if _ends_in_operator(buf) and not (ch.isalnum() or ch == '_'):
            if angle_depth == 0 and brace_depth == 0:
                buf.append(qualified[idx:])
                break
            if ch in _OPERATOR_SYMBOL_CHARS:
                while idx < length and qualified[idx] in _OPERATOR_SYMBOL_CHARS:
                    buf.append(qualified[idx])
                    idx += 1
                continue

        if ch == '<':
            angle_depth += 1
            buf.append(ch)
        elif ch == '>':
            if angle_depth > 0:
                angle_depth -= 1
            buf.append(ch)
        elif ch == '{':
            brace_depth += 1
            buf.append(ch)
        elif ch == '}':
            if brace_depth > 0:
                brace_depth -= 1
            buf.append(ch)
        elif ch == '(' and angle_depth == 0 and brace_depth == 0:
            break
        elif (
            ch == ':'
            and angle_depth == 0
            and brace_depth == 0
            and idx + 1 < length
            and qualified[idx + 1] == ':'
        ):
            components.append(''.join(buf))
            buf = []
            idx += 2
            continue
        else:
            buf.append(ch)

        idx += 1

    components.append(''.join(buf))
    return components


def _ends_in_operator(buf: List[str]) -> bool:
    """Whether `buf` ends in the `operator` keyword."""
    return ''.join(buf[-8:]) == 'operator' and (
        len(buf) == 8 or not (buf[-9].isalnum() or buf[-9] == '_')
    )


def in_unscoped_function(mangled: str) -> bool:
    """Whether Itanium name `mangled` is local to `main` or a C function.

    Their names carry no parameter types; IDA demangles them as if the
    function were a namespace, as in "main::{lambda(int)#1}::operator()(int)".
    """
    match = _ITANIUM_LOCAL.match(mangled)
    return bool(match) and mangled.startswith(
        'E', match.end() + int(match.group(1))
    )


def _closing_quote(name: str) -> int:
    """Where the `'` closing `name`'s leading backtick is, -1 without one."""
    depth = 0
    for idx, ch in enumerate(name):
        depth += {'`': 1, "'": -1}.get(ch, 0)
        if depth == 0:
            return idx
    return -1


def qualify(name: str) -> str:
    """The spelling to fold a demangled or plain function name by."""
    name = strip_thunk_prefix(name)
    if name.startswith(_FUNCLET_TYPE + '`'):
        name = name[len(_FUNCLET_TYPE) :]
    while name.startswith('`') and not name.startswith(_ANONYMOUS_NAMESPACE):
        # MSVC quotes a local entity's enclosing function, once per nesting
        # level, as in "`ns::f(int)'::`1'::<lambda_0>::operator()(int)" or,
        # from a PDB, "`w1::Make'::`1'::dtor$0": the entity folds by that
        # function, whose scope is its own. Other quoted names, such as
        # "`dynamic initializer for 'ns::S ns::C::s''(void)", have no scope.
        end = _closing_quote(name)
        if not name.startswith("'::`", end):
            return ''
        name = name[1:end]
    return '::'.join(
        _ANONYMOUS_NAMESPACE
        if component == _ANONYMOUS_NAMESPACE_ALIAS
        else component
        for component in name.split('::')
    )


def _scope(qualified: str) -> List[str]:
    """The folder names of `qualified`'s enclosing scopes, outermost first."""
    return [
        component.replace('/', _FOLDER_SLASH)
        for component in split_qualified_name(qualified)[:-1]
    ]


def folder_path(qualified: str, max_depth: int) -> Optional[str]:
    """The folder `qualified` belongs in, None without a namespace."""
    chain = _scope(qualified)[:max_depth]
    if not chain:
        return None
    return '/' + '/'.join(chain)


def is_namespace_folder(folder: str, qualified: str) -> bool:
    """Whether `folder` is the path of a leading part of `qualified`'s scope."""
    chain = _scope(qualified)
    parts = folder.strip('/').split('/')
    return folder != '/' and parts == chain[: len(parts)]
