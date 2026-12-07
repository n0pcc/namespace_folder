"""Folder paths derived from qualified C++ function names.

The functions work on strings only and need no IDA.
"""

from __future__ import annotations

import re
from typing import List, Optional

# IDA writes an operator template's `<` straight after the symbol, as in
# `ns::operator<<ns::X>`. So `operator` takes along the longest symbol holding
# `<` or `>` that IDA can follow with the next character.
_TOKEN = re.compile(
    r'::|[<>{}(]|\boperator\b'
    r'(?:(?:<<=|>>=|<=>|->\*|<<|>>|<=|>=|->|<|>)(?=[<>(,]))?'
)

# IDA's PDB import spells the unnamed namespace as the first name, and IDA's
# demangler as the second. Without the rewrite, one class gets two folders.
_ANONYMOUS_NAMESPACE_ALIAS = '_anonymous_namespace_'
_ANONYMOUS_NAMESPACE = "`anonymous namespace'"

# Stands in for `/` inside a folder name, where `/` separates folders.
_FOLDER_SLASH = '\u2215'

# IDA prints a variable's type before its name. MSVC-ABI exception funclets
# are functions named as `int` variables, as in
# "int `ns::f(void)'::`1'::dtor$2".
_FUNCLET_TYPE = 'int '

# Matches the length-prefixed name of an Itanium local entity's enclosing
# function. These optional parts come before the name:
# - the `.` of an IDA PLT stub,
# - the `_` that Mach-O and i386 COFF prepend,
# - an adjustor thunk's call offsets.
_CALL_OFFSET = r'(?:hn?\d+_|vn?\d+_n?\d+_)'
_ITANIUM_LOCAL = re.compile(
    rf'\.?_?_Z(?:Tc{_CALL_OFFSET}{_CALL_OFFSET}|T{_CALL_OFFSET})?Z+(\d+)'
)

# Itanium phrases come first, as IDA's demangler quotes them. A backtick closes
# the transaction-clone phrase. MSVC's prefixes follow. The form with a space
# comes before the shorter form, because the strip returns on the first match.
_DERIVED_PREFIXES = (
    "`non-virtual thunk to'",
    "`virtual thunk to'",
    "`covariant return thunk to'",
    '`transaction-clone for`',
    '[thunk]: ',
    '[thunk]:',
)


def strip_derived_prefix(name: str) -> str:
    """Returns `name` without one leading thunk or transaction-clone phrase."""
    for prefix in _DERIVED_PREFIXES:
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
    start = 0
    angle_depth = 0
    brace_depth = 0
    pos = 0
    while match := _TOKEN.search(qualified, pos):
        token = match.group()
        pos = match.end()
        nested = angle_depth or brace_depth
        if token.startswith('operator'):
            if not nested:
                break
        elif token == '<':
            angle_depth += 1
        elif token == '>':
            angle_depth -= 1
        elif token == '{':
            brace_depth += 1
        elif token == '}':
            brace_depth -= 1
        elif nested:
            continue
        elif token == '(':
            return components + [qualified[start : match.start()]]
        else:
            components.append(qualified[start : match.start()])
            start = pos
    return components + [qualified[start:]]


def in_unscoped_function(mangled: str) -> bool:
    """Returns whether Itanium `mangled` is local to `main` or a C function.

    Such a function's name carries no parameter types. So IDA demangles the
    function as if it were a namespace, as in
    "main::{lambda(int)#1}::operator()(int)".
    """
    match = _ITANIUM_LOCAL.match(mangled)
    return bool(match) and mangled.startswith(
        'E', match.end() + int(match.group(1))
    )


def _closing_quote(name: str) -> int:
    """Returns the index of the `'` closing `name`'s first backtick, or -1."""
    depth = 0
    for idx, ch in enumerate(name):
        depth += {'`': 1, "'": -1}.get(ch, 0)
        if depth == 0:
            return idx
    return -1


def qualify(name: str) -> str:
    """Returns the spelling to fold a demangled or plain function name by."""
    name = strip_derived_prefix(name)
    if name.startswith(_FUNCLET_TYPE + '`'):
        name = name[len(_FUNCLET_TYPE) :]
    while name.startswith('`') and not name.startswith(_ANONYMOUS_NAMESPACE):
        # MSVC quotes a local entity's enclosing function once per nesting
        # level, as in "`ns::f(int)'::`1'::<lambda_0>::operator()(int)". The
        # entity folds by that function's scope. Other quoted names, such as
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
    """Returns the folder names of `qualified`'s scopes, outermost first."""
    return [
        component.replace('/', _FOLDER_SLASH)
        for component in split_qualified_name(qualified)[:-1]
    ]


def folder_path(qualified: str, max_depth: int) -> Optional[str]:
    """Returns the folder `qualified` belongs in.

    Returns None if `qualified` has no namespace.
    """
    chain = _scope(qualified)[:max_depth]
    if not chain:
        return None
    return '/' + '/'.join(chain)


def is_namespace_folder(folder: str, qualified: str) -> bool:
    """Returns whether `folder` spells a leading part of `qualified`'s scope."""
    chain = _scope(qualified)
    parts = folder.strip('/').split('/')
    return parts == chain[: len(parts)]
