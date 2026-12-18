"""Function placement in the namespace folders of IDA's function dirtree.

The plugin moves a function out of a folder, and removes the folder once it
is empty, only in two cases:

- The folder's path is a leading part of the function's namespace, as
  `/outer` is for `outer::inner::f`.
- IDA's debug-info loader made the folder for the function's source file.
"""

from __future__ import annotations

import dataclasses
import logging
import posixpath
from typing import List, Optional

import ida_dirtree
from ida_domain import Database
from ida_domain.names import DemangleFlags
import ida_kernwin
import ida_lines
import ida_typeinf

from namespace_folder import names

logger = logging.getLogger(__name__)

# The debug-info loader's folder path spells the source path, with this joining
# path components inside one folder name.
_FOLDED_SEPARATOR = '\x1d'


@dataclasses.dataclass(frozen=True)
class Options:
    """The placement settings of one sweep or event.

    Attributes:
        max_depth: The most scope levels a folder path takes.
        respect_user_folders: Whether a function stays in a folder that
            neither its name nor its debug info derives.
    """

    max_depth: int
    respect_user_folders: bool


def qualified_name(db: Database, name: str) -> str:
    """Returns the qualified spelling of function `name`.

    Returns '' if the name has no qualified spelling.
    """
    if not name or names.in_unscoped_function(name):
        return ''
    # A fixed form: the database's short-name setting is the user's to change.
    demangled = db.names.demangle_name(name, DemangleFlags.SHORT_FORM)
    # IDA's demangler refuses some clone suffixes, as `.lto_priv.0`. The name
    # before the suffix demangles, but a cut at a `.` inside the name does not.
    cut = 0
    while not demangled and (cut := name.find('.', cut + 1)) > 0:
        demangled = db.names.demangle_name(name[:cut], DemangleFlags.SHORT_FORM)
    return names.qualify(_readable(demangled) if demangled else name)


def _scope(db: Database, name: str) -> List[str]:
    return names.scope_of(qualified_name(db, name))


def _readable(demangled: str) -> str:
    """Returns `demangled` as IDA shows it, after its goodname.cfg rules.

    The rules shorten names such as `std::__cxx11::basic_string<char,...>` to
    `std::string`.
    """
    # A type reference to the name is how the rules apply to a string at no
    # address.
    reference = ida_typeinf.tinfo_t()
    reference.create_typedef(ida_typeinf.get_idati(), demangled)
    return reference.get_nice_type_name() or demangled


def entry_folder(ea: int) -> Optional[str]:
    """Returns the folder holding the function at `ea`.

    Returns None if no folder holds the function.
    """
    # The field is `idx`, not `inode`: assigning `inode` leaves `idx` unset.
    entry = ida_dirtree.direntry_t()
    entry.idx = ea
    entry.isdir = False
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    cursor = tree.find_entry(entry)
    if not cursor.valid():
        return None
    return tree.get_abspath(tree.get_parent_cursor(cursor))


def _is_source_folder(folder: str, ea: int) -> bool:
    """Returns whether the debug-info loader filed function `ea` in `folder`."""
    source = ida_lines.get_sourcefile_by_ea(ea)
    if not source:
        return False
    # A leading `//` survives normpath, so the root is rebuilt as one slash.
    path = posixpath.normpath('/' + source.replace('\\', '/').lstrip('/'))
    return path == folder.replace(_FOLDED_SEPARATOR, '/')


def _ensure_folder(tree: ida_dirtree.dirtree_t, path: str) -> bool:
    """Creates each missing folder of `path`. Returns whether all exist."""
    current = ''
    for component in path.strip('/').split('/'):
        current += '/' + component
        if tree.isdir(current):
            continue
        rc = tree.mkdir(current)
        if rc == ida_dirtree.DTE_ALREADY_EXISTS:
            # A function entry already holds the name, e.g. a function
            # renamed `ns` beside functions of namespace `ns`.
            logger.debug('folder %r is taken by a function', current)
            return False
        if rc != ida_dirtree.DTE_OK:
            logger.warning('mkdir %r failed: %s', current, tree.errstr(rc))
            return False
    return True


def _move(
    tree: ida_dirtree.dirtree_t, ea: int, source: str, target: str
) -> int:
    """Moves the entry of `ea` from folder `source` to `target`.

    Returns a dterr_t.
    """
    # By inode: a path cannot name an entry whose name holds a `/`.
    cwd = tree.getcwd()
    tree.chdir(source)
    rc = tree.unlink(ea)
    if rc == ida_dirtree.DTE_OK:
        tree.chdir(target)
        rc = tree.link(ea)
    tree.chdir(cwd)
    return rc


def remove_entry(db: Database, ea: int, name: str) -> None:
    """Removes the entry of function `ea`, named `name`, from its folder.

    Folders left empty go if `name` derives them or the debug-info loader
    made them.
    """
    folder = entry_folder(ea)
    from_source = _is_source_folder(folder, ea)
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    cwd = tree.getcwd()
    tree.chdir(folder)
    tree.unlink(ea)
    tree.chdir(cwd)
    if from_source:
        _prune_source(folder)
    else:
        _prune(folder, _scope(db, name))


def _prune(folder: str, scope: List[str]) -> None:
    """Removes the empty tail of `folder`'s path that `scope` derives."""
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    while names.is_namespace_folder(folder, scope):
        # rmdir refuses a folder that still holds entries.
        if tree.rmdir(folder) != ida_dirtree.DTE_OK:
            return
        folder = folder.rpartition('/')[0] or '/'


def _prune_source(folder: str) -> None:
    """Removes source folder `folder` and its parents while they are empty."""
    # The loader nests a path prefix shared by several files as a parent
    # folder, so every parent spells part of the same source path.
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    while folder != '/' and tree.rmdir(folder) == ida_dirtree.DTE_OK:
        folder = folder.rpartition('/')[0] or '/'


def place(
    db: Database, options: Options, ea: int, name: str, previous_name: str
) -> bool:
    """Moves the function at `ea` to the folder its `name` derives.

    Args:
        db: The database holding the function.
        options: The placement settings.
        ea: The function's start address.
        name: The function's name.
        previous_name: The name the function's current folder derives from:
            the old name after a rename, `name` otherwise.

    Returns:
        Whether the function moved.
    """
    current = entry_folder(ea)
    if current is None:
        return False
    previous_scope = _scope(db, previous_name)
    owned = names.is_namespace_folder(current, previous_scope)
    scope = previous_scope if name == previous_name else _scope(db, name)
    target = names.folder_path(scope, options.max_depth)
    if target is None:
        # Only a folder the old name derived gives a function back to the root.
        if not owned:
            return False
        target = '/'
    if current == target:
        return False
    from_source = (
        current != '/' and not owned and _is_source_folder(current, ea)
    )
    if (
        options.respect_user_folders
        and current != '/'
        and not (owned or from_source)
    ):
        logger.debug('leaving %s in user folder %r', name, current)
        return False

    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    if target != '/' and not _ensure_folder(tree, target):
        return False
    rc = _move(tree, ea, current, target)
    if rc != ida_dirtree.DTE_OK:
        logger.warning(
            'moving %s to %r failed: %s', name, target, tree.errstr(rc)
        )
        return False
    if owned:
        _prune(current, previous_scope)
    elif from_source:
        _prune_source(current)
    return True


def refresh() -> None:
    """Shows dirtree changes in the Functions window without a reopen."""
    ida_kernwin.mark_builtin_widget_by_id(ida_kernwin.BWN_FUNCS)
    ida_kernwin.refresh_choosers()


def sweep(db: Database, options: Options) -> int:
    """Places every function in its namespace folder. Returns how many moved."""
    moved = 0
    for func in db.functions.get_all():
        name = db.functions.get_name(func)
        moved += place(db, options, func.start_ea, name, name)
    refresh()
    logger.info('namespace folders: moved %d functions', moved)
    return moved
