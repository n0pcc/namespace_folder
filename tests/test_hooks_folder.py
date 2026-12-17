"""Tests for `namespace_folder.hooks_folder`: folders follow functions."""

from __future__ import annotations

# Loads idalib, which provides the `ida_*` modules imported below.
import ida_domain  # isort: skip  # noqa: F401

import logging
from typing import Any, Callable, Iterator

import ida_dirtree
from ida_domain import Database
import pytest

from conftest import ITANIUM_BUILDS
from conftest import ITANIUM_DEBUG_BUILD_ONLY
from namespace_folder import folders
from namespace_folder import hooks_folder

PEEK = '_ZNK12_GLOBAL__N_16Hidden4PeekEv'
PEEK_FOLDER = "/`anonymous namespace'/Hidden"
TOP_LEVEL = '_Z8TopLeveli'
WIDGET_VALUE = '_ZNK5outer5inner4deep6Widget5ValueEv'
OTHER_HOLDER_GET = '_ZNK5other6Holder3GetEv'


def _tree() -> ida_dirtree.dirtree_t:
    return ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)


def _entry_count(ea: int, folder: str = '/') -> int:
    """Returns how many entries of the Functions tree list function `ea`."""
    tree = _tree()
    count = 0
    cursor = ida_dirtree.dirtree_iterator_t()
    found = tree.findfirst(cursor, folder.rstrip('/') + '/*')
    while found:
        entry = tree.resolve_cursor(cursor.cursor)
        if entry.isdir:
            count += _entry_count(ea, tree.get_abspath(cursor.cursor))
        elif entry.idx == ea:
            count += 1
        found = tree.findnext(cursor)
    return count


class _Settings:
    """A `PluginSettings` stand-in with a mutable `values` dict.

    `reads` counts the calls to `get_setting`.
    """

    def __init__(
        self, respect_user_folders: bool, collections: str = '{}'
    ) -> None:
        self.values = {
            'max_depth': '2',
            'respect_user_folders': respect_user_folders,
            'collections': collections,
        }
        self.reads = 0

    def get_setting(self, key: str) -> Any:
        self.reads += 1
        return self.values[key]


def _hook(
    db: Database, respect_user_folders: bool, collections: str = '{}'
) -> Iterator[_Settings]:
    settings = _Settings(respect_user_folders, collections)
    folder_hooks = hooks_folder.FolderHooks(db, settings)
    folder_hooks.sweep()
    folder_hooks.hook()
    yield settings
    folder_hooks.unhook()


@pytest.fixture
def hooked(db: Database) -> Iterator[_Settings]:
    """Sweeps the sample and keeps the folder hooks active in the test."""
    yield from _hook(db, respect_user_folders=True)


@pytest.fixture
def hooked_without_respect(db: Database) -> Iterator[_Settings]:
    """Activates the hooks as `hooked` does, without respecting user folders."""
    yield from _hook(db, respect_user_folders=False)


@pytest.fixture
def hooked_with_a_collection(db: Database) -> Iterator[_Settings]:
    """Activates the hooks as `hooked` does, with `top` in collection `Lib`."""
    yield from _hook(
        db, respect_user_folders=True, collections='{"Lib": "top"}'
    )


def _rename(db: Database, name: str, new_name: str) -> int:
    ea = db.functions.get_by_name(name).start_ea
    assert db.names.set_name(ea, new_name)
    return ea


def _into_user_folder(db: Database, name: str) -> None:
    tree = _tree()
    assert tree.mkdir('/mine') == ida_dirtree.DTE_OK
    folder = folders.entry_folder(db.functions.get_by_name(name).start_ea)
    assert (
        tree.rename(f'{folder.rstrip("/")}/{name}', f'/mine/{name}')
        == ida_dirtree.DTE_OK
    )


@pytest.mark.usefixtures('hooked')
def test_rename_moves_and_prunes_the_old_chain(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _rename(db, PEEK, '_ZNK5other6Hidden4PeekEv')
    assert folder_of('_ZNK5other6Hidden4PeekEv') == '/other/Hidden'
    assert not _tree().isdir("/`anonymous namespace'")


@pytest.mark.usefixtures('hooked')
def test_rename_without_a_namespace_returns_to_the_root(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _rename(db, PEEK, 'peek_hidden')
    assert folder_of('peek_hidden') == '/'
    assert not _tree().isdir("/`anonymous namespace'")


@pytest.mark.usefixtures('hooked')
def test_rename_at_the_root_into_a_namespace(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _rename(db, TOP_LEVEL, '_ZN3top8TopLevelEi')
    assert folder_of('_ZN3top8TopLevelEi') == '/top'


@pytest.mark.usefixtures('hooked')
def test_rename_to_a_name_holding_a_slash(db: Database) -> None:
    ea = _rename(db, PEEK, 'Vec::operator/')
    assert folders.entry_folder(ea) == '/Vec'
    assert not _tree().isdir("/`anonymous namespace'")


@pytest.mark.usefixtures('hooked')
def test_start_changes_log_no_warning(
    db: Database, caplog: pytest.LogCaptureFixture
) -> None:
    ea = db.functions.get_by_name(PEEK).start_ea
    start = db.heads.get_next(ea)
    with caplog.at_level(logging.WARNING, logger='namespace_folder'):
        assert db.functions.set_start(db.functions.get_at(ea), start)
        folders.sweep(
            db, folders.Options(2, respect_user_folders=True, collections=())
        )
        assert db.functions.set_start(db.functions.get_at(start), ea)
    assert not caplog.records


@pytest.mark.usefixtures('hooked')
def test_rename_into_and_out_of_a_scope_holding_a_slash(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    holder = _rename(db, PEEK, '_ZNK6HolderIXadL_ZN2opdvENS0_1XES1_EEE3GetEv')
    folder = '/Holder<&(op::operator\u2215(op::X,op::X))>'
    assert folders.entry_folder(holder) == folder
    _rename(
        db, '_ZNK6HolderIXadL_ZN2opdvENS0_1XES1_EEE3GetEv', OTHER_HOLDER_GET
    )
    assert folder_of(OTHER_HOLDER_GET) == '/other/Holder'
    assert not _tree().isdir(folder)


@pytest.mark.usefixtures('hooked')
def test_rename_to_a_plain_qualified_name(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _rename(db, TOP_LEVEL, 'mine::Thing::run')
    assert folder_of('mine::Thing::run') == '/mine/Thing'


@pytest.mark.usefixtures('hooked')
def test_rename_leaves_a_function_in_a_user_folder(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _into_user_folder(db, WIDGET_VALUE)
    _rename(db, WIDGET_VALUE, '_ZNK5other6Widget5ValueEv')
    assert folder_of('_ZNK5other6Widget5ValueEv') == '/mine'


@pytest.mark.usefixtures('hooked_without_respect')
def test_rename_takes_a_function_out_of_a_user_folder_when_told(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _into_user_folder(db, WIDGET_VALUE)
    _rename(db, WIDGET_VALUE, '_ZNK5other6Widget5ValueEv')
    assert folder_of('_ZNK5other6Widget5ValueEv') == '/other/Widget'
    assert _tree().isdir('/mine')


@pytest.mark.usefixtures('hooked')
def test_deleting_the_last_function_prunes_its_folders(db: Database) -> None:
    assert db.functions.remove(db.functions.get_by_name(PEEK).start_ea)
    assert not _tree().isdir("/`anonymous namespace'")


@pytest.mark.usefixtures('hooked')
def test_deleting_the_last_function_of_a_user_folder_keeps_it(
    db: Database,
) -> None:
    _into_user_folder(db, WIDGET_VALUE)
    assert db.functions.remove(db.functions.get_by_name(WIDGET_VALUE).start_ea)
    assert _tree().isdir('/mine')


@ITANIUM_BUILDS
def test_a_function_re_created_at_once_is_listed_once_in_its_folder(
    db: Database, folder_of: Callable[[str], str], hooked: _Settings
) -> None:
    ea = db.functions.get_by_name(PEEK).start_ea
    assert db.functions.remove(ea)
    assert db.functions.create(ea)
    assert folder_of(PEEK) == PEEK_FOLDER
    assert _entry_count(ea) == 1


def test_events_use_the_settings_at_creation(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    settings = _Settings(respect_user_folders=True)
    settings.values['max_depth'] = '9'
    folder_hooks = hooks_folder.FolderHooks(db, settings)
    settings.values['max_depth'] = '1'
    folder_hooks.hook()
    _rename(db, TOP_LEVEL, 'mine::a::b::run')
    folder_hooks.unhook()
    assert folder_of('mine::a::b::run') == '/mine/a/b'


def test_a_sweep_reads_the_settings_again(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    settings = _Settings(respect_user_folders=True)
    folder_hooks = hooks_folder.FolderHooks(db, settings)
    settings.values['max_depth'] = '1'
    folder_hooks.sweep()
    assert folder_of(WIDGET_VALUE) == '/outer'
    folder_hooks.hook()
    _rename(db, TOP_LEVEL, 'mine::a::b::run')
    folder_hooks.unhook()
    assert folder_of('mine::a::b::run') == '/mine'


def test_events_use_the_settings_of_the_last_sweep(
    db: Database, folder_of: Callable[[str], str], hooked: _Settings
) -> None:
    reads = hooked.reads
    hooked.values['max_depth'] = '9'
    _rename(db, TOP_LEVEL, 'mine::a::b::run')
    assert folder_of('mine::a::b::run') == '/mine/a'
    assert hooked.reads == reads


@pytest.mark.usefixtures('hooked_with_a_collection')
def test_rename_into_and_out_of_a_collection(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _rename(db, TOP_LEVEL, '_ZN3top8TopLevelEi')
    assert folder_of('_ZN3top8TopLevelEi') == '/Lib/top'
    _rename(db, '_ZN3top8TopLevelEi', TOP_LEVEL)
    assert folder_of(TOP_LEVEL) == '/'
    assert not _tree().isdir('/Lib')


def test_a_bad_collections_setting_warns_and_collects_nothing(
    db: Database,
    folder_of: Callable[[str], str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = _Settings(
        respect_user_folders=True, collections='{"Lib": "outer"}'
    )
    folder_hooks = hooks_folder.FolderHooks(db, settings)
    folder_hooks.sweep()
    assert folder_of(WIDGET_VALUE) == '/Lib/outer/inner'
    settings.values['collections'] = '{"Lib": "("}'
    with caplog.at_level(logging.WARNING, logger='namespace_folder'):
        folder_hooks.sweep()
    assert 'no collections' in caplog.text
    assert folder_of(WIDGET_VALUE) == '/outer/inner'
    assert not _tree().isdir('/Lib')


def _into_nested_source_folder(folder_of: Callable[[str], str]) -> str:
    """Moves TopLevel alone into a nested spelling of its source folder.

    Returns the nesting's top folder.
    """
    # The loader nests a path prefix that several source files share. Spell
    # TopLevel's source folder that way, as `/usr` holding the rest.
    source = folder_of(TOP_LEVEL)
    first, _, rest = source[1:].partition('\x1d')
    nested = f'/{first}/{rest}'
    tree = _tree()
    assert tree.mkdir(f'/{first}') == ida_dirtree.DTE_OK
    assert tree.mkdir(nested) == ida_dirtree.DTE_OK
    assert (
        tree.rename(f'{source}/{TOP_LEVEL}', f'{nested}/{TOP_LEVEL}')
        == ida_dirtree.DTE_OK
    )
    return f'/{first}'


@ITANIUM_DEBUG_BUILD_ONLY
@pytest.mark.usefixtures('hooked')
def test_rename_out_of_a_nested_source_folder_removes_its_parent(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    top = _into_nested_source_folder(folder_of)
    _rename(db, TOP_LEVEL, '_ZN3top8TopLevelEi')
    assert folder_of('_ZN3top8TopLevelEi') == '/top'
    assert not _tree().isdir(top)


@ITANIUM_DEBUG_BUILD_ONLY
@pytest.mark.usefixtures('hooked')
def test_deleting_the_last_function_of_a_source_folder_removes_it(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    top = _into_nested_source_folder(folder_of)
    assert db.functions.remove(db.functions.get_by_name(TOP_LEVEL).start_ea)
    assert not _tree().isdir(top)
