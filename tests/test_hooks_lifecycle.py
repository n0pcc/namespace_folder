"""Tests for `namespace_folder.hooks_lifecycle`: the folder hooks status."""

from __future__ import annotations

# Loads idalib, which provides the `ida_*` modules imported below.
import ida_domain  # isort: skip  # noqa: F401

from typing import Any, Callable

import ida_dirtree
from ida_domain import Database
import ida_netnode
import ida_undo
import pytest

from namespace_folder import folders
from namespace_folder import hooks_folder
from namespace_folder import hooks_lifecycle

BOX_GET = '_ZNK5outer3BoxIiE3GetEv'
PEEK = '_ZNK12_GLOBAL__N_16Hidden4PeekEv'
TOP_LEVEL = '_Z8TopLeveli'
_ENABLED_ACTION = 'namespace_folder:enabled'


class _PluginSettings:
    """A `PluginSettings` stand-in with `auto_run` off."""

    def get_setting(self, key: str) -> Any:
        return {
            'auto_run': False,
            'max_depth': '2',
            'respect_user_folders': True,
        }[key]


def _rename(db: Database, name: str, new_name: str) -> None:
    assert db.names.set_name(db.functions.get_by_name(name).start_ea, new_name)


def _park_at_root(db: Database, name: str) -> None:
    tree = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    folder = folders.entry_folder(db.functions.get_by_name(name).start_ea)
    assert tree.rename(f'{folder}/{name}', f'/{name}') == ida_dirtree.DTE_OK


def test_toggle_sweeps_on_and_leaves_the_folders_off(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    folder_hooks = hooks_folder.FolderHooks(db, _PluginSettings())
    assert hooks_lifecycle._persisted_folder_hooks_status() is None
    try:
        hooks_lifecycle.toggle(folder_hooks)
        assert hooks_lifecycle._persisted_folder_hooks_status() is True
        assert folder_of(BOX_GET) == '/outer/Box<int>'
        _rename(db, PEEK, '_ZNK5other6Hidden4PeekEv')
        assert folder_of('_ZNK5other6Hidden4PeekEv') == '/other/Hidden'
        _park_at_root(db, BOX_GET)
        hooks_lifecycle.toggle(folder_hooks)
        assert hooks_lifecycle._persisted_folder_hooks_status() is False
        assert folder_of(BOX_GET) == '/'
        unplaced = folder_of(TOP_LEVEL)
        _rename(db, TOP_LEVEL, '_ZN3top8TopLevelEi')
        assert folder_of('_ZN3top8TopLevelEi') == unplaced
        hooks_lifecycle.toggle(folder_hooks)
        assert hooks_lifecycle._persisted_folder_hooks_status() is True
        assert folder_of('_ZN3top8TopLevelEi') == '/top'
    finally:
        folder_hooks.unhook()


def test_a_reopen_switched_on_hooks_without_persisting_again(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    hooks_lifecycle._persist_folder_hooks_status(True)
    writes = []
    monkeypatch.setattr(
        ida_netnode.netnode, 'altset', lambda *args: writes.append(args)
    )
    plugin_settings = _PluginSettings()
    folder_hooks = hooks_folder.FolderHooks(db, plugin_settings)
    start_hooks = hooks_lifecycle.StartHooks(db, folder_hooks, plugin_settings)
    start_hooks.database_inited(0, None)
    try:
        assert folder_hooks.is_hooked
        assert not writes
    finally:
        folder_hooks.unhook()


def test_undo_and_redo_of_each_switch_follow_the_stored_status(
    db: Database,
    folder_of: Callable[[str], str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder_hooks = hooks_folder.FolderHooks(db, _PluginSettings())
    undo_hooks = hooks_lifecycle.UndoHooks(folder_hooks)
    undo_hooks.hook()

    def toggle() -> None:
        assert ida_undo.create_undo_point(_ENABLED_ACTION, 'Enable')
        hooks_lifecycle.toggle(folder_hooks)

    def undo_or_redo(undo: bool) -> None:
        writes = []
        sweeps = []
        with monkeypatch.context() as patch:
            patch.setattr(
                ida_netnode.netnode, 'altset', lambda *args: writes.append(args)
            )
            patch.setattr(folder_hooks, 'sweep', lambda: sweeps.append(True))
            assert ida_undo.perform_undo() if undo else ida_undo.perform_redo()
        assert not writes
        assert not sweeps

    try:
        toggle()
        undo_or_redo(undo=True)
        assert not folder_hooks.is_hooked
        undo_or_redo(undo=False)
        assert folder_hooks.is_hooked
        toggle()
        toggle()
        undo_or_redo(undo=True)
        assert not folder_hooks.is_hooked
        undo_or_redo(undo=True)
        assert folder_hooks.is_hooked
        _rename(db, TOP_LEVEL, '_ZN3top8TopLevelEi')
        assert folder_of('_ZN3top8TopLevelEi') == '/top'
    finally:
        undo_hooks.unhook()
        folder_hooks.unhook()
