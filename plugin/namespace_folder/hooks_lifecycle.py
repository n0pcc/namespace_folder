"""Hooks that switch the folder hooks on or off for the open database.

The database stores the folder hooks status. A reopen or an undo applies it.
"""

from __future__ import annotations

from typing import Optional, override

from ida_domain import Database
from ida_domain.hooks import ProcessorHooks
from ida_domain.hooks import UIHooks
import ida_netnode
import ida_settings

from namespace_folder import hooks_folder

_NETNODE_FOLDER_HOOKS_STATUS = '$ namespace_folder.folder_hooks_status'


def _persisted_folder_hooks_status() -> Optional[bool]:
    """Returns the stored folder hooks status, or None if there is none."""
    if not ida_netnode.netnode.exist(_NETNODE_FOLDER_HOOKS_STATUS):
        return None
    return bool(ida_netnode.netnode(_NETNODE_FOLDER_HOOKS_STATUS).altval(0))


def _persist_folder_hooks_status(hooked: bool) -> None:
    if _persisted_folder_hooks_status() != hooked:
        ida_netnode.netnode(_NETNODE_FOLDER_HOOKS_STATUS, 0, True).altset(
            0, int(hooked)
        )


def switch_on(folder_hooks: hooks_folder.FolderHooks, sweep: bool) -> None:
    """Hooks the folder events and stores the on status.

    Sweeps first if `sweep`.
    """
    if sweep:
        folder_hooks.sweep()
    folder_hooks.hook()
    _persist_folder_hooks_status(True)


def toggle(folder_hooks: hooks_folder.FolderHooks) -> None:
    """Switches the folder hooks off, or sweeps and switches them on."""
    if folder_hooks.is_hooked:
        folder_hooks.unhook()
        _persist_folder_hooks_status(False)
    else:
        switch_on(folder_hooks, sweep=True)


class StartHooks(UIHooks):
    """Hooks that start the folder hooks once the database is open.

    Without a stored status, the folder hooks start only if `auto_run` is on.
    """

    def __init__(
        self,
        db: Database,
        folder_hooks: hooks_folder.FolderHooks,
        settings: ida_settings.PluginSettings,
    ) -> None:
        super().__init__()
        self._folder_hooks = folder_hooks
        self._settings = settings
        # Read the analysis state now. A plugin that starts later can wait until
        # the analysis ends.
        self._pending = not db.auto_analysis.is_idle()

    @override
    def database_inited(
        self, is_new_database: int, idc_script: Optional[str]
    ) -> None:
        # IDA sends this event after all plugins start.
        persisted = _persisted_folder_hooks_status()
        if persisted or (
            persisted is None and self._settings.get_setting('auto_run')
        ):
            switch_on(
                self._folder_hooks, sweep=persisted is None or self._pending
            )
        self.unhook()


class UndoHooks(ProcessorHooks):
    """Hooks that make the folder hooks follow an undone or redone status.

    Undo reverts the stored status, but not the hooks.
    """

    def __init__(self, folder_hooks: hooks_folder.FolderHooks) -> None:
        super().__init__()
        self._folder_hooks = folder_hooks

    @override
    def ev_ending_undo(self, action_name: str, is_undo: bool) -> int:
        if _persisted_folder_hooks_status():
            self._folder_hooks.hook()
        else:
            self._folder_hooks.unhook()
        return 0
