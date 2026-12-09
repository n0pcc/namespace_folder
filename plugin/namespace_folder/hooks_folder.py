"""Hooks that keep function folders in sync with function names."""

from __future__ import annotations

from typing import override, Set

import ida_dirtree
from ida_domain import Database
from ida_domain.hooks import DatabaseHooks
import ida_funcs
import ida_settings

from namespace_folder import folders


class FolderHooks(DatabaseHooks):
    """Hooks that place functions as they are renamed, created or deleted."""

    def __init__(
        self, db: Database, settings: ida_settings.PluginSettings
    ) -> None:
        super().__init__()
        self._db = db
        self._settings = settings
        # Created functions that no dirtree link followed yet.
        self._unfiled: Set[int] = set()

    def _options(self) -> folders.Options:
        """Returns the settings as they are now."""
        settings = self._settings
        return folders.Options(
            max_depth=int(settings.get_setting('max_depth')),
            respect_user_folders=settings.get_setting('respect_user_folders'),
        )

    def sweep(self) -> None:
        """Places every function once the analysis is done."""
        # IDA's debug-info loader moves functions into source-file folders
        # when the analysis ends.
        if self._db.auto_analysis.enabled:
            self._db.auto_analysis.wait()
        folders.sweep(self._db, self._options())

    def _place(self, ea: int, name: str, previous_name: str) -> None:
        # Data and label renames, and the old start of a function whose start
        # moved, return before the costly settings read.
        func = self._db.functions.get_at(ea)
        if func is None or func.start_ea != ea:
            return
        if folders.place(self._db, self._options(), ea, name, previous_name):
            folders.refresh()

    @override
    def renamed(
        self, ea: int, new_name: str, local_name: bool, old_name: str
    ) -> None:
        # IDA passes None for an empty name.
        self._place(ea, new_name or '', old_name or '')

    @override
    def func_added(self, pfn: ida_funcs.func_t) -> None:
        # IDA files a new function in the Functions tree after this event.
        self._unfiled.add(pfn.start_ea)

    @override
    def dirtree_link(
        self, tree: ida_dirtree.dirtree_t, path: str, link: bool
    ) -> None:
        filed = {
            ea for ea in self._unfiled if folders.entry_folder(ea) is not None
        }
        self._unfiled -= filed
        for ea in filed:
            name = self._db.names.get_at(ea) or ''
            self._place(ea, name, name)

    @override
    def deleting_func(self, pfn: ida_funcs.func_t) -> None:
        # IDA keeps the entry until the tree is next read. A function created
        # again at once then reuses it without a link, or gets a second one.
        folders.remove_entry(
            self._db, pfn.start_ea, self._db.functions.get_name(pfn)
        )
