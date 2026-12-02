"""Hooks that keep function folders in step with function names."""

from __future__ import annotations

from typing import Optional, override

from ida_domain import Database
from ida_domain.hooks import DatabaseHooks
from ida_domain.hooks import UIHooks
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

    def _options(self) -> Optional[folders.Options]:
        """Returns the settings as they are now, None while disabled."""
        settings = self._settings
        if not settings.get_setting('enabled'):
            return None
        return folders.Options(
            max_depth=int(settings.get_setting('max_depth')),
            respect_user_folders=settings.get_setting('respect_user_folders'),
        )

    def sweep(self) -> None:
        """Places every function, unless disabled."""
        options = self._options()
        if options:
            folders.sweep(self._db, options)

    def _place(self, ea: int, name: str, previous_name: str) -> None:
        # Data and label renames, and the old start of a function whose start
        # moved, return before the costly settings read.
        func = self._db.functions.get_at(ea)
        if func is None or func.start_ea != ea:
            return
        options = self._options()
        if options and folders.place(
            self._db, options, ea, name, previous_name
        ):
            folders.refresh()

    @override
    def renamed(
        self, ea: int, new_name: str, local_name: bool, old_name: str
    ) -> None:
        self._place(ea, new_name or '', old_name or '')

    @override
    def func_added(self, pfn: ida_funcs.func_t) -> None:
        name = self._db.functions.get_name(pfn)
        self._place(pfn.start_ea, name, name)

    @override
    def deleting_func(self, pfn: ida_funcs.func_t) -> None:
        # The entry outlives `func_deleted`, so its folder empties only if the
        # function leaves it now, as if renamed to no name.
        self._place(pfn.start_ea, '', self._db.functions.get_name(pfn))


class StartHooks(UIHooks):
    """Hooks that sweep a new or pending database and start the folder hooks."""

    def __init__(self, db: Database, folder_hooks: FolderHooks) -> None:
        super().__init__()
        self._db = db
        self._folder_hooks = folder_hooks
        # Read now: a plugin that starts later may wait the analysis out.
        self._pending = not db.auto_analysis.is_idle()

    @override
    def database_inited(
        self, is_new_database: int, idc_script: Optional[str]
    ) -> None:
        # Sent after every plugin has started; the wait also covers the
        # debug-info loader's source-file filing.
        if is_new_database or self._pending:
            if self._db.auto_analysis.enabled:
                self._db.auto_analysis.wait()
            self._folder_hooks.sweep()
        self._folder_hooks.hook()
        self.unhook()
