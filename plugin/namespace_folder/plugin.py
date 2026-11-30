"""The IDA plugin: namespace folders for the open database.

The settings handle is taken here, inside the plugin; the hooks read the
current values through it at every event.
"""

from __future__ import annotations

import ida_idaapi
import ida_settings


class NamespaceFolderPlugmod(ida_idaapi.plugmod_t):
    """The plugin's state for one open database."""

    def __init__(self, settings: ida_settings.PluginSettings) -> None:
        super().__init__()
        # Imported here: under idalib, IDA loads the plugin while ida_domain
        # itself is still being imported.
        from ida_domain import Database

        from namespace_folder import hooks

        db = Database.open()
        self._hooks = hooks.FolderHooks(db, settings)
        # Pending analysis, as on a new database, which opens before its
        # analysis runs, is waited out before one sweep; that includes the
        # debug-info loader's source-file filing. With analysis off, nothing
        # runs it.
        if not db.auto_analysis.is_idle() and db.auto_analysis.enabled:
            db.auto_analysis.wait()
            self._hooks.sweep()
        self._hooks.hook()

    def run(self, arg: int) -> bool:
        """Sweeps every function."""
        self._hooks.sweep()
        return True

    def __del__(self) -> None:
        self._hooks.unhook()


class NamespaceFolderPlugin(ida_idaapi.plugin_t):
    """Places functions in folders named after their C++ scope."""

    flags = ida_idaapi.PLUGIN_MULTI
    comment = 'Places functions in folders named after their C++ scope'
    help = 'Run to place every function in its namespace folder'
    wanted_name = 'Namespace Folder'
    wanted_hotkey = ''

    def init(self) -> NamespaceFolderPlugmod:
        """Starts the plugin for the database being opened."""
        return NamespaceFolderPlugmod(
            ida_settings.get_current_plugin_settings()
        )
