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
        self._folder_hooks = hooks.FolderHooks(db, settings)
        self._start_hooks = hooks.StartHooks(db, self._folder_hooks)
        self._start_hooks.hook()

    def run(self, arg: int) -> bool:
        """Sweeps every function."""
        self._folder_hooks.sweep()
        return True

    def __del__(self) -> None:
        self._start_hooks.unhook()
        self._folder_hooks.unhook()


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
