"""The IDA plugin: namespace folders for the open database."""

from __future__ import annotations

from typing import Callable, Optional, override

import ida_idaapi
import ida_kernwin
import ida_settings
import ida_undo

_MENU = 'Extensions/Namespace Folder/'
_ENABLED_ACTION = 'namespace_folder:enabled'
_SWEEP_ACTION = 'namespace_folder:sweep'
_SETTINGS_ACTION = 'namespace_folder:settings'


class _MenuActionHandler(ida_kernwin.action_handler_t):
    def __init__(
        self,
        run: Callable[[], None],
        checked: Optional[Callable[[], bool]] = None,
    ) -> None:
        super().__init__()
        self._run = run
        self._checked = checked

    @override
    def activate(self, ctx: ida_kernwin.action_ctx_base_t) -> int:
        self._run()
        return 1

    @override
    def update(self, ctx: ida_kernwin.action_ctx_base_t) -> int:
        if self._checked is None:
            return ida_kernwin.AST_ENABLE_ALWAYS
        # IDA reports a bad event when the tick is set during an undo. The tick
        # follows `is_hooked` here. AST_ENABLE makes IDA call update() again.
        ida_kernwin.update_action_checked(ctx.action, self._checked())
        return ida_kernwin.AST_ENABLE


class NamespaceFolderPlugmod(ida_idaapi.plugmod_t):
    """The plugin's state for one open database."""

    def __init__(self, plugin_settings: ida_settings.PluginSettings) -> None:
        super().__init__()
        # Imported here: under idalib, IDA loads the plugin before the import of
        # ida_domain ends.
        from ida_domain import Database

        from namespace_folder import hooks_folder
        from namespace_folder import hooks_lifecycle
        from namespace_folder import settings_database

        db = Database.open()
        folder_hooks = hooks_folder.FolderHooks(db, plugin_settings)
        self._folder_hooks = folder_hooks
        self._start_hooks = hooks_lifecycle.StartHooks(
            db, folder_hooks, plugin_settings
        )
        self._start_hooks.hook()
        self._undo_hooks = hooks_lifecycle.UndoHooks(folder_hooks)
        self._undo_hooks.hook()

        def save_settings(settings: settings_database.Settings) -> None:
            ida_undo.create_undo_point(_SETTINGS_ACTION, 'Save settings')
            settings_database.store(settings)
            folder_hooks.sweep()

        def edit_settings() -> None:
            # Imported here: idalib has no Qt.
            from namespace_folder import settings_editor

            settings_editor.show(
                lambda: settings_database.read(plugin_settings),
                lambda: settings_database.defaults(plugin_settings),
                save_settings,
            )

        for name, label, flags, handler in (
            (
                _ENABLED_ACTION,
                'Enabled for this database',
                ida_kernwin.ADF_CHECKABLE,
                _MenuActionHandler(
                    lambda: hooks_lifecycle.toggle(folder_hooks),
                    lambda: folder_hooks.is_hooked,
                ),
            ),
            (_SWEEP_ACTION, 'Sweep', 0, _MenuActionHandler(folder_hooks.sweep)),
            (
                _SETTINGS_ACTION,
                'Settings for this database',
                # IDA discards the redo history at each new undo point.
                ida_kernwin.ADF_NO_UNDO,
                _MenuActionHandler(edit_settings),
            ),
        ):
            ida_kernwin.register_action(
                ida_kernwin.action_desc_t(
                    name, label, handler, None, None, -1, flags
                )
            )
            ida_kernwin.attach_action_to_menu(
                _MENU, name, ida_kernwin.SETMENU_APP
            )

    @override
    def run(self, arg: int) -> bool:
        return True

    def __del__(self) -> None:
        self._start_hooks.unhook()
        self._undo_hooks.unhook()
        self._folder_hooks.unhook()
        for name in (_ENABLED_ACTION, _SWEEP_ACTION, _SETTINGS_ACTION):
            ida_kernwin.unregister_action(name)


class NamespaceFolderPlugin(ida_idaapi.plugin_t):
    """Plugin that places functions in folders named after their C++ scope."""

    # PLUGIN_HIDE removes the Edit → Plugins entry. The actions are in
    # Extensions → Namespace Folder.
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE
    comment = 'Places functions in folders named after their C++ scope'
    help = 'Enable it for each database in Extensions → Namespace Folder'
    wanted_name = 'Namespace Folder'
    wanted_hotkey = ''

    @override
    def init(self) -> NamespaceFolderPlugmod:
        return NamespaceFolderPlugmod(
            ida_settings.get_current_plugin_settings()
        )
