"""The docked editor for the placement settings of the open database."""

from __future__ import annotations

from typing import Any, Callable, Optional, override

from hcli.lib.ida import plugin as hcli_plugin
from hcli.lib.ida.plugin import settings as hcli_settings
from ida_domain.hooks import ProcessorHooks
import ida_kernwin
from PySide6 import QtCore
from PySide6 import QtGui
from PySide6 import QtWidgets

from namespace_folder import settings_database

_TITLE = 'Namespace Folder settings'


def _add_row(
    rows: QtWidgets.QGridLayout,
    descriptor: hcli_plugin.PluginSettingDescriptor,
    editor: QtWidgets.QWidget,
) -> None:
    documentation = QtWidgets.QLabel(descriptor.documentation)
    documentation.setStyleSheet('color: gray; font-size: 10px;')
    documentation.setWordWrap(True)
    row = rows.rowCount()
    rows.addWidget(QtWidgets.QLabel(descriptor.name), row, 0)
    rows.addWidget(editor, row, 1)
    rows.addWidget(documentation, row + 1, 1)


class SettingsEditor(QtWidgets.QWidget):
    """A widget that edits the placement settings of one database."""

    def __init__(
        self,
        load: Callable[[], settings_database.Settings],
        load_defaults: Callable[[], settings_database.Settings],
        save: Callable[[settings_database.Settings], None],
    ) -> None:
        super().__init__()
        self._load = load
        self._save = save
        self._max_depth = QtWidgets.QLineEdit()
        self._respect_user_folders = QtWidgets.QCheckBox()
        self.setFocusProxy(self._max_depth)

        buttons = QtWidgets.QDialogButtonBox()
        roles = QtWidgets.QDialogButtonBox.ButtonRole
        defaults = buttons.addButton('Load defaults', roles.ResetRole)
        defaults.clicked.connect(lambda: self._fill(load_defaults()))
        self._reset_button = buttons.addButton('Reset', roles.ResetRole)
        self._reset_button.clicked.connect(lambda: self._fill(load()))
        self._save_button = buttons.addButton('Save && sweep', roles.AcceptRole)
        self._save_button.clicked.connect(self._save_fields)

        rows = QtWidgets.QGridLayout()
        rows.setColumnStretch(1, 1)
        descriptors = {
            descriptor.key: descriptor
            for descriptor in hcli_settings.list_current_plugin_settings()
        }
        max_depth = descriptors['max_depth']
        pattern = QtCore.QRegularExpression(max_depth.validation_pattern)
        self._max_depth.setValidator(
            QtGui.QRegularExpressionValidator(pattern, self._max_depth)
        )
        _add_row(rows, max_depth, self._max_depth)
        _add_row(
            rows,
            descriptors['respect_user_folders'],
            self._respect_user_folders,
        )
        self._fill(load())
        self._max_depth.textChanged.connect(self._update_buttons)
        self._max_depth.returnPressed.connect(self._save_button.click)
        self._respect_user_folders.toggled.connect(self._update_buttons)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addLayout(rows)
        layout.addWidget(buttons)
        layout.addStretch()

    def follow_undo(self) -> None:
        """Shows the current settings, unless the fields hold unsaved input."""
        if self._reset_button.isEnabled():
            self._update_buttons()
        else:
            self._fill(self._load())

    def _fill(self, settings: settings_database.Settings) -> None:
        self._max_depth.setText(str(settings.max_depth))
        self._respect_user_folders.setChecked(settings.respect_user_folders)
        self._update_buttons()

    def _fields(self) -> Optional[settings_database.Settings]:
        if not self._max_depth.hasAcceptableInput():
            return None
        return settings_database.Settings(
            max_depth=int(self._max_depth.text()),
            respect_user_folders=self._respect_user_folders.isChecked(),
        )

    def _update_buttons(self) -> None:
        fields = self._fields()
        changed = fields != self._load()
        self._reset_button.setEnabled(changed)
        self._save_button.setEnabled(changed and fields is not None)

    def _save_fields(self) -> None:
        self._save(self._fields())
        self._update_buttons()


class _UndoHooks(ProcessorHooks):
    def __init__(self, editor: SettingsEditor) -> None:
        super().__init__()
        self._editor = editor

    @override
    def ev_ending_undo(self, action_name: str, is_undo: bool) -> int:
        self._editor.follow_undo()
        return 0


class _SettingsForm(ida_kernwin.PluginForm):
    def __init__(self, editor: SettingsEditor) -> None:
        super().__init__()
        self._editor = editor

    @override
    def OnCreate(self, form: Any) -> None:
        # Without this reference, PySide6 regards the buttons as deleted.
        self._tab = self.FormToPyQtWidget(form)
        QtWidgets.QVBoxLayout(self._tab).addWidget(self._editor)
        self._tab.setFocusProxy(self._editor)
        self._undo_hooks = _UndoHooks(self._editor)
        self._undo_hooks.hook()

    @override
    def OnClose(self, form: Any) -> None:
        self._undo_hooks.unhook()


def show(
    load: Callable[[], settings_database.Settings],
    load_defaults: Callable[[], settings_database.Settings],
    save: Callable[[settings_database.Settings], None],
) -> None:
    """Opens the editor in a tab, or brings the open editor to the front.

    Args:
        load: A function that returns the current settings.
        load_defaults: A function that returns the defaults.
        save: A function that stores the settings and sweeps the database.
    """
    tab = ida_kernwin.find_widget(_TITLE)
    if tab is not None:
        ida_kernwin.activate_widget(tab, True)
        return
    # IDA owns the form until the tab or the database closes.
    _SettingsForm(SettingsEditor(load, load_defaults, save)).Show(_TITLE)
