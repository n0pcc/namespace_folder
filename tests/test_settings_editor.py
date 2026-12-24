"""Tests for `namespace_folder.settings_editor`, on Qt's offscreen platform."""

from __future__ import annotations

# Loads idalib, which provides the `ida_*` modules imported below.
import ida_domain  # isort: skip  # noqa: F401

from typing import Iterator, List

from hcli.lib.ida.plugin import install
from hcli.lib.ida.plugin import settings as hcli_settings
from PySide6 import QtCore
from PySide6 import QtTest
from PySide6 import QtWidgets
import pytest

from conftest import PLUGIN_ROOT
from namespace_folder import settings_database
from namespace_folder import settings_editor


@pytest.fixture(scope='module')
def app() -> Iterator[QtWidgets.QApplication]:
    """Yields the Qt application of this module's tests."""
    yield QtWidgets.QApplication(['test', '-platform', 'offscreen'])


@pytest.fixture
def stored() -> List[settings_database.Settings]:
    """Returns a list whose last item holds the current settings."""
    return [settings_database.Settings(2, respect_user_folders=True)]


@pytest.fixture
def editor(
    app: QtWidgets.QApplication,
    stored: List[settings_database.Settings],
    monkeypatch: pytest.MonkeyPatch,
) -> settings_editor.SettingsEditor:
    """Returns an editor with a current depth of 2 and a default depth of 3."""
    # hcli finds the current plugin only for code in `$IDAUSR/plugins`.
    metadata = install.get_metadata_from_plugin_directory(PLUGIN_ROOT)
    monkeypatch.setattr(
        hcli_settings,
        'list_current_plugin_settings',
        lambda: metadata.plugin.settings,
    )
    return settings_editor.SettingsEditor(
        lambda: stored[-1],
        lambda: settings_database.Settings(3, respect_user_folders=False),
        stored.append,
    )


def _depth(editor: settings_editor.SettingsEditor) -> QtWidgets.QLineEdit:
    return editor.findChild(QtWidgets.QLineEdit)


def _type_depth(editor: settings_editor.SettingsEditor, depth: str) -> None:
    _depth(editor).clear()
    QtTest.QTest.keyClicks(_depth(editor), depth)


def _press_enter(editor: settings_editor.SettingsEditor) -> None:
    QtTest.QTest.keyClick(_depth(editor), QtCore.Qt.Key.Key_Return)


def _button(
    editor: settings_editor.SettingsEditor, text: str
) -> QtWidgets.QPushButton:
    return next(
        button
        for button in editor.findChildren(QtWidgets.QPushButton)
        if button.text() == text
    )


def test_enter_saves_the_typed_depth_once(
    editor: settings_editor.SettingsEditor,
    stored: List[settings_database.Settings],
) -> None:
    _type_depth(editor, '1')
    _press_enter(editor)
    _press_enter(editor)
    assert stored[1:] == [
        settings_database.Settings(1, respect_user_folders=True)
    ]
    assert not _button(editor, 'Save && sweep').isEnabled()


@pytest.mark.parametrize('depth', ['', '0', '2'])
def test_an_invalid_or_unchanged_depth_cannot_be_saved(
    editor: settings_editor.SettingsEditor,
    stored: List[settings_database.Settings],
    depth: str,
) -> None:
    _type_depth(editor, depth)
    assert not _button(editor, 'Save && sweep').isEnabled()
    _press_enter(editor)
    assert not stored[1:]


def test_the_checkbox_alone_can_be_saved(
    editor: settings_editor.SettingsEditor,
    stored: List[settings_database.Settings],
) -> None:
    editor.findChild(QtWidgets.QCheckBox).click()
    _button(editor, 'Save && sweep').click()
    assert stored[1:] == [
        settings_database.Settings(2, respect_user_folders=False)
    ]


def test_load_defaults_only_fills_the_fields(
    editor: settings_editor.SettingsEditor,
    stored: List[settings_database.Settings],
) -> None:
    _button(editor, 'Load defaults').click()
    assert not stored[1:]
    _button(editor, 'Save && sweep').click()
    assert stored[1:] == [
        settings_database.Settings(3, respect_user_folders=False)
    ]


def test_reset_loads_the_current_settings(
    editor: settings_editor.SettingsEditor,
) -> None:
    assert not _button(editor, 'Reset').isEnabled()
    _type_depth(editor, '')
    _button(editor, 'Reset').click()
    assert _depth(editor).text() == '2'
    assert not _button(editor, 'Reset').isEnabled()


@pytest.mark.parametrize(
    'typed, shown, unsaved',
    [('2', '5', False), ('7', '7', True), ('5', '5', False)],
    ids=['saved', 'unsaved', 'same'],
)
def test_an_undo_replaces_only_saved_fields(
    editor: settings_editor.SettingsEditor,
    stored: List[settings_database.Settings],
    typed: str,
    shown: str,
    unsaved: bool,
) -> None:
    _type_depth(editor, typed)
    stored.append(settings_database.Settings(5, respect_user_folders=True))
    editor.follow_undo()
    assert _depth(editor).text() == shown
    assert _button(editor, 'Reset').isEnabled() == unsaved
