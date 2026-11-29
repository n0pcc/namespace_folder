"""Tests for the version gate in `namespace_folder_entry`."""

from __future__ import annotations

# Loads idalib, which provides the `ida_*` modules imported below.
import ida_domain  # isort: skip  # noqa: F401

import importlib

import ida_idaapi
import ida_kernwin
import pytest

from namespace_folder.plugin import NamespaceFolderPlugin


@pytest.mark.parametrize(
    ('version', 'loads'),
    [
        ('9.0sp1', False),
        ('9.3', False),
        ('9.4', False),
        ('9.5', True),
        ('10.0', True),
    ],
)
def test_the_plugin_loads_on_ida_9_5_or_newer(
    monkeypatch: pytest.MonkeyPatch, version: str, loads: bool
) -> None:
    monkeypatch.setattr(ida_kernwin, 'get_kernel_version', lambda: version)
    entry = importlib.reload(importlib.import_module('namespace_folder_entry'))
    plugin = entry.PLUGIN_ENTRY()
    assert isinstance(plugin, NamespaceFolderPlugin) == loads
    if not loads:
        assert plugin.init() == ida_idaapi.PLUGIN_SKIP
