"""The placement settings of the open database."""

from __future__ import annotations

import dataclasses
import json

import ida_netnode
import ida_settings

_NETNODE_SETTINGS = '$ namespace_folder.settings'
_BLOB_TAG = ord('B')


@dataclasses.dataclass(frozen=True)
class Settings:
    """The placement settings of one database.

    Attributes:
        max_depth: The maximum number of nested folders.
        respect_user_folders: Whether a function stays in a folder that
            neither its name nor its debug info derives.
    """

    max_depth: int
    respect_user_folders: bool


def defaults(plugin_settings: ida_settings.PluginSettings) -> Settings:
    """Returns the defaults from the current plugin settings."""
    return Settings(
        max_depth=int(plugin_settings.get_setting('max_depth')),
        respect_user_folders=plugin_settings.get_setting(
            'respect_user_folders'
        ),
    )


def read(plugin_settings: ida_settings.PluginSettings) -> Settings:
    """Returns the stored settings, or the defaults if there are none."""
    if not ida_netnode.netnode.exist(_NETNODE_SETTINGS):
        return defaults(plugin_settings)
    node = ida_netnode.netnode(_NETNODE_SETTINGS)
    return Settings(**json.loads(node.getblob(0, _BLOB_TAG)))


def store(settings: Settings) -> None:
    """Writes `settings` to the database's netnode."""
    node = ida_netnode.netnode(_NETNODE_SETTINGS, 0, True)
    blob = json.dumps(dataclasses.asdict(settings)).encode()
    # IDA adds an undo step even if the blob stays the same.
    if node.getblob(0, _BLOB_TAG) != blob:
        node.setblob(blob, 0, _BLOB_TAG)
