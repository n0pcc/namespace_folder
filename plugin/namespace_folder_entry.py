"""IDA plugin entry point: loads the plugin on IDA 9.5 or newer only."""

from __future__ import annotations

import logging
from typing import override, Tuple

import ida_idaapi
import ida_kernwin

logger = logging.getLogger(__name__)

_MINIMUM_VERSION = (9, 5)


def _kernel_version() -> Tuple[int, ...]:
    version = ida_kernwin.get_kernel_version()
    return tuple(int(part) for part in version.split('.'))


def _should_load() -> bool:
    """Returns whether this IDA is new enough. Warns when it is not."""
    if _kernel_version() < _MINIMUM_VERSION:
        logger.warning(
            'namespace_folder needs IDA 9.5 or newer, not %s',
            ida_kernwin.get_kernel_version(),
        )
        return False
    return True


if _should_load():
    # Imported only now: an older IDA may lack what the plugin imports.
    from namespace_folder.plugin import NamespaceFolderPlugin

    def PLUGIN_ENTRY() -> ida_idaapi.plugin_t:  # noqa: N802
        """Returns the plugin."""
        return NamespaceFolderPlugin()

else:

    class _UnsupportedPlugin(ida_idaapi.plugin_t):
        """The plugin's stand-in on an IDA too old for it."""

        flags = ida_idaapi.PLUGIN_HIDE | ida_idaapi.PLUGIN_UNL
        wanted_name = 'Namespace Folder (disabled)'
        comment = 'Namespace Folder needs IDA 9.5 or newer'
        help = ''
        wanted_hotkey = ''

        @override
        def init(self) -> int:
            return ida_idaapi.PLUGIN_SKIP

    # IDA logs a message for a plugin file without this factory.
    def PLUGIN_ENTRY() -> ida_idaapi.plugin_t:  # noqa: N802
        """Returns the stand-in that skips loading."""
        return _UnsupportedPlugin()
