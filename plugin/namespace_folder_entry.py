"""IDA plugin entry point: loads the plugin on IDA 9.5 or newer only."""

from __future__ import annotations

import logging
from typing import Tuple

import ida_idaapi
import ida_kernwin

logger = logging.getLogger(__name__)

_MINIMUM_VERSION = (9, 5)


def _kernel_version() -> Tuple[int, ...]:
    # "9.0sp1" reads as (9,): a service-pack suffix drops its component.
    version = ida_kernwin.get_kernel_version()
    return tuple(int(part) for part in version.split('.') if part.isdigit())


def _should_load() -> bool:
    """Whether this IDA is new enough for the plugin."""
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
        """IDA's plugin factory."""
        return NamespaceFolderPlugin()

else:

    class _UnsupportedPlugin(ida_idaapi.plugin_t):
        """Stands in for the plugin on an IDA too old for it."""

        flags = ida_idaapi.PLUGIN_HIDE | ida_idaapi.PLUGIN_UNL
        wanted_name = 'Namespace Folder (disabled)'
        comment = 'Namespace Folder needs IDA 9.5 or newer'
        help = ''
        wanted_hotkey = ''

        def init(self) -> int:
            """Skips loading."""
            return ida_idaapi.PLUGIN_SKIP

    # IDA logs a message for a plugin file without this factory.
    def PLUGIN_ENTRY() -> ida_idaapi.plugin_t:  # noqa: N802
        """IDA's plugin factory."""
        return _UnsupportedPlugin()
