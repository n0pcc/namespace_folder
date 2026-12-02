"""End-to-end tests of the installed plugin, one child process per open.

The child's `IDAUSR` holds only this plugin and its settings, so IDA loads
it through `ida-plugin.json` exactly as the plugin manager installs it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict

from conftest import make_idausr
from conftest import PLUGIN_ROOT
from conftest import SAMPLE_DEBUG

_CHILD = """
import json
import os
from pathlib import Path
import sys

from ida_domain import Database
from ida_domain.database import IdaCommandOptions
import ida_dirtree

TREE = None


def location(db, name):
    entry = ida_dirtree.direntry_t()
    entry.idx = db.functions.get_by_name(name).start_ea
    entry.isdir = False
    path = TREE.get_abspath(TREE.find_entry(entry))
    return path, path.rpartition('/')[0] or '/'


def set_max_depth(value):
    config = Path(os.environ['IDAUSR']) / 'ida-config.json'
    settings = json.loads(config.read_text())
    settings['Plugins']['namespace_folder']['settings']['max_depth'] = value
    config.write_text(json.dumps(settings))


def rename(db, name, new_name):
    db.names.set_name(db.functions.get_by_name(name).start_ea, new_name)
    return location(db, new_name)[1]


mode, path, pending = sys.argv[1:]
new = mode == 'analyze'
with Database.open(path,
                   IdaCommandOptions(auto_analysis=mode != 'unanalyzed',
                                     new_database=mode != 'reopen'),
                   save_on_close=new) as db:
    TREE = ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)
    if mode == 'unanalyzed':
        report = {
            'analyzed': db.auto_analysis.is_idle(),
            'swept': location(db, '_ZSt9terminatev')[1],
        }
    elif new:
        report = {
            'analyzed': location(db, '_ZNK5outer5inner4deep6Widget5ValueEv')[1],
            'renamed': rename(db, '_ZNK5outer5inner4deep6Widget5ValueEv',
                              '_ZNK5other6Widget5ValueEv'),
        }
        set_max_depth('1')
        report['reconfigured'] = rename(
            db, '_ZNK12_GLOBAL__N_16Hidden4PeekEv', '_ZN3top5inner4PeekEv')
        # Moved to the root by hand: only a sweep on reopen moves it back.
        source = location(db, '_ZNK5outer3BoxIiE3GetEv')[0]
        TREE.rename(source, '/' + source.rpartition('/')[2])
        if pending == 'pending':
            db.auto_analysis.schedule(db.functions.get_by_name(
                '_ZNK5outer3BoxIiE3GetEv').start_ea)
    else:
        report = {
            'kept': location(db, '_ZNK5outer3BoxIiE3GetEv')[1],
            'renamed': rename(db, '_Z8TopLeveli', '_ZN3top8TopLevelEi'),
        }
    print('@@' + json.dumps(report))
"""


def _idausr(tmp_path: Path, settings: Dict[str, Any]) -> Path:
    idausr = make_idausr(tmp_path / 'idausr')
    (idausr / 'plugins').mkdir()
    (idausr / 'plugins' / 'namespace_folder').symlink_to(PLUGIN_ROOT)
    (idausr / 'ida-config.json').write_text(
        json.dumps(
            {
                'Version': 1,
                'Plugins': {'namespace_folder': {'settings': settings}},
            }
        )
    )
    return idausr


def _run(
    idausr: Path, mode: str, path: Path, pending: bool = False
) -> Dict[str, str]:
    done = subprocess.run(
        [
            sys.executable,
            '-c',
            _CHILD,
            mode,
            str(path),
            'pending' if pending else 'done',
        ],
        env={**os.environ, 'IDAUSR': str(idausr)},
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    marker = next(
        line for line in done.stdout.splitlines() if line.startswith('@@')
    )
    return json.loads(marker[2:])


# A plugin that waits the analysis out as it starts, and notes the analysis
# end. IDA starts plugins in file-name order.
_WAITING_PLUGIN = """
import os
from pathlib import Path

import ida_auto
import ida_idaapi
import ida_idp


class WaitingHooks(ida_idp.IDB_Hooks):
    def auto_empty_finally(self):
        (Path(os.environ['IDAUSR']) / 'analysis-end-seen').touch()


class WaitingPlugmod(ida_idaapi.plugmod_t):
    def __init__(self):
        super().__init__()
        self.hooks = WaitingHooks()
        self.hooks.hook()
        if not ida_auto.auto_is_ok():
            ida_auto.auto_wait()

    def __del__(self):
        self.hooks.unhook()


class WaitingPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE
    wanted_name = 'waiting'
    comment = help = wanted_hotkey = ''

    def init(self):
        return WaitingPlugmod()


def PLUGIN_ENTRY():
    return WaitingPlugin()
"""

# Where IDA's DWARF plugin files the functions the child renames.
_DWARF_FOLDER = '/usr\x1dinclude\x1dc++\x1d11/bits/char_traits.h'


def _analyze(
    sample: Path,
    tmp_path: Path,
    settings: Dict[str, Any],
    pending: bool = False,
) -> Dict[str, str]:
    binary = tmp_path / sample.name
    shutil.copy2(sample, binary)
    return _run(_idausr(tmp_path, settings), 'analyze', binary, pending)


def test_plugin_sweeps_after_analysis_and_follows_renames_and_settings(
    sample: Path, tmp_path: Path
) -> None:
    assert _analyze(sample, tmp_path, {'max_depth': '3'}) == {
        'analyzed': '/outer/inner/deep',
        'renamed': '/other/Widget',
        'reconfigured': '/top',
    }


def test_a_later_plugin_waiting_for_analysis_sees_its_end_and_the_sweep_runs(
    sample: Path, tmp_path: Path
) -> None:
    binary = tmp_path / sample.name
    shutil.copy2(sample, binary)
    idausr = _idausr(tmp_path, {})
    (idausr / 'plugins' / 'zz_later.py').write_text(_WAITING_PLUGIN)
    assert _run(idausr, 'analyze', binary)['analyzed'] == '/outer/inner'
    assert (idausr / 'analysis-end-seen').exists()


def test_an_earlier_plugin_waiting_for_analysis_leaves_the_sweep_running(
    sample: Path, tmp_path: Path
) -> None:
    binary = tmp_path / sample.name
    shutil.copy2(sample, binary)
    idausr = _idausr(tmp_path, {})
    (idausr / 'plugins' / 'aa_earlier.py').write_text(_WAITING_PLUGIN)
    assert _run(idausr, 'analyze', binary)['analyzed'] == '/outer/inner'


def test_reopened_database_is_not_swept_and_follows_renames(
    sample: Path,
    tmp_path: Path,
) -> None:
    _analyze(sample, tmp_path, {})
    idb = tmp_path / (sample.name + '.i64')
    assert _run(tmp_path / 'idausr', 'reopen', idb) == {
        'kept': '/',
        'renamed': '/top',
    }


def test_reopened_database_with_pending_analysis_is_swept(
    sample: Path, tmp_path: Path
) -> None:
    _analyze(sample, tmp_path, {}, pending=True)
    idb = tmp_path / (sample.name + '.i64')
    # A later plugin that waits the analysis out must not cancel the sweep.
    plugins = tmp_path / 'idausr' / 'plugins'
    (plugins / 'zz_later.py').write_text(_WAITING_PLUGIN)
    # The analysis run left max_depth at 1.
    assert _run(tmp_path / 'idausr', 'reopen', idb) == {
        'kept': '/outer',
        'renamed': '/top',
    }


def test_a_new_database_without_analysis_is_swept_unanalyzed(
    sample: Path, tmp_path: Path
) -> None:
    binary = tmp_path / sample.name
    shutil.copy2(sample, binary)
    idausr = _idausr(tmp_path, {})
    assert _run(idausr, 'unanalyzed', binary) == {
        'analyzed': False,
        'swept': '/std',
    }


def test_disabled_plugin_places_nothing(sample: Path, tmp_path: Path) -> None:
    unplaced = _DWARF_FOLDER if sample == SAMPLE_DEBUG else '/'
    assert _analyze(sample, tmp_path, {'enabled': False}) == {
        'analyzed': unplaced,
        'renamed': unplaced,
        'reconfigured': unplaced,
    }
