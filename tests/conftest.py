"""Shared fixtures: an isolated IDA user directory and the sample database.

`IDAUSR` is replaced before anything imports idalib, so no installed plugin
loads into the test process.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any, Callable, Iterator, TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from ida_domain import Database

RESOURCES = Path(__file__).parent / 'resources'
SAMPLE_ITANIUM = RESOURCES / 'sample.elf'
SAMPLE_ITANIUM_DEBUG = RESOURCES / 'sample-debug.elf'
SAMPLE_MSVC_DEBUG = RESOURCES / 'sample-msvc.exe'
PLUGIN_ROOT = Path(__file__).parents[1] / 'plugin'

_IDAUSR = pytest.StashKey[Path]()

# IDA's debug-info loader files functions in source-file folders when the
# analysis ends.
ITANIUM_DEBUG_BUILD_ONLY = pytest.mark.parametrize(
    'sample', [SAMPLE_ITANIUM_DEBUG], ids=['itanium-debug'], indirect=True
)
ITANIUM_BUILDS = pytest.mark.parametrize(
    'sample',
    [SAMPLE_ITANIUM, SAMPLE_ITANIUM_DEBUG],
    ids=['itanium', 'itanium-debug'],
    indirect=True,
)
# The MSVC sample links the runtime statically. Its PDB records Windows paths.
MSVC_DEBUG_BUILD_ONLY = pytest.mark.parametrize(
    'sample', [SAMPLE_MSVC_DEBUG], ids=['msvc-debug'], indirect=True
)


def default_setting(key: str) -> Any:
    """Returns the default of setting `key` in the plugin's manifest."""
    manifest = json.loads((PLUGIN_ROOT / 'ida-plugin.json').read_text())
    return next(
        setting['default']
        for setting in manifest['plugin']['settings']
        if setting['key'] == key
    )


def make_idausr(root: Path) -> Path:
    """Returns `root` as an IDA user directory holding only the licence."""
    root.mkdir(parents=True, exist_ok=True)
    active = Path.home() / '.idapro'
    for source in [*active.glob('*.hexlic'), active / 'ida.reg']:
        if source.is_file():
            shutil.copy2(source, root / source.name)
    return root


def pytest_configure(config: pytest.Config) -> None:
    idausr = make_idausr(
        Path(tempfile.mkdtemp(prefix='namespace-folder-idausr-'))
    )
    config.stash[_IDAUSR] = idausr
    os.environ['IDAUSR'] = str(idausr)


def pytest_unconfigure(config: pytest.Config) -> None:
    shutil.rmtree(config.stash[_IDAUSR], ignore_errors=True)


@pytest.fixture(
    scope='session', params=[pytest.param(SAMPLE_ITANIUM, id='itanium')]
)
def sample(request: pytest.FixtureRequest) -> Path:
    """Returns the plain Itanium build, or the build a build mark selects."""
    return request.param


@pytest.fixture(scope='session')
def analyzed_idb(
    sample: Path, tmp_path_factory: pytest.TempPathFactory
) -> Path:
    """Returns the sample's database, auto-analyzed once and saved."""
    from ida_domain import Database
    from ida_domain.database import IdaCommandOptions

    binary = tmp_path_factory.mktemp('analyzed') / sample.name
    shutil.copy2(sample, binary)
    # IDA looks for the PDB beside the binary.
    pdb = sample.with_suffix('.pdb')
    if pdb.exists():
        shutil.copy2(pdb, binary.parent)
    with Database.open(
        str(binary),
        IdaCommandOptions(auto_analysis=True, new_database=True),
        save_on_close=True,
    ):
        pass
    return binary.with_name(binary.name + '.i64')


@pytest.fixture
def db(analyzed_idb: Path, tmp_path: Path) -> Iterator[Database]:
    """Yields an open private copy of the analyzed sample, never saved."""
    from ida_domain import Database

    copy = tmp_path / analyzed_idb.name
    shutil.copy2(analyzed_idb, copy)
    with Database.open(str(copy), save_on_close=False) as opened:
        yield opened


@pytest.fixture
def folder_of(db: Database) -> Callable[[str], str]:
    """Returns a lookup from a function's name to the folder holding it."""
    from namespace_folder import folders

    def lookup(name: str) -> str:
        func = db.functions.get_by_name(name)
        assert func is not None, name
        folder = folders.entry_folder(func.start_ea)
        assert folder is not None, name
        return folder

    return lookup
