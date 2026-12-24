"""Shared fixtures: an isolated IDA user directory and the sample database.

`IDAUSR` is replaced before anything imports idalib, so no installed plugin
loads into the test process.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
from typing import Callable, Iterator, TYPE_CHECKING

# Imported before idalib, which puts IDA's GUI-only PySide6 first in sys.path.
import PySide6  # noqa: F401
import pytest

if TYPE_CHECKING:
    from ida_domain import Database

RESOURCES = Path(__file__).parent / 'resources'
SAMPLE = RESOURCES / 'sample.elf'
SAMPLE_DEBUG = RESOURCES / 'sample-debug.elf'
PLUGIN_ROOT = Path(__file__).parents[1] / 'plugin'

_IDAUSR = pytest.StashKey[Path]()

# IDA's debug-info loader files functions in source-file folders when the
# analysis ends.
DEBUG_BUILD_ONLY = pytest.mark.parametrize(
    'sample', [SAMPLE_DEBUG], ids=['debug'], indirect=True
)
BOTH_BUILDS = pytest.mark.parametrize(
    'sample', [SAMPLE, SAMPLE_DEBUG], ids=['plain', 'debug'], indirect=True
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


@pytest.fixture(scope='session', params=[pytest.param(SAMPLE, id='plain')])
def sample(request: pytest.FixtureRequest) -> Path:
    """Returns the plain build, or the build a build mark selects."""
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
