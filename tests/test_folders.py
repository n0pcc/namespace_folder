"""Tests for `namespace_folder.folders` on the analyzed sample."""

from __future__ import annotations

# Loads idalib, which provides the `ida_*` modules imported below.
import ida_domain  # isort: skip  # noqa: F401

from typing import Callable

import ida_dirtree
from ida_domain import Database
import ida_ida
import pytest

from conftest import BOTH_BUILDS
from conftest import DEBUG_BUILD_ONLY
from namespace_folder import folders
from namespace_folder import settings_database

_DEFAULT = settings_database.Settings(max_depth=2, respect_user_folders=True)

WIDGET_VALUE = '_ZNK5outer5inner4deep6Widget5ValueEv'
WIDGET_LAMBDA = '_ZZNK5outer5inner4deep6Widget5ApplyEiENKUliE_clEi'
MAIN_LAMBDA = '_ZZ4mainENKUliE_clEi'
TOP_LEVEL = '_Z8TopLeveli'
MAIN = 'main'


def _tree() -> ida_dirtree.dirtree_t:
    return ida_dirtree.get_std_dirtree(ida_dirtree.DIRTREE_FUNCS)


def _move(db: Database, name: str, folder: str) -> None:
    tree = _tree()
    if not tree.isdir(folder):
        assert tree.mkdir(folder) == ida_dirtree.DTE_OK
    current = folders.entry_folder(db.functions.get_by_name(name).start_ea)
    source = f'{current.rstrip("/")}/{name}'
    assert tree.rename(source, f'{folder}/{name}') == ida_dirtree.DTE_OK


@pytest.mark.parametrize(
    ('name', 'folder'),
    [
        (WIDGET_VALUE, '/outer/inner'),
        (WIDGET_LAMBDA, '/outer/inner'),
        ('_ZZN5outer5TwiceEiENKUliE_clEi', '/outer'),
        ('_ZNK5outer3BoxIiE3GetEv', '/outer/Box<int>'),
        ('_ZNK5outer3BoxIiEssERKS1_', '/outer/Box<int>'),
        ('_ZN5outerlsERNS_7PrinterEi', '/outer'),
        ('_ZThn8_N5outer4Both7RightIdEv', '/outer/Both'),
        ('_ZTv0_n32_N5outer6Middle6BaseIdEv', '/outer/Middle'),
        ('_ZTchn8_h8_N5outer6Circle5CloneEv', '/outer/Circle'),
        ('_ZNK12_GLOBAL__N_16Hidden4PeekEv', "/`anonymous namespace'/Hidden"),
        ('._ZSt9terminatev', '/std'),
        ('_ZNSt9__cmp_cat8__unspecC2EPS0_', '/std/__cmp_cat'),
        # IDA's goodname.cfg spells `std::__cxx11::basic_string<char,...>` as
        # `std::string`.
        (
            '_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv',
            '/std/string',
        ),
        (
            '_ZNK5outer3BoxINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEE3GetEv',
            '/outer/Box<std::string>',
        ),
    ],
)
def test_sweep_places_by_name(
    db: Database, folder_of: Callable[[str], str], name: str, folder: str
) -> None:
    folders.sweep(db, _DEFAULT)
    assert folder_of(name) == folder


def test_sweep_folds_up_to_max_depth(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    folders.sweep(
        db, settings_database.Settings(max_depth=9, respect_user_folders=True)
    )
    assert folder_of(WIDGET_VALUE) == '/outer/inner/deep/Widget'
    assert folder_of(WIDGET_LAMBDA) == '/outer/inner/deep/Widget'


def test_sweep_twice_moves_nothing(db: Database) -> None:
    assert folders.sweep(db, _DEFAULT) > 0
    assert folders.sweep(db, _DEFAULT) == 0


def test_shallower_sweep_moves_up_and_prunes_the_emptied_folders(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    folders.sweep(
        db, settings_database.Settings(max_depth=9, respect_user_folders=True)
    )
    folders.sweep(
        db, settings_database.Settings(max_depth=1, respect_user_folders=True)
    )
    assert folder_of(WIDGET_VALUE) == '/outer'
    assert not _tree().isdir('/outer/inner')


@BOTH_BUILDS
def test_sweep_leaves_a_function_in_a_user_folder(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _move(db, WIDGET_VALUE, '/mine')
    folders.sweep(db, _DEFAULT)
    assert folder_of(WIDGET_VALUE) == '/mine'


@BOTH_BUILDS
def test_sweep_takes_a_function_out_of_a_user_folder_when_told(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _move(db, WIDGET_VALUE, '/mine')
    folders.sweep(
        db, settings_database.Settings(max_depth=2, respect_user_folders=False)
    )
    assert folder_of(WIDGET_VALUE) == '/outer/inner'
    assert _tree().isdir('/mine')


def test_sweep_never_moves_a_function_without_a_namespace(
    db: Database, folder_of: Callable[[str], str]
) -> None:
    _move(db, MAIN, '/mine')
    folders.sweep(
        db, settings_database.Settings(max_depth=2, respect_user_folders=False)
    )
    assert folder_of(MAIN) == '/mine'


@pytest.mark.parametrize('name', [TOP_LEVEL, MAIN, MAIN_LAMBDA])
@DEBUG_BUILD_ONLY
def test_sweep_leaves_a_name_without_a_namespace_where_analysis_put_it(
    db: Database, folder_of: Callable[[str], str], name: str
) -> None:
    analyzed = folder_of(name)
    folders.sweep(db, _DEFAULT)
    assert folder_of(name) == analyzed


def test_demangling_ignores_the_short_name_setting(db: Database) -> None:
    ida_ida.inf_set_short_demnames(ida_ida.inf_get_long_demnames())
    assert folders.qualified_name(db, '?f@C@ns@@QEAAXXZ') == 'ns::C::f(void)'


@pytest.mark.parametrize(
    ('name', 'expected'),
    [
        ('_ZN2ns1fEv.lto_priv.0', 'ns::f(void)'),
        ('_ZN10._anon_102D1Ev.lto_priv.0', '._anon_102::~._anon_102()'),
        ('?f@C@ns@@QEAAXXZ.llvm.123', 'ns::C::f(void)'),
        ('_ZGTtNKSt11logic_error4whatEv', 'std::logic_error::what(void)'),
    ],
)
def test_qualified_name_of_a_clone(
    db: Database, name: str, expected: str
) -> None:
    assert folders.qualified_name(db, name) == expected


@DEBUG_BUILD_ONLY
def test_sweep_removes_an_emptied_source_folder(db: Database) -> None:
    # IDA 9.5 reads DWARF 5 file number N as file N-1. So the loader's folder
    # for `.\./sample.cc` holds std functions only.
    assert _tree().isdir('/sample.cc')
    folders.sweep(db, _DEFAULT)
    assert not _tree().isdir('/sample.cc')
