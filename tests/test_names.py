"""Tests for `namespace_folder.names`. They need no IDA."""

from __future__ import annotations

from typing import List, Optional, Set

import pytest

from conftest import default_setting
from namespace_folder import names

_DEFAULT_COLLECTIONS = names.parse_collections(default_setting('collections'))


@pytest.mark.parametrize(
    ('qualified', 'expected'),
    [
        ('Aaa', ['Aaa']),
        ('nnn::Aaa', ['nnn', 'Aaa']),
        ('a::b::c::fn', ['a', 'b', 'c', 'fn']),
        ('', ['']),
        (
            'std::vector<int, std::allocator<int>>::push_back',
            ['std', 'vector<int, std::allocator<int>>', 'push_back'],
        ),
        (
            'ns::Outer<A,B>::Inner::method',
            ['ns', 'Outer<A,B>', 'Inner', 'method'],
        ),
        ('A<B<C>>::f', ['A<B<C>>', 'f']),
        ('ns::cls::fn(int, char)', ['ns', 'cls', 'fn']),
        (
            'main::{lambda(int)#1}::operator()',
            ['main', '{lambda(int)#1}', 'operator()'],
        ),
        (
            'main::{lambda(auto:1)#1}::operator()<int>(int)',
            ['main', '{lambda(auto:1)#1}', 'operator()<int>(int)'],
        ),
        (
            'outer::Twice(int)::{lambda(int)#1}::operator()(int)',
            ['outer', 'Twice'],
        ),
        ('operator<<', ['operator<<']),
        (
            'ns::operator<(X const&, X const&)',
            ['ns', 'operator<(X const&, X const&)'],
        ),
        ('ns::C::operator<=(int)', ['ns', 'C', 'operator<=(int)']),
        ('operator<=>', ['operator<=>']),
        (
            'ns::Box<int>::operator<=>(ns::Box<int> const&)',
            ['ns', 'Box<int>', 'operator<=>(ns::Box<int> const&)'],
        ),
        ('ns::operator>>(int)', ['ns', 'operator>>(int)']),
        ('ns::operator->*(int)', ['ns', 'operator->*(int)']),
        ('ns::operator,(A, B)', ['ns', 'operator,(A, B)']),
        ('operator()', ['operator()']),
        ('ns::operator()(int)', ['ns', 'operator()(int)']),
        ('ns::operator[](int)', ['ns', 'operator[](int)']),
        ('A::operator int(void)', ['A', 'operator int(void)']),
        (
            'Path::operator std::string_view(void)',
            ['Path', 'operator std::string_view(void)'],
        ),
        (
            'ns::C::operator ns::Handle<int>(void)',
            ['ns', 'C', 'operator ns::Handle<int>(void)'],
        ),
        ('A::operator new[](ulong)', ['A', 'operator new[](ulong)']),
        (
            'Holder<&(op::operator<(op::X,op::X))>::Get(void)',
            ['Holder<&(op::operator<(op::X,op::X))>', 'Get'],
        ),
        (
            'Holder<&(op::operator>>(op::X,op::X))>::Get(void)',
            ['Holder<&(op::operator>>(op::X,op::X))>', 'Get'],
        ),
        # Operators inside template arguments: the symbol is the longest one
        # holding `<` or `>` and followed by `<`, `>`, `(` or `,`.
        (
            'std::_Function_handler<int ()(int),'
            'op::operator+<op::X>(op::X const&,int)::{lambda(int)#1}>'
            '::_M_invoke(int)',
            [
                'std',
                '_Function_handler<int ()(int),'
                'op::operator+<op::X>(op::X const&,int)::{lambda(int)#1}>',
                '_M_invoke',
            ],
        ),
        (
            'QArrayDataPointer<IGisProject::operator<<(QDataStream &)'
            '::temp_item_data_t>::~QArrayDataPointer()',
            [
                'QArrayDataPointer<IGisProject::operator<<(QDataStream &)'
                '::temp_item_data_t>',
                '~QArrayDataPointer',
            ],
        ),
        (
            'Holder<&op::operator<<op::X>(op::X const &,op::X const &)>'
            '::Get(int)',
            [
                'Holder<&op::operator<<op::X>(op::X const &,op::X const &)>',
                'Get',
            ],
        ),
        (
            'Holder<&(u::operator<<-1>(u::X))>::Get(int)',
            ['Holder<&(u::operator<<-1>(u::X))>', 'Get'],
        ),
        (
            'Holder<&operator|<<lambda_0>>(int,<lambda_0>)>::Get(int)',
            ['Holder<&operator|<<lambda_0>>(int,<lambda_0>)>', 'Get'],
        ),
        (
            'w5::Holder2<&w5::operator<<w5::X>,&w5::operator<<<w5::X>>'
            '::Get(int)',
            [
                'w5',
                'Holder2<&w5::operator<<w5::X>,&w5::operator<<<w5::X>>',
                'Get',
            ],
        ),
        (
            'lldb_private::repro::invoke<bool (lldb::SBBreakpoint::*)'
            '(lldb::SBBreakpoint const&)>::method<&lldb::SBBreakpoint::'
            'operator==>::record(lldb::SBBreakpoint*,'
            'lldb::SBBreakpoint const&)',
            [
                'lldb_private',
                'repro',
                'invoke<bool (lldb::SBBreakpoint::*)'
                '(lldb::SBBreakpoint const&)>',
                'method<&lldb::SBBreakpoint::operator==>',
                'record',
            ],
        ),
        (
            'q::Method<&q::X::operator->>::Record(int)',
            ['q', 'Method<&q::X::operator->>', 'Record'],
        ),
        (
            'q::Pair<&q::X::operator<,&q::X::operator>>::Get(int)',
            ['q', 'Pair<&q::X::operator<,&q::X::operator>>', 'Get'],
        ),
        (
            'q::Method<&q::X::operator<=>>::Record(int)',
            ['q', 'Method<&q::X::operator<=>>', 'Record'],
        ),
        (
            'q::Method<&q::X::operator<=>::Record(int)',
            ['q', 'Method<&q::X::operator<=>', 'Record'],
        ),
        (
            'q::Method<&q::X::operator>=>::Record(int)',
            ['q', 'Method<&q::X::operator>=>', 'Record'],
        ),
        (
            'q::Method<&q::X::operator<<=>::Record(int)',
            ['q', 'Method<&q::X::operator<<=>', 'Record'],
        ),
        (
            'q::Method<&q::X::operator>>=>::Record(int)',
            ['q', 'Method<&q::X::operator>>=>', 'Record'],
        ),
        (
            'q::Method<&q::X::operator->*>::Record(int)',
            ['q', 'Method<&q::X::operator->*>', 'Record'],
        ),
        (
            'ns::cooperator<other::T>::run(void)',
            ['ns', 'cooperator<other::T>', 'run'],
        ),
        (
            'Pool<&(operator new(ulong))>::Get(void)',
            ['Pool<&(operator new(ulong))>', 'Get'],
        ),
    ],
)
def test_split_qualified_name(qualified: str, expected: List[str]) -> None:
    assert names.split_qualified_name(qualified) == expected


@pytest.mark.parametrize(
    ('qualified', 'max_depth', 'expected'),
    [
        ('a::b::c::fn', 9, '/a/b/c'),
        ('a::b::c::fn', 2, '/a/b'),
        ('a::b::c::fn', 1, '/a'),
        ('a::fn', 2, '/a'),
        ('Aaa', 2, None),
        # Operator templates, spelled with no space before their arguments.
        (
            'std::operator==<char,std::char_traits<char>,std::allocator<char>>'
            '(std::__cxx11::basic_string<char,std::char_traits<char>,'
            'std::allocator<char>> const&,char const*)',
            2,
            '/std',
        ),
        ('ns::operator<<ns::X>(ns::X const&,ns::X const&)', 2, '/ns'),
        ('ns::Box<int>::operator<<ns::X>(ns::X const&)', 2, '/ns/Box<int>'),
        ('boost::operators_impl::C::f(void)', 2, '/boost/operators_impl'),
        ('sub_401000', 2, None),
        (
            'Holder<&(op::operator/(op::X,op::X))>::Get(void)',
            2,
            '/Holder<&(op::operator\u2215(op::X,op::X))>',
        ),
    ],
)
def test_folder_path(
    qualified: str, max_depth: int, expected: Optional[str]
) -> None:
    assert names.folder_path(qualified, max_depth, None) == expected


@pytest.mark.parametrize(
    ('name', 'expected'),
    [
        ("`non-virtual thunk to'ns::C::f(void)", 'ns::C::f(void)'),
        ("`virtual thunk to'ns::C::f(void)", 'ns::C::f(void)'),
        ("`covariant return thunk to'ns::C::Clone(void)", 'ns::C::Clone(void)'),
        (
            '`transaction-clone for`std::logic_error::what(void)',
            'std::logic_error::what(void)',
        ),
        ("[thunk]: C::`vcall'{8,{flat}}", "C::`vcall'{8,{flat}}"),
        ('[thunk]:ns::C::f', 'ns::C::f'),
        ('ns::C::f(void)', 'ns::C::f(void)'),
    ],
)
def test_strip_derived_prefix(name: str, expected: str) -> None:
    assert names.strip_derived_prefix(name) == expected


def test_strip_derived_prefix_strips_one_prefix_only() -> None:
    assert names.strip_derived_prefix(
        "`virtual thunk to'`virtual thunk to'ns::f"
    ) == ("`virtual thunk to'ns::f")


def test_qualify_strips_the_thunk_prefix_before_folding() -> None:
    assert (
        names.folder_path(
            names.qualify("`non-virtual thunk to'ns::C::f(void)"), 2, None
        )
        == '/ns/C'
    )


def test_qualify_rewrites_the_anonymous_namespace_at_any_depth() -> None:
    assert names.qualify('ns::_anonymous_namespace_::Hidden::Read') == (
        "ns::`anonymous namespace'::Hidden::Read"
    )
    assert names.qualify('_anonymous_namespace_::C::f') == (
        "`anonymous namespace'::C::f"
    )


def test_qualify_leaves_a_component_that_contains_the_alias() -> None:
    name = '__crt_unique_handle_t__anonymous_namespace_::traits::get'
    assert names.qualify(name) == name


@pytest.mark.parametrize(
    ('name', 'folder'),
    [
        ("`ns::f(int)'::`1'::<lambda_0>::operator()(int)", '/ns'),
        ("`ns::f(int)'::`2'::Local::run()", '/ns'),
        ("`ns::f(`anonymous namespace'::X)'::`2'::Local::run(int)", '/ns'),
        (
            "`anonymous namespace'::Hidden::Peek(void)",
            "/`anonymous namespace'/Hidden",
        ),
        # From a PDB: the enclosing function has no argument list.
        ("`w1::Make'::`1'::dtor$0", '/w1'),
        ("`main'::`1'::<lambda_2>::operator()(int)", None),
        ("int `ns::C::Work(int)'::`1'::catch$1", '/ns/C'),
        ("`dynamic initializer for 'ns::S ns::C::s''(void)", None),
        ("`dynamic atexit destructor for 'ns::S ns::C::s''(void)", None),
        (
            "`dynamic initializer for '`ns::make(void)'::`2'::S "
            "ns::C<`ns::make(void)'::`2'::S>::member''(void)",
            None,
        ),
    ],
)
def test_qualify_folds_an_msvc_local_entity_by_its_enclosing_function(
    name: str, folder: Optional[str]
) -> None:
    assert names.folder_path(names.qualify(name), 2, None) == folder


@pytest.mark.parametrize(
    ('mangled', 'expected'),
    [
        ('_ZZ4mainENKUliE_clEi', True),
        ('_ZZ8CallbackEN5Local3RunEi', True),
        ('_ZZZ4mainENKUlvE_clEvENKUlvE_clEv', True),
        ('_ZZN2ns5TwiceEiENKUliE_clEi', False),
        ('_ZZ3fooiENKUliE_clEi', False),
        ('_ZZ3foovE1x', False),
        ('__ZZ4mainENK3$_1clEi', True),
        ('__ZZN2ns5TwiceEiENK3$_0clEi', False),
        ('_ZThn8_Z4mainENK5Local5valueEv', True),
        ('_ZTv0_n24_Z4mainENK5Local5valueEv', True),
        ('_ZTchn8_h8_Z4mainEN6Circle5CloneEv', True),
        ('._ZZ8CallbackEN5Local3RunEi', True),
        ('_ZThn8_N5outer4Both7RightIdEv', False),
        ('main', False),
    ],
)
def test_in_unscoped_function(mangled: str, expected: bool) -> None:
    assert names.in_unscoped_function(mangled) == expected


def test_qualify_is_lossless_on_an_untouched_name() -> None:
    name = 'std::vector<int, std::allocator<int>>::push_back'
    assert names.qualify(name) == name


@pytest.mark.parametrize(
    ('folder', 'qualified', 'expected'),
    [
        ('/a', 'a::b::c::fn', True),
        ('/a/b', 'a::b::c::fn', True),
        ('/a/b/c', 'a::b::c::fn', True),
        ('/a/b/c/fn', 'a::b::c::fn', False),
        ('/b', 'a::b::c::fn', False),
        ('/', 'a::b::c::fn', False),
        ('/a', 'TopLevel', False),
        ('/Box<int>', 'Box<int>::Get(void)', True),
        ('/Holder<\u2215>', 'Holder</>::Get(void)', True),
        ('/Holder</>', 'Holder</>::Get(void)', False),
    ],
)
def test_is_namespace_folder(
    folder: str, qualified: str, expected: bool
) -> None:
    assert names.is_namespace_folder(folder, qualified, set()) == expected


@pytest.mark.parametrize(
    'name',
    [
        "``ns::outer(void)'::`1'::<lambda_0>::operator()(void)'::`1'::"
        '<lambda_1>::operator()(void)',
        "``ns::local(void)'::`2'::L::run(void)'::`1'::<lambda_1>::"
        'operator()(void)',
        "``ns::stat(void)'::`1'::<lambda_1>::operator()(void)'::`2'::"
        "`dynamic atexit destructor for 'inner''(void)",
    ],
)
def test_a_nested_msvc_local_entity_folds_by_the_outermost_function(
    name: str,
) -> None:
    assert names.folder_path(names.qualify(name), 2, None) == '/ns'


def test_parse_collections_keeps_the_order() -> None:
    collections = names.parse_collections('{"B": "b.*", "A": "a"}')
    assert [collection.folder for collection in collections] == ['B', 'A']
    assert collections[0].pattern.pattern == 'b.*'


@pytest.mark.parametrize(
    'spec',
    [
        'CRT',
        '["CRT"]',
        '{"CRT": 1}',
        '{"": "a"}',
        '{"a/b": "a"}',
        '{".": "a"}',
        '{"..": "a"}',
        '{"CRT": "("}',
    ],
)
def test_parse_collections_refuses(spec: str) -> None:
    with pytest.raises(ValueError):
        names.parse_collections(spec)


@pytest.mark.parametrize(
    ('qualified', 'spec', 'expected'),
    [
        ('a::b::f(void)', '{"L": "a"}', 'L'),
        ('ab::f(void)', '{"L": "a"}', None),
        ('ba::f(void)', '{"L": "a.*"}', None),
        ('b::a::f(void)', '{"L": "a"}', None),
        ('abc::f(void)', '{"A": "a.*", "B": "ab.*"}', 'A'),
        ('abc::f(void)', '{"B": "ab.*", "A": "a.*"}', 'B'),
        ('a::f(void)', '{}', None),
        ('f(void)', '{"L": ".*"}', None),
        (
            'Holder<&(op::operator/(op::X,op::X))>::Get(void)',
            '{"L": "Holder<.*\u2215.*"}',
            'L',
        ),
    ],
)
def test_collection_folder(
    qualified: str, spec: str, expected: Optional[str]
) -> None:
    collections = names.parse_collections(spec)
    assert names.collection_folder(qualified, collections) == expected


@pytest.mark.parametrize(
    ('qualified', 'max_depth', 'expected'),
    [
        ('a::b::c::f(void)', 1, '/L/a'),
        ('a::b::c::f(void)', 2, '/L/a/b'),
        ('f(void)', 2, None),
    ],
)
def test_folder_path_in_a_collection(
    qualified: str, max_depth: int, expected: Optional[str]
) -> None:
    assert names.folder_path(qualified, max_depth, 'L') == expected


@pytest.mark.parametrize(
    ('qualified', 'expected'),
    [
        ('<lambda_01a7098693036236037e7cdb9bca3d73>::operator()', 'Lambdas'),
        ('__crt_stdio_output::peek_va_arg<int>(char *)', 'CRT'),
        (
            '__acrt_stdio_char_traits<char>::'
            'validate_stream_is_ansi_if_required(_iobuf * const)',
            'CRT',
        ),
        ('__scrt_main_policy::set_app_type(void)', 'CRT'),
        ('_LocaleUpdate::~_LocaleUpdate(void)', 'CRT'),
        (
            '_expandlocale_locale_name_cache::commit_locale_name('
            'wchar_t const * const,unsigned __int64)',
            'CRT',
        ),
        (
            '__FrameHandler3::FrameUnwindToState(unsigned __int64 *,'
            '_xDISPATCHER_CONTEXT *,_s_FuncInfo const *,int)',
            'CRT',
        ),
        (
            '__FrameHandler4::ExecutionInCatch('
            '_xDISPATCHER_CONTEXT *,FH4::FuncInfo4 *)',
            'CRT',
        ),
        ('FH4::UWMap4::begin(void)', 'CRT'),
        ('type_info::raw_name(void)', 'CRT'),
        ('UnDecorator::getDecoratedName(void)', 'CRT'),
        ('DName::operator+=(DName const &)', 'CRT'),
        ('DNameNode::DNameNode(void)', 'CRT'),
        ('DNameStatusNode::getString(char *,char *)', 'CRT'),
        ('pDNameNode::pDNameNode(DName *)', 'CRT'),
        ('charNode::raw_length(void)', 'CRT'),
        ('pcharNode::length(void)', 'CRT'),
        ('pairNode::getString(char *,char *)', 'CRT'),
        ('Replicator::Replicator(UnDecorator *)', 'CRT'),
        ('StringLiteral::operator+(int)', 'CRT'),
        ('_HeapManager::Destructor(void)', 'CRT'),
        ('std::terminate(void)', None),
        ("`anonymous namespace'::Hidden::Peek(void)", None),
        ('__gnu_cxx::new_allocator<char>::allocate(ulong,void const*)', None),
    ],
)
def test_the_default_collects_the_msvc_runtime(
    qualified: str, expected: Optional[str]
) -> None:
    assert names.collection_folder(qualified, _DEFAULT_COLLECTIONS) == expected


@pytest.mark.parametrize(
    ('folder', 'qualified', 'collection_folders', 'expected'),
    [
        ('/L/a', 'a::b::f', {'L'}, True),
        ('/L/a/b', 'a::b::f', {'L'}, True),
        ('/L', 'a::b::f', {'L'}, False),
        ('/L/b', 'a::b::f', {'L'}, False),
        ('/L', 'f', {'L'}, False),
        ('/L/a', 'a::b::f', set(), False),
        ('/M/a', 'a::b::f', {'L'}, False),
        ('/L', 'L::f', set(), True),
        ('/L/L', 'L::f', {'L'}, True),
        ('/a/L', 'a::b::f', {'L'}, False),
    ],
)
def test_is_namespace_folder_after_a_collection(
    folder: str, qualified: str, collection_folders: Set[str], expected: bool
) -> None:
    assert (
        names.is_namespace_folder(folder, qualified, collection_folders)
        == expected
    )
