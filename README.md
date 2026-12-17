# namespace_folder

An IDA plugin that keeps functions in folders named after their C++ scope. The
plugin itself, the part that gets installed, is `plugin/`; see
[plugin/README.md](plugin/README.md) for what it does.

## Layout

```
plugin/                      plugin root (ida-plugin.json, LICENSE copy); only this is installed
  namespace_folder_entry.py  entry point: loads the plugin on IDA 9.5+ only
  namespace_folder/
    plugin.py                plugin_t and plugmod: menu actions
    names.py                 folder paths from qualified names (no IDA)
    folders.py               dirtree placement and the whole-database sweep
    hooks_folder.py          rename / create / delete hooks, settings
    hooks_lifecycle.py       hooks status, toggle, start at open, follow undo
tests/                       pytest suite (idalib), never installed
  resources/sample.cc        test program source (build outputs beside it)
scripts/lint.sh              ruff + clang-format gate, shared by the git hook and CI
```

## Set up

```sh
uv sync
git config core.hooksPath .githooks   # run scripts/lint.sh before each commit
```

## Format and lint

```sh
uv run ruff format plugin tests
./scripts/lint.sh
```

## Run the tests

`IDADIR` selects the IDA install. The suite runs under a throwaway `IDAUSR` that
holds only your licence, so no installed plugin loads.

```sh
IDADIR=~/ida-home-9.5 uv run pytest
uv run pytest tests/test_names.py     # no IDA needed
```

## Rebuild the sample

```sh
cd tests/resources
uv run clang-format --style=Google -i sample.cc
g++ -std=c++20 -O0 -o sample.elf sample.cc
g++ -std=c++20 -O0 -g -fdebug-prefix-map=$PWD=. -o sample-debug.elf sample.cc
```

On Windows, run this command from `tests/resources` in an x64 MSVC developer
command prompt.

```bat
cl /std:c++20 /EHsc /Od /Zi /Fesample-msvc.exe sample.cc /link /DEBUG:FULL
```

`sample.elf` and `sample-debug.elf` are committed, built with g++ 11.4 on
x86-64 Linux. `sample-msvc.exe` and `sample-msvc.pdb` are committed, built with
cl 19.44 for x64 and its default static runtime. Update the expected folders
in the tests after a rebuild.

## CI

`.github/workflows/tests.yml` lints and runs the no-IDA tests on pushes and
pull requests to `main`. It runs the full suite on IDA Home 9.5 when these
repository secrets exist:

- `HCLI_API_KEY`: an hcli API key (`hcli auth key create`)
- `IDA_LICENSE_ID`: the IDA Home licence id, e.g. `96-XXXX-XXXX-XX`
