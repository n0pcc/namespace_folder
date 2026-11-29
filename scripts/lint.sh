#!/bin/sh
# The formatting and lint gate shared by the pre-commit hook and CI.
set -e
cd "$(dirname "$0")/.."
uv run --frozen ruff format --diff plugin tests
uv run --frozen ruff check plugin tests
uv run --frozen clang-format --style=Google --dry-run --Werror tests/resources/sample.cc
