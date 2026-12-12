"""
Idempotent migration helpers.

The project database on the Kali machine was created with
Base.metadata.create_all() and then altered by hand, so its exact shape
is not known in advance. These helpers only ADD what is missing; they
never drop or rewrite existing tables, columns or data.
"""

import sqlalchemy as sa
from alembic import op


def _inspector():
    return sa.inspect(op.get_bind())


def has_table(name: str) -> bool:
    return name in _inspector().get_table_names()


def has_column(table: str, column: str) -> bool:
    return column in {c["name"] for c in _inspector().get_columns(table)}


def has_index(table: str, index: str) -> bool:
    return index in {i["name"] for i in _inspector().get_indexes(table)}


def add_column_if_missing(table: str, column: sa.Column):
    if not has_column(table, column.name):
        op.add_column(table, column)


def create_index_if_missing(name: str, table: str, columns: list[str], unique: bool = False):
    if not has_index(table, name):
        op.create_index(name, table, columns, unique=unique)
