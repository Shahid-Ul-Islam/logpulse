"""A restricted SQL-like language for querying the local event store.

Supported clauses are SELECT, optional FROM logs, WHERE, GROUP BY, ORDER BY,
and LIMIT. Input is parsed into validated expressions and bound values.
"""

from __future__ import annotations

import math
import re
import sqlite3
from dataclasses import dataclass
from contextlib import contextmanager
from typing import Iterable, Iterator

from .models import JSON, QueryError, normalize_level
from .storage import Store
from .utils import (
    duration, duration_micros, finite_number, from_micros, iso, micros, parse_time, strict_json,
)

FIELDS = {
    "id": "id",
    "timestamp": "ts",
    "source": "source",
    "level": "level",
    "message": "message",
    "status": "status",
    "duration_ms": "duration_ms",
    "attributes": "attributes",
}
AGGREGATES = {"COUNT", "SUM", "AVG", "MIN", "MAX", "PERCENTILE"}
TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<string>'(?:[^']|'')*')|"
    r"(?P<number>[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)|"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_.]*)|(?P<symbol><=|>=|!=|<>|[(),*=<>;])"
)
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_LENGTH = 16_384
MAX_TOKENS = 512


@dataclass(frozen=True, slots=True)
class Token:
    """A lexical token and its offset in the original input."""

    kind: str
    text: str
    offset: int


@dataclass(frozen=True, slots=True)
class Expression:
    """A validated SQL fragment with its bound arguments and result type."""

    sql: str
    args: tuple[object, ...]
    label: str
    kind: str = "plain"
    aggregate: bool = False


@dataclass(frozen=True, slots=True)
class QueryPlan:
    """Compiled SQL and the ordered output schema."""

    sql: str
    args: tuple[object, ...]
    names: tuple[str, ...]
    kinds: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class QueryResult:
    """Materialized result with column names even if no rows matched."""

    columns: tuple[str, ...]
    rows: tuple[dict[str, JSON], ...]


def tokenize(text: str) -> tuple[Token, ...]:
    """Read the query grammar and reject unknown input at its first position."""
    if len(text) > MAX_LENGTH:
        raise QueryError("query is too long")
    result = []
    position = 0
    while position < len(text):
        match = TOKEN.match(text, position)
        if match is None:
            raise QueryError(f"unexpected character at column {position + 1}")
        kind = match.lastgroup
        if kind != "space":
            result.append(Token(kind or "", match[0], position))
            if len(result) > MAX_TOKENS:
                raise QueryError("query has too many tokens")
        position = match.end()
    return (*result, Token("end", "", position))


def percentile(values: Iterable[float], percent: float) -> float | None:
    """Calculate the inclusive percentile by linear interpolation."""
    rank = finite_number(percent)
    if not 0 <= rank <= 100:
        raise ValueError("percentile must be between 0 and 100")
    ordered = sorted(finite_number(value) for value in values)
    if not ordered:
        return None
    return _interpolate(ordered, rank)


def _interpolate(ordered: list[float], percent: float) -> float:
    """Interpolate between adjacent ranks in an already sorted sample."""
    index = (len(ordered) - 1) * (percent / 100)
    lower = math.floor(index)
    upper = math.ceil(index)
    weight = index - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


class _Percentile:
    """SQLite aggregate adapter that skips null and nonnumeric values."""

    def __init__(self) -> None:
        self.values: list[float] = []
        self.rank = 0.0

    def step(self, value: object, rank: float) -> None:
        """Collect one eligible value."""
        self.rank = rank
        if isinstance(value, (int, float)) and math.isfinite(value):
            self.values.append(float(value))

    def finalize(self) -> float | None:
        """Return an interpolated percentile or null for an empty sample."""
        self.values.sort()
        return _interpolate(self.values, self.rank) if self.values else None


class _Parser:
    """Recursive-descent parser for the query grammar."""

    def __init__(self, text: str) -> None:
        self.tokens = tokenize(text)
        self.index = 0

    @property
    def token(self) -> Token:
        """Return the current lookahead token."""
        return self.tokens[self.index]

    def error(self, message: str) -> QueryError:
        """Attach the current input column to a syntax error."""
        return QueryError(f"{message} at column {self.token.offset + 1}")

    def take(self, text: str) -> bool:
        """Consume a matching keyword or punctuation."""
        if self.token.kind in {"name", "symbol"} and self.token.text.upper() == text:
            self.index += 1
            return True
        return False

    def expect(self, text: str) -> None:
        """Require a keyword or punctuation."""
        if not self.take(text):
            raise self.error(f"expected {text}")

    def name(self) -> str:
        """Consume an identifier and canonicalize its case."""
        if self.token.kind != "name":
            raise self.error("expected identifier")
        name = self.token.text
        self.index += 1
        return name

    def literal(self) -> object:
        """Consume a string, bounded integer, real, boolean, or null."""
        token = self.token
        if token.kind == "string":
            self.index += 1
            return token.text[1:-1].replace("''", "'")
        if token.kind == "number":
            self.index += 1
            try:
                if "." in token.text or "e" in token.text.lower():
                    return finite_number(float(token.text))
                value = int(token.text)
                if not -(2**63) <= value < 2**63:
                    raise ValueError("integer is outside SQLite range")
                return value
            except (ValueError, OverflowError) as exc:
                raise QueryError(f"invalid number at column {token.offset + 1}") from exc
        for keyword, value in (("NULL", None), ("TRUE", True), ("FALSE", False)):
            if self.take(keyword):
                return value
        raise self.error("expected literal")

    def field(self, name: str) -> Expression:
        """Resolve a core column or a validated dotted JSON path."""
        base, _, suffix = name.partition(".")
        base = base.lower()
        if base == "attributes" and suffix:
            if not all(NAME.fullmatch(segment) for segment in suffix.split(".")):
                raise self.error("invalid attribute path")
            return Expression(f"json_extract(attributes, '$.{suffix}')", (), name)
        if suffix or base not in FIELDS:
            raise self.error(f"unknown field {name!r}")
        kind = "time" if base == "timestamp" else "json" if base == "attributes" else "plain"
        return Expression(FIELDS[base], (), base, kind)

    def expression(self, *, aggregates: bool = False) -> Expression:
        """Parse a field, time bucket, or permitted aggregate call."""
        name = self.name()
        if not self.take("("):
            return self.field(name)
        function = name.upper()
        if function == "BUCKET":
            width = self.literal()
            self.expect(")")
            try:
                step = duration_micros(duration(width))
                if step >= 2**63:
                    raise ValueError("bucket width exceeds SQLite integer range")
            except (ValueError, OverflowError) as exc:
                raise self.error("invalid bucket duration") from exc
            return Expression(f"lp_bucket(ts, {step})", (), "bucket", "time")
        if function not in AGGREGATES or not aggregates:
            raise self.error(f"unsupported function {name!r}")
        if function == "COUNT" and self.take("*"):
            self.expect(")")
            return Expression("COUNT(*)", (), "count", aggregate=True)
        field = self.expression()
        if function == "PERCENTILE":
            self.expect(",")
            try:
                rank = finite_number(self.literal())
            except (ValueError, OverflowError) as exc:
                raise self.error("invalid percentile") from exc
            if not 0 <= rank <= 100:
                raise self.error("percentile must be between 0 and 100")
            self.expect(")")
            return Expression(f"lp_percentile({field.sql}, ?)", (*field.args, rank),
                              "percentile", aggregate=True)
        self.expect(")")
        kind = field.kind if function in {"MIN", "MAX"} else "plain"
        numeric = f"CASE WHEN typeof({field.sql}) IN ('integer','real') THEN {field.sql} END"
        operand = numeric if function in {"SUM", "AVG"} else field.sql
        return Expression(f"{function}({operand})", field.args, function.lower(), kind, True)

    def comparison(self) -> Expression:
        """Parse a predicate with safe built-in SQL comparison operators."""
        field = self.expression()
        if self.take("IS"):
            negate = self.take("NOT")
            self.expect("NULL")
            clause = "IS NOT NULL" if negate else "IS NULL"
            return Expression(f"{field.sql} {clause}", field.args, "")
        operator = self.token.text.upper()
        if operator not in {"=", "!=", "<>", "<", ">", "<=", ">=", "LIKE", "CONTAINS"}:
            raise self.error("expected comparison operator")
        self.expect(operator)
        value = self.literal()
        if value is None:
            raise self.error("use IS NULL or IS NOT NULL with null")
        if operator in {"LIKE", "CONTAINS"}:
            if not isinstance(value, str):
                raise self.error(f"{operator} requires a string")
            if operator == "CONTAINS":
                return Expression(f"instr({field.sql}, ?) > 0", (*field.args, value), "")
        elif field.kind == "time":
            try:
                value = micros(parse_time(value))
            except (ValueError, OverflowError) as exc:
                raise self.error("invalid timestamp literal") from exc
        elif field.label == "level" and isinstance(value, str):
            value = normalize_level(value)
        return Expression(f"{field.sql} {operator} ?", (*field.args, value), "")

    def predicate(self, depth: int = 0) -> Expression:
        """Parse NOT and parenthesized groups with a bounded nesting depth."""
        if depth >= 32:
            raise self.error("predicate nesting is too deep")
        if self.take("NOT"):
            operand = self.predicate(depth + 1)
            return Expression(f"NOT ({operand.sql})", operand.args, "")
        if self.take("("):
            operand = self.logic(depth + 1)
            self.expect(")")
            return Expression(f"({operand.sql})", operand.args, "")
        return self.comparison()

    def conjunction(self, depth: int) -> Expression:
        """Combine predicates with AND."""
        parts = [self.predicate(depth)]
        while self.take("AND"):
            parts.append(self.predicate(depth))
        return self.join(parts, " AND ")

    def logic(self, depth: int = 0) -> Expression:
        """Combine conjunctions with OR."""
        parts = [self.conjunction(depth)]
        while self.take("OR"):
            parts.append(self.conjunction(depth))
        return self.join(parts, " OR ")

    @staticmethod
    def join(parts: list[Expression], separator: str) -> Expression:
        """Join generated SQL and preserve bind parameter order."""
        return Expression(
            separator.join(part.sql for part in parts),
            tuple(arg for part in parts for arg in part.args),
            "",
        )

    def projections(self) -> tuple[list[Expression], list[str]]:
        """Read expressions and check output column names for collisions."""
        if self.take("*"):
            return [self.field(name) for name in FIELDS], list(FIELDS)
        expressions = []
        names = []
        while True:
            expression = self.expression(aggregates=True)
            alias = self.name() if self.take("AS") else expression.label
            if alias.lower() in {name.lower() for name in names}:
                raise self.error(f"duplicate output name {alias!r}")
            expressions.append(expression)
            names.append(alias)
            if not self.take(","):
                return expressions, names

    def groups(self, selected: list[Expression], names: list[str]) -> list[Expression]:
        """Read GROUP BY expressions and resolve supported output aliases."""
        groups = []
        if self.take("GROUP"):
            self.expect("BY")
            while True:
                token = self.token.text
                aliases = {name.lower(): item for name, item in zip(names, selected)}
                if token.lower() in aliases and self.tokens[self.index + 1].text != "(":
                    group = aliases[self.name().lower()]
                else:
                    group = self.expression()
                if group.aggregate:
                    raise self.error("cannot group by an aggregate")
                groups.append(group)
                if not self.take(","):
                    break
        if groups or any(item.aggregate for item in selected):
            grouped_sql = {group.sql for group in groups}
            if any(not item.aggregate and item.sql not in grouped_sql for item in selected):
                raise self.error("every nonaggregate output must appear in GROUP BY")
        return groups

    def ordering(self, names: list[str]) -> list[str]:
        """Compile ORDER BY output names to safe positional references."""
        if not self.take("ORDER"):
            return []
        self.expect("BY")
        positions = {name.lower(): index for index, name in enumerate(names, 1)}
        keys = []
        while True:
            name = self.name().lower()
            if name not in positions:
                raise self.error(f"unknown output name {name!r}")
            descending = self.take("DESC")
            if not descending:
                self.take("ASC")
            keys.append(f"{positions[name]} {'DESC' if descending else 'ASC'}")
            if not self.take(","):
                return keys

    def compile(self) -> QueryPlan:
        """Compile exactly one read-only query."""
        self.expect("SELECT")
        selected, names = self.projections()
        if self.take("FROM"):
            self.expect("LOGS")
        condition = self.logic() if self.take("WHERE") else None
        groups = self.groups(selected, names)
        ordering = self.ordering(names)
        limit = None
        if self.take("LIMIT"):
            limit = self.literal()
            if type(limit) is not int or limit < 0:
                raise self.error("LIMIT must be a nonnegative integer")
        self.take(";")
        if self.token.kind != "end":
            raise self.error("unexpected token")
        select_sql = self.join(selected, ", ")
        sql = f"SELECT {select_sql.sql} FROM events"
        args = select_sql.args
        if condition is not None:
            sql += f" WHERE {condition.sql}"
            args += condition.args
        if groups:
            group_sql = self.join(groups, ", ")
            sql += f" GROUP BY {group_sql.sql}"
            args += group_sql.args
        if ordering:
            sql += " ORDER BY " + ", ".join(ordering)
        elif not groups and not any(item.aggregate for item in selected):
            sql += " ORDER BY ts, id"
        elif groups:
            sql += " ORDER BY " + ", ".join(group.sql for group in groups)
        if limit is not None:
            sql += " LIMIT ?"
            args += (limit,)
        return QueryPlan(sql, args, tuple(names), tuple(item.kind for item in selected))


def compile_query(text: str) -> QueryPlan:
    """Translate an input query to SQLite SQL and separate bind parameters."""
    return _Parser(text).compile()


def _bucket(value: int, step: int) -> int:
    """Floor an SQLite microsecond timestamp to the requested bucket."""
    return value // step * step


def _decode_rows(cursor: sqlite3.Cursor, plan: QueryPlan) -> Iterator[dict[str, JSON]]:
    """Convert time and JSON projections while streaming the cursor."""
    for record in cursor:
        result = {}
        for name, kind, value in zip(plan.names, plan.kinds, record):
            if value is not None and kind == "time":
                value = iso(from_micros(value))
            elif value is not None and kind == "json":
                value = strict_json(value)
            if isinstance(value, float) and not math.isfinite(value):
                raise QueryError(f"column {name!r} exceeded the finite numeric range")
            result[name] = value
        yield result


@contextmanager
def stream_query(
    store: Store, text: str | QueryPlan,
) -> Iterator[tuple[tuple[str, ...], Iterator[dict[str, JSON]]]]:
    """Open a cursor for a query and close it when the consumer exits.

    Supply text for parsing or a plan previously returned by compile_query.
    Result rows are valid to consume only within the context manager.
    """
    plan = compile_query(text) if isinstance(text, str) else text
    try:
        cursor = store.connection.execute(plan.sql, plan.args)
        try:
            yield plan.names, _decode_rows(cursor, plan)
        finally:
            cursor.close()
    except (sqlite3.Error, OverflowError) as exc:
        raise QueryError(f"query execution failed: {exc}") from exc


def execute(store: Store, text: str) -> QueryResult:
    """Run a restricted query and materialize JSON-ready output."""
    with stream_query(store, text) as (columns, rows):
        return QueryResult(columns, tuple(rows))


def register_query_functions(connection: sqlite3.Connection) -> None:
    """Install query extensions once on a newly opened SQLite connection."""
    connection.create_function("lp_bucket", 2, _bucket, deterministic=True)
    connection.create_aggregate("lp_percentile", 2, _Percentile)
