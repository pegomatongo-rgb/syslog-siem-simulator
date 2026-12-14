"""A small Lucene / Kibana-style query language, compiled to parameterized SQL.

    failed password                    words anywhere in the log line (full-text, SQLite FTS5)
    "failed password"   fail*          exact phrase / word prefix
    service:sshd   host:web*           field equals (case-insensitive), with * and ? wildcards
    src:203.0.113.0/24                 IP inside a CIDR range
    severity:<=3   port:[1 TO 1024]    comparisons and ranges on numbers
    malicious:true AND NOT user:root   AND, OR, NOT (or a leading -), and parentheses

Safety: field names come from a fixed whitelist and every value is a bound parameter, so input
never becomes SQL. Full-text terms are always quoted, so FTS5 operators in the input are inert.
"""
import ipaddress
import re
from dataclasses import dataclass

from app.parser import FACILITIES, SEVERITIES

MAX_QUERY_LENGTH = 500
MAX_DEPTH = 20
MAX_CLAUSES = 40


class QueryError(ValueError):
    """The query couldn't be understood. The message is written for the person searching."""


@dataclass(frozen=True)
class _Field:
    columns: tuple[str, ...]
    kind: str  # text | str | ip | int | severity | facility | bool
    help: str


FIELDS = {
    "message": _Field((), "text", "Full-text search in the whole log line (same as typing words)"),
    "host": _Field(("logs.hostname",), "str", "Hostname from the syslog header"),
    "service": _Field(("logs.service",), "str", "Program name, e.g. sshd, nginx, kernel"),
    "src": _Field(("logs.source_ip",), "ip", "Source IP found in the message (IP, CIDR or 10.0.*)"),
    "dst": _Field(("logs.dest_ip",), "ip", "Destination IP found in the message"),
    "ip": _Field(("logs.source_ip", "logs.dest_ip"), "ip", "Source or destination IP"),
    "sender": _Field(("logs.sender_ip",), "ip", "Device that sent the syslog packet"),
    "user": _Field(("logs.username",), "str", "Username found in the message"),
    "port": _Field(("logs.port",), "int", "Port found in the message"),
    "event": _Field(("logs.event_type",), "str",
                    "auth_failure, auth_success, connection_blocked or http_request"),
    "severity": _Field(("logs.severity",), "severity",
                       "0-7 or emerg, alert, crit, err, warning, notice, info, debug (lower = worse)"),
    "facility": _Field(("logs.facility",), "facility", "0-23 or a name such as auth, kern, local0"),
    "malicious": _Field(("logs.is_malicious",), "bool", "true if an IP is on a threat-intel list"),
    "score": _Field(("logs.threat_score",), "int", "Threat score 0-100"),
    "intel": _Field(("logs.threat_source",), "str", "Which source matched, e.g. blocklist:local*"),
    "country": _Field(("logs.country",), "str", "Country code reported by AbuseIPDB"),
    "pid": _Field(("logs.pid",), "int", "Process ID"),
    "parsed": _Field(("logs.parsed",), "bool", "false for lines that matched no syslog format"),
}
ALIASES = {
    "msg": "message", "raw": "message", "hostname": "host", "app": "service", "program": "service",
    "source_ip": "src", "src_ip": "src", "dest_ip": "dst", "dst_ip": "dst", "sender_ip": "sender",
    "username": "user", "event_type": "event", "sev": "severity", "threat": "malicious",
    "is_malicious": "malicious", "threat_score": "score",
}
FIELD_HELP = [{"name": name, "help": field.help} for name, field in FIELDS.items()]

_SEVERITY_NAMES = {name: number for number, name in enumerate(SEVERITIES)} | {
    "emergency": 0, "panic": 0, "critical": 2, "error": 3, "warn": 4, "information": 6,
    "informational": 6,
}
_FACILITY_NAMES = {name: number for number, name in enumerate(FACILITIES)}
_BOOLEANS = {"true": 1, "yes": 1, "1": 1, "false": 0, "no": 0, "0": 0}

_FIELD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*):")
_WORD_RE = re.compile(r'[^\s()"]+')
_PHRASE_RE = re.compile(r'"((?:[^"\\]|\\.)*)"(\*?)')
_RANGE_RE = re.compile(r"([\[{])\s*(\S+)\s+(?i:TO)\s+(\S+?)\s*([\]}])")


@dataclass
class _Token:
    kind: str  # ( ) AND OR NOT TERM FIELD
    text: str = ""
    phrase: bool = False
    prefix: bool = False
    field: str = ""
    op: str = "="  # = > >= < <= range
    high: str = ""
    low_inclusive: bool = True
    high_inclusive: bool = True


def _unescape(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _read_value(query: str, i: int, field: str) -> tuple[_Token, int]:
    if i >= len(query) or query[i].isspace() or query[i] in "()":
        raise QueryError(f"Missing a value after '{field}:'.")
    if query[i] == '"':
        match = _PHRASE_RE.match(query, i)
        if not match:
            raise QueryError("A quote in the query is never closed.")
        return _Token("FIELD", _unescape(match.group(1)), phrase=True, field=field), match.end()
    if query[i] in "[{":
        match = _RANGE_RE.match(query, i)
        if not match:
            raise QueryError(f"Write ranges like {field}:[1 TO 1024] (use * for an open end).")
        return _Token("FIELD", match.group(2), field=field, op="range", high=match.group(3),
                      low_inclusive=match.group(1) == "[",
                      high_inclusive=match.group(4) == "]"), match.end()
    for op in (">=", "<=", ">", "<"):
        if query.startswith(op, i):
            match = _WORD_RE.match(query, i + len(op))
            if not match:
                raise QueryError(f"Missing a number after '{field}:{op}'.")
            return _Token("FIELD", match.group(0), field=field, op=op), match.end()
    match = _WORD_RE.match(query, i)
    return _Token("FIELD", match.group(0), field=field), match.end()


def _tokenize(query: str) -> list[_Token]:
    tokens, i = [], 0
    while i < len(query):
        char = query[i]
        if char.isspace():
            i += 1
        elif char in "()":
            tokens.append(_Token(char))
            i += 1
        elif char == "-" and i + 1 < len(query) and not query[i + 1].isspace():
            tokens.append(_Token("NOT"))
            i += 1
        elif char == '"':
            match = _PHRASE_RE.match(query, i)
            if not match:
                raise QueryError("A quote in the query is never closed.")
            tokens.append(_Token("TERM", _unescape(match.group(1)), phrase=True,
                                 prefix=bool(match.group(2))))
            i = match.end()
        else:
            field_match = _FIELD_RE.match(query, i)
            word = _WORD_RE.match(query, i).group(0)
            if field_match:
                name = field_match.group(1).lower()
                name = ALIASES.get(name, name)
                if name in FIELDS:
                    token, i = _read_value(query, field_match.end(), name)
                    tokens.append(token)
                    continue
                if not _is_ip(word):  # IPv6 like fe80::1 looks like "field:", so let it through
                    raise QueryError(f"Unknown field '{field_match.group(1)}'. "
                                     f"Available fields: {', '.join(FIELDS)}.")
            i += len(word)
            keyword = word.upper()
            if keyword in ("AND", "&&"):
                tokens.append(_Token("AND"))
            elif keyword in ("OR", "||"):
                tokens.append(_Token("OR"))
            elif keyword in ("NOT", "!"):
                tokens.append(_Token("NOT"))
            else:
                prefix = word.endswith("*") and word != "*"
                tokens.append(_Token("TERM", word.rstrip("*") if prefix else word, prefix=prefix))
    return tokens


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return escaped.replace("*", "%").replace("?", "_")


class _Compiler:
    def __init__(self, tokens: list[_Token]):
        self.tokens = tokens
        self.pos = 0
        self.params: dict = {}
        self.clauses = 0

    # -- helpers -------------------------------------------------------------------------------
    def _peek(self) -> _Token | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> _Token | None:
        token = self._peek()
        self.pos += 1
        return token

    def _bind(self, value) -> str:
        name = f"q{len(self.params)}"
        self.params[name] = value
        return f":{name}"

    def _new_clause(self) -> None:
        self.clauses += 1
        if self.clauses > MAX_CLAUSES:
            raise QueryError(f"The query has too many conditions (max {MAX_CLAUSES}).")

    @staticmethod
    def _check_depth(depth: int) -> None:
        if depth > MAX_DEPTH:
            raise QueryError("The query is nested too deeply.")

    # -- grammar: or_expr := and_expr (OR and_expr)* ; and_expr := not_expr ([AND] not_expr)* --
    def compile(self) -> str:
        sql = self._or(0)
        if self._peek() is not None:
            raise QueryError("There is a ')' without a matching '('.")
        return sql

    def _or(self, depth: int) -> str:
        parts = [self._and(depth)]
        while (token := self._peek()) and token.kind == "OR":
            self._take()
            parts.append(self._and(depth))
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

    def _and(self, depth: int) -> str:
        parts = [self._not(depth)]
        while (token := self._peek()) and token.kind not in ("OR", ")"):
            if token.kind == "AND":
                self._take()
            parts.append(self._not(depth))
        return parts[0] if len(parts) == 1 else "(" + " AND ".join(parts) + ")"

    def _not(self, depth: int) -> str:
        token = self._peek()
        if token and token.kind == "NOT":
            self._take()
            self._check_depth(depth + 1)
            return f"NOT ({self._not(depth + 1)})"
        return self._primary(depth)

    def _primary(self, depth: int) -> str:
        token = self._take()
        if token is None:
            raise QueryError("The query ends too early. Is there an AND, OR or NOT with nothing after it?")
        if token.kind == "(":
            self._check_depth(depth + 1)
            inner = self._or(depth + 1)
            closing = self._take()
            if closing is None or closing.kind != ")":
                raise QueryError("A '(' in the query is never closed.")
            return f"({inner})"
        if token.kind == "TERM":
            return self._text(token.text, token.prefix)
        if token.kind == "FIELD":
            return self._field(token)
        raise QueryError(f"Unexpected '{token.kind}' in the query.")

    # -- conditions --------------------------------------------------------------------------
    def _text(self, text: str, prefix: bool = False) -> str:
        if text == "*":
            return "1=1"
        if not re.search(r"\w", text):
            raise QueryError(f"Nothing to search for in {text!r}: a search term needs letters or digits.")
        self._new_clause()
        fts_query = '"' + text.replace('"', '""') + '"' + ("*" if prefix else "")
        return f"logs.id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH {self._bind(fts_query)})"

    def _field(self, token: _Token) -> str:
        field = FIELDS[token.field]
        if field.kind == "text":
            if token.op != "=":
                raise QueryError(f"'{token.field}' is full-text: use {token.field}:word or {token.field}:\"a phrase\".")
            return self._text(token.text, prefix=False)
        self._new_clause()
        conditions = [self._column(column, field.kind, token) for column in field.columns]
        return conditions[0] if len(conditions) == 1 else "(" + " OR ".join(conditions) + ")"

    def _column(self, column: str, kind: str, token: _Token) -> str:
        value, name = token.text, token.field
        if token.op == "=" and value == "*" and not token.phrase:
            return f"{column} IS NOT NULL"
        if kind == "bool":
            if token.op != "=" or value.lower() not in _BOOLEANS:
                raise QueryError(f"Use {name}:true or {name}:false.")
            return f"COALESCE({column}, 0) = {self._bind(_BOOLEANS[value.lower()])}"
        if kind in ("str", "ip"):
            if token.op != "=":
                raise QueryError(f"'{name}' is text, so it can't use ranges or < >. Try {name}:value "
                                 f"or a wildcard like {name}:abc*.")
            if not token.phrase and ("*" in value or "?" in value):
                return f"({column} IS NOT NULL AND {column} LIKE {self._bind(_like_pattern(value))} ESCAPE '\\')"
            if kind == "ip":
                return self._ip(column, value)
            return f"({column} IS NOT NULL AND {column} = {self._bind(value)} COLLATE NOCASE)"
        # Numbers: int, severity, facility
        if token.op == "range":
            bounds = []
            if token.text != "*":
                bounds.append(f"{column} {'>=' if token.low_inclusive else '>'} "
                              f"{self._bind(self._number(kind, token.text, name))}")
            if token.high != "*":
                bounds.append(f"{column} {'<=' if token.high_inclusive else '<'} "
                              f"{self._bind(self._number(kind, token.high, name))}")
            return "(" + " AND ".join([f"{column} IS NOT NULL", *bounds]) + ")"
        return f"({column} IS NOT NULL AND {column} {token.op} {self._bind(self._number(kind, value, name))})"

    def _ip(self, column: str, value: str) -> str:
        if "/" in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError:
                raise QueryError(f"'{value}' is not a valid IP range. Example: 10.0.0.0/8.") from None
            return f"ip_in_network({column}, {self._bind(str(network))}) = 1"
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise QueryError(f"'{value}' is not a valid IP address. For several addresses use a "
                             "range (10.0.0.0/8) or a wildcard (10.0.*).") from None
        return f"({column} IS NOT NULL AND {column} = {self._bind(str(address))})"

    @staticmethod
    def _number(kind: str, value: str, name: str) -> int:
        lowered = value.lower()
        if kind == "severity" and lowered in _SEVERITY_NAMES:
            return _SEVERITY_NAMES[lowered]
        if kind == "facility" and lowered in _FACILITY_NAMES:
            return _FACILITY_NAMES[lowered]
        try:
            number = int(value)
        except ValueError:
            hint = {"severity": " or a severity name like err", "facility": " or a facility name like auth"}
            raise QueryError(f"'{value}' is not a number for '{name}'. Use a whole number"
                             f"{hint.get(kind, '')}.") from None
        if not -(2**63) < number < 2**63:
            raise QueryError(f"'{value}' is too large for '{name}'.")
        return number


def compile_query(query: str) -> tuple[str, dict]:
    """Turn a search string into (SQL condition on the logs table, bound parameters)."""
    query = (query or "").strip()
    if len(query) > MAX_QUERY_LENGTH:
        raise QueryError(f"The query is too long (max {MAX_QUERY_LENGTH} characters).")
    if query in ("", "*"):
        return "1=1", {}
    compiler = _Compiler(_tokenize(query))
    return compiler.compile(), compiler.params
