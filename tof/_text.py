"""Lexing and quoting shared by the parser, the emitter, and the row tables. No format semantics live here."""

from __future__ import annotations


class TofParseError(ValueError):
    def __init__(self, line_no: int, message: str) -> None:
        self.line_no = line_no
        super().__init__(f"line {line_no}: {message}")


class _Tokens:
    def __init__(self, line_no: int, raw: str = "", tokens: list[str] | None = None) -> None:
        self.line_no = line_no
        self.raw = raw
        self.tokens = _lex(line_no, raw) if tokens is None else tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self) -> str:
        if self.pos >= len(self.tokens):
            raise TofParseError(self.line_no, "unexpected end of line")
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, keyword: str) -> None:
        tok = self.next()
        if tok != keyword:
            raise TofParseError(self.line_no, f"expected '{keyword}', got '{tok}'")

    def remaining(self) -> list[str]:
        rest = self.tokens[self.pos :]
        self.pos = len(self.tokens)
        return rest


def _lex(line_no: int, raw: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if c in " \t":
            i += 1
            continue
        if c == '"':
            i += 1
            buf: list[str] = []
            while i < n:
                ch = raw[i]
                if ch == "\\" and i + 1 < n:
                    nxt = raw[i + 1]
                    buf.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, nxt))
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                buf.append(ch)
                i += 1
            else:
                raise TofParseError(line_no, "unterminated quoted string")
            tokens.append("\0STR\0" + "".join(buf))
            continue
        start = i
        while i < n and raw[i] not in " \t":
            i += 1
        tokens.append(raw[start:i])
    return tokens


def _unquote(token: str) -> str:
    if token.startswith("\0STR\0"):
        return token[len("\0STR\0") :]
    return token


def _is_quoted(token: str) -> bool:
    return token.startswith("\0STR\0")


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")


def _quote(value: str) -> str:
    if value == "" or any(c in value for c in ' \t"@-'):
        return f'"{_escape(value)}"'
    return value


def _quote_path(value: str) -> str:
    if value == "" or any(c in value for c in ' \t"@'):
        return f'"{_escape(value)}"'
    return value


def _quote_always(value: str) -> str:
    return f'"{_escape(value)}"'


def _hex(value: int, width_bits: int = 32) -> str:
    nibbles = max(1, (width_bits + 3) // 4)
    if value < 0:
        value &= (1 << (nibbles * 4)) - 1
    return f"0x{value:0{nibbles}x}"
