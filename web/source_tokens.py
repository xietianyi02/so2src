"""Lexical boundaries for restricted source edits, independent of AST spelling."""
import re

from source_safety import tokens


def words(raw):
    # Line splicing happens before comments are recognized. Reuse the policy
    # lexer so a hash in a comment, character or raw string stays opaque.
    logical = re.sub(r"\\[ \t]*\n", "", raw.decode().replace("\r\n", "\n").replace("\r", "\n"))
    return tokens(logical)


def has_directive(raw):
    return any(t in {"#", "##", "%:", "??", "_Pragma", "__pragma"} for t in words(raw))
