"""Split overlong Python literals into adjacent literals of the same value."""

import ast
import io
import json
import subprocess
import sys
import tokenize
from collections import defaultdict
from itertools import accumulate
from pathlib import Path


def literal_parts(value, width):
    """Fit rendered literals within width, preferring breaks at spaces."""
    quote_overhead = 3 if isinstance(value, bytes) else 2
    space = b" " if isinstance(value, bytes) else " "
    start = 0
    while start < len(value):
        chunk = value[start : start + width - quote_overhead]
        end = len(chunk)
        while len(repr(chunk[:end])) > width:
            end -= 1
        if start + end < len(value):
            space_index = chunk.rfind(space, 1, end)
            if space_index != -1:
                end = space_index + 1
        yield repr(chunk[:end])
        start += end


def string_literals(tree):
    nodes = [tree]
    while nodes:
        node = nodes.pop()
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            yield node
        elif not isinstance(node, ast.JoinedStr):
            # The literal segments of an f-string have no separate source spans.
            nodes.extend(ast.iter_child_nodes(node))


def wrap_file(path, limits):
    original = path.read_bytes()
    encoding, _ = tokenize.detect_encoding(io.BytesIO(original).readline)
    # AST columns are UTF-8 byte offsets, even for files with another encoding.
    source = original.decode(encoding).encode("utf-8")
    lines = source.splitlines(keepends=True)
    offsets = list(accumulate(map(len, lines), initial=0))
    tree = ast.parse(source.decode("utf-8"), type_comments=True)
    edits = []
    for literal in string_literals(tree):
        line_limits = [
            limits[row]
            for row in range(literal.lineno, literal.end_lineno + 1)
            if row in limits
        ]
        if not line_limits or not literal.value:
            continue

        line = lines[literal.lineno - 1]
        leading = line[: len(line) - len(line.lstrip(b" \t"))].decode("ascii")
        indent = leading + "    "
        width = min(line_limits) - len(indent.expandtabs(8))
        if width < 12:
            continue

        start = offsets[literal.lineno - 1] + literal.col_offset
        end = offsets[literal.end_lineno - 1] + literal.end_col_offset
        original_literal = source[start:end].decode("utf-8")
        tokens = tokenize.generate_tokens(
            io.StringIO(f"({original_literal}\n)").readline
        )
        if any(token.type == tokenize.COMMENT for token in tokens):
            continue

        parts = list(literal_parts(literal.value, width))
        if len(parts) == 1 and literal.lineno == literal.end_lineno:
            continue

        newline = "\r\n" if line.endswith(b"\r\n") else "\n"
        replacement = newline.join(
            ["(", *(indent + part for part in parts), leading + ")"]
        )
        edits.append((start, end, replacement.encode("utf-8")))

    if not edits:
        return
    for start, end, replacement in sorted(edits, reverse=True):
        source = source[:start] + replacement + source[end:]

    updated = source.decode("utf-8")
    if ast.dump(ast.parse(updated, type_comments=True)) != ast.dump(tree):
        raise ValueError(f"String wrapping changed the syntax tree of {path}")
    path.write_bytes(updated.encode(encoding))
    print(f"Wrapped long strings in {path}")


def main(paths):
    lint = subprocess.run(
        ["ruff", "check", "--no-fix", "--select", "E501", "--format", "json", *paths],
        capture_output=True,
        text=True,
    )
    if lint.returncode not in (0, 1):
        sys.stderr.write(lint.stderr)
        return lint.returncode

    limits_by_path = defaultdict(dict)
    for diagnostic in json.loads(lint.stdout):
        location = diagnostic["location"]
        limits_by_path[Path(diagnostic["filename"])][location["row"]] = (
            location["column"] - 1
        )
    for path, limits in limits_by_path.items():
        wrap_file(path, limits)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
