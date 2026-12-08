"""A small nginx config reader, enough to walk `nginx -T` output.

`nginx -T` prints every file it read, each headed by
`# configuration file <path>:`. Includes are not inlined, so we parse each
file separately and expand `include` directives ourselves, starting from the
first (main) file.
"""

import os
import re

FILE_HEADER = re.compile(r"^# configuration file (.+):$", re.M)


class Directive:
    __slots__ = ("name", "args", "block", "file")

    def __init__(self, name, args, block=None, file=None):
        self.name = name
        self.args = args
        self.block = block  # list of Directive, or None for a simple directive
        self.file = file

    def __repr__(self):
        return "Directive(%r, %r, block=%s)" % (
            self.name, self.args, None if self.block is None else len(self.block))


def split_dump(dump_text):
    """-> ordered list of (path, text) for each file in `nginx -T` output."""
    parts = FILE_HEADER.split(dump_text)
    # parts = [preamble, path1, text1, path2, text2, ...]
    # Drop the newline that ends the header line, so offsets map to file lines.
    return [(parts[i], parts[i + 1][1:] if parts[i + 1].startswith("\n") else parts[i + 1])
            for i in range(1, len(parts) - 1, 2)]


def tokenize(text):
    """Yield tokens: words (quotes removed), '{', '}', ';'."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif c in "{};":
            yield c
            i += 1
        elif c in "\"'":
            j, buf = i + 1, []
            while j < n and text[j] != c:
                if text[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(text[j])
                j += 1
            yield "".join(buf)
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "{};":
                if text[j] == "$" and j + 1 < n and text[j + 1] == "{":
                    k = text.find("}", j)
                    j = n if k < 0 else k + 1
                    continue
                j += 1
            yield text[i:j]
            i = j


def parse(text, file=None):
    """Parse one file's text into a list of Directive. Tolerates bad nesting."""
    stack = [[]]
    words = []
    for tok in tokenize(text):
        if tok == ";":
            if words:
                stack[-1].append(Directive(words[0], words[1:], None, file))
            words = []
        elif tok == "{":
            d = Directive(words[0] if words else "", words[1:], [], file)
            stack[-1].append(d)
            stack.append(d.block)
            words = []
        elif tok == "}":
            if len(stack) > 1:
                stack.pop()
            words = []
        else:
            words.append(tok)
    return stack[0]


def glob_match(path, pattern):
    """Shell/nginx glob match where `*` and `?` never cross a `/` (unlike fnmatch)."""
    regex, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            regex.append("[^/]*")
        elif c == "?":
            regex.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j < 0:
                regex.append(re.escape(c))
            else:
                body = pattern[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                regex.append("[%s]" % body.replace("\\", "\\\\"))
                i = j
        else:
            regex.append(re.escape(c))
        i += 1
    return re.fullmatch("".join(regex), path) is not None


def resolve(path, prefix):
    if os.path.isabs(path):
        return path
    return os.path.normpath(os.path.join(prefix, path))


def load_tree(dump_text, prefix=None):
    """Parse `nginx -T` output into the main file's tree with includes expanded.

    `prefix` resolves relative include paths; defaults to the main file's dir.
    """
    files = split_dump(dump_text)
    if not files:
        return []
    parsed = {path: parse(text, path) for path, text in files}
    main = files[0][0]
    if prefix is None:
        prefix = os.path.dirname(main)

    def expand(directives, depth):
        result = []
        for d in directives:
            if d.name == "include" and d.block is None and d.args and depth < 20:
                pattern = resolve(d.args[0], prefix)
                for path in sorted(parsed):
                    if glob_match(path, pattern):
                        result.extend(expand(parsed[path], depth + 1))
            elif d.block is not None:
                result.append(Directive(d.name, d.args, expand(d.block, depth), d.file))
            else:
                result.append(d)
        return result

    return expand(parsed[main], 0)


def find(directives, name):
    return [d for d in directives if d.name == name]


def http_servers(tree):
    """-> list of (http_directive, server_directive) for every http server."""
    out = []
    for http in find(tree, "http"):
        for server in find(http.block, "server"):
            out.append((http, server))
    return out
