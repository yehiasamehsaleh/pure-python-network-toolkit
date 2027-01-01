#!/usr/bin/env python3
"""Draw a network diagram from a text description. Standard library only.

The input is a YAML document placed on a grid. Top-level keys:

  diagram       columns, rows, fill, gridLines, margins (top/right/bottom/left),
                aspectRatio "W:H", groupPadding
  title         text, subText, author, company, date, version, color, fill,
                stroke, type ("box" or "bar"), heightPercentage
  icons         a mapping; each key is the default label. Per icon: x and y as
                grid coordinates (an absolute integer, or "+n" / "-n" in quotes,
                measured from the previous icon), w and h in grid cells (default 1), text,
                color, fill, stroke, iconFamily and icon (shown as a small
                caption, as no icon artwork is bundled), textLocation
  notes         a mapping; each note: x, y, w, h, text, color, fill, stroke,
                xAlign, yAlign
  connections   a list; each has endpoints with exactly two references to icon,
                note or group keys, each optionally followed by ":portlabel";
                curve (curveLinear, curveStep, curveStepAfter, curveStepBefore),
                color, stroke, strokeWidth, strokeDashArray, lineStyle
                (solid/dashed/dotted), and labels as a list of
                {text, position start|middle|end} or the single form
                label + labelPosition
  groups        a list; each: name, members (icon or group keys, nesting
                allowed), color, fill, stroke, textLocation. A group is the
                smallest rectangle around its members plus padding; a connection
                endpoint that names a group draws a line to every member.

Any other top-level key is a reusable block of defaults, pulled in elsewhere
with a "<<: *anchor" merge.

The YAML reader covers only the subset these documents use: block mappings and
block sequences by indentation, flow mappings {a: b}, flow sequences [a, b],
plain, single-quoted and double-quoted scalars, integers, floats, booleans,
comments, anchors (&name), aliases (*name) and the merge key "<<: *name".
Anything outside that subset (tags, more than one document, the block scalars
| and >, complex keys) is reported as an error with its line number.

Output:
  --svg FILE    write a self-contained SVG picture (never replaces a file)
  --json        print the parsed and resolved document
  --check       validate only, print findings
  --selftest    run the built-in tests

Colour values accept a colour name made of letters, "none", or a #hex form, and
nothing else, so a value can never inject markup. Every label is escaped.
Unknown keys inside a known section are reported as warnings on standard error.
A connection that names a key that does not exist is an error.

Exit status: 0 normally, 1 for a bad document or a write that failed, 2 for a
usage error.
"""
import argparse
import collections
import contextlib
import html
import io
import json
import os
import re
import sys

MAX_NODES = 100000    # a ceiling on nodes produced by alias expansion
MAX_DEPTH = 60        # a ceiling on alias nesting depth

Line = collections.namedtuple("Line", "lineno indent content")

RE_COLOR = re.compile(r"^(?:[A-Za-z]+|#[0-9A-Fa-f]{3,8})$")
RE_DASH = re.compile(r"^[0-9.,\s]+$")
RE_INT = re.compile(r"^[-+]?\d+$")
RE_FLOAT = re.compile(r"^[-+]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][-+]?\d+)?$")

KNOWN_TOP = ("diagram", "title", "icons", "notes", "connections", "groups")
KEYS_DIAGRAM = {"columns", "rows", "fill", "gridLines", "margins", "aspectRatio", "groupPadding"}
KEYS_TITLE = {"text", "subText", "author", "company", "date", "version", "color", "fill",
              "stroke", "logoFill", "type", "heightPercentage"}
KEYS_ICON = {"x", "y", "w", "h", "text", "color", "fill", "stroke", "iconFamily", "icon",
             "iconFill", "iconStroke", "textLocation"}
KEYS_NOTE = {"x", "y", "w", "h", "text", "color", "fill", "stroke", "xAlign", "yAlign"}
KEYS_CONN = {"endpoints", "curve", "color", "stroke", "strokeWidth", "strokeDashArray",
             "lineStyle", "labels", "label", "labelPosition"}
KEYS_LABEL = {"text", "position", "fontSize", "side"}
KEYS_GROUP = {"name", "members", "color", "fill", "stroke", "textLocation"}
CURVES = ("curveLinear", "curveStep", "curveStepAfter", "curveStepBefore")


class DrawError(Exception):
    pass


def clean(text):
    """Without control characters, which an SVG file may not hold. Letters of
    every language stay."""
    return "".join(ch for ch in str(text) if ch.isprintable())


def esc(text):
    """Clean, then escape for safe placement inside SVG text or an attribute."""
    return html.escape(clean(text), quote=True)


def check_color(value, where):
    t = str(value).strip()
    if not RE_COLOR.match(t):
        raise DrawError("%s: %r is not a usable colour (use a name, 'none', or a #hex form)"
                        % (where, clean(t)))
    return t


# --------------------------------------------------------------- YAML reader

class YamlReader(object):
    """Parses the subset described in the module help. Resolves anchors,
    aliases and merge keys. Rejects everything else with a line number."""

    def __init__(self):
        self.anchors = {}
        self.nodes = 0

    # -- node budget, enforced while an alias is copied
    def _copy(self, value, depth, lineno):
        if depth > MAX_DEPTH:
            raise DrawError("line %d: aliases are nested too deeply" % lineno)
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise DrawError("line %d: the document expands to too many nodes through its aliases"
                            % lineno)
        if isinstance(value, dict):
            return {k: self._copy(v, depth + 1, lineno) for k, v in value.items()}
        if isinstance(value, list):
            return [self._copy(v, depth + 1, lineno) for v in value]
        return value

    def _alias(self, name, lineno):
        if name not in self.anchors:
            raise DrawError("line %d: no anchor named %r is defined before this point"
                            % (lineno, clean(name)))
        return self._copy(self.anchors[name], 0, lineno)

    # -- turn text into logical lines, rejecting the forms outside the subset
    def logical_lines(self, text):
        out = []
        seen_doc = False
        for lineno, raw in enumerate(text.splitlines(), 1):
            if "\t" in raw[:len(raw) - len(raw.lstrip(" \t"))]:
                raise DrawError("line %d: a tab is used for indentation; use spaces" % lineno)
            indent = len(raw) - len(raw.lstrip(" "))
            content = self._strip_comment(raw)
            stripped = content.strip()
            if stripped in ("---", "..."):
                if stripped == "---" and not seen_doc and not out:
                    seen_doc = True
                    continue
                raise DrawError("line %d: more than one document in a file is not supported" % lineno)
            if stripped == "":
                continue
            out.append(Line(lineno, indent, stripped))
        return out

    @staticmethod
    def _outside_quotes(text):
        """(position, character) of everything that is not in quotes. A quote
        opens a string only where a value or key begins; in "Bob's router" it
        is a letter like any other."""
        quote, begins, i = "", True, 0
        while i < len(text):
            c = text[i]
            if quote:
                if (c == "\\" and quote == '"') or (c == "'" == quote and text[i + 1:i + 2] == "'"):
                    i += 1      # an escaped character, or a doubled quote that stands for one
                elif c == quote:
                    quote = ""
                    begins = False
            elif begins and c in "'\"":
                quote = c
            else:
                yield i, c
                if c in "[{,":
                    begins = True
                elif c in " \t":
                    begins = begins or text[i - 1] in ":-" and i > 0
                else:
                    begins = c == "-" and begins
            i += 1

    @classmethod
    def _strip_comment(cls, raw):
        for i, c in cls._outside_quotes(raw):
            if c == "#" and (i == 0 or raw[i - 1] in " \t"):
                return raw[:i]
        return raw

    # -- the colon that separates a key from its value, at bracket depth zero
    @classmethod
    def _map_colon(cls, content):
        depth = 0
        for i, c in cls._outside_quotes(content):
            if c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
            elif c == ":" and depth == 0:
                if i + 1 == len(content) or content[i + 1] in " \t":
                    return i
        return -1

    @staticmethod
    def _seq_marker(content):
        return content == "-" or content.startswith("- ")

    def parse(self, text):
        lines = self.logical_lines(text)
        if not lines:
            raise DrawError("the document is empty")
        value = self._block(lines)
        if not isinstance(value, dict):
            raise DrawError("the top level of the document must be a mapping of keys")
        return value

    def _block(self, lines):
        first = lines[0]
        if first.content.startswith("? ") or first.content == "?":
            raise DrawError("line %d: a complex mapping key ('?') is not supported" % first.lineno)
        if self._seq_marker(first.content):
            return self._seq(lines)
        if self._map_colon(first.content) >= 0:
            return self._map(lines)
        if len(lines) != 1:
            raise DrawError("line %d: expected 'key: value' here" % lines[1].lineno)
        return self._scalar(first.content, first.lineno)

    def _children(self, lines, i, indent):
        j = i + 1
        while j < len(lines) and lines[j].indent > indent:
            j += 1
        return lines[i + 1:j], j

    def _map(self, lines):
        indent = lines[0].indent
        result = {}
        merges = []
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.indent != indent:
                raise DrawError("line %d: this line does not line up with the mapping above it"
                                % line.lineno)
            if self._seq_marker(line.content):
                raise DrawError("line %d: a '-' sequence item is not valid inside this mapping"
                                % line.lineno)
            if line.content.startswith("? "):
                raise DrawError("line %d: a complex mapping key ('?') is not supported" % line.lineno)
            cut = self._map_colon(line.content)
            if cut < 0:
                raise DrawError("line %d: expected 'key: value'" % line.lineno)
            keytext = line.content[:cut].strip()
            rest = line.content[cut + 1:].strip()
            key = self._key(keytext, line.lineno)
            anchor = None
            if rest.startswith("&"):
                anchor, rest = self._take_anchor(rest, line.lineno)
            if rest and rest[0] in "|>":
                raise DrawError("line %d: a block scalar ('%s') is not supported"
                                % (line.lineno, rest[0]))
            child, nxt = self._children(lines, i, indent)
            if rest == "" and not child:
                # the items of a sequence may stand as far left as their key
                while nxt < len(lines) and (lines[nxt].indent > indent or lines[nxt].indent == indent
                                            and self._seq_marker(lines[nxt].content)):
                    nxt += 1
                child = lines[i + 1:nxt]
            if rest == "":
                value = self._block(child) if child else None
            else:
                if child:
                    raise DrawError("line %d: a value and a nested block cannot share one key"
                                    % line.lineno)
                value = self._scalar(rest, line.lineno)
            if anchor is not None:
                self.anchors[anchor] = value
            if key == "<<":
                merges.append((value, line.lineno))
            else:
                if key in result:
                    raise DrawError("line %d: key %r appears twice in one mapping"
                                    % (line.lineno, clean(key)))
                result[key] = value
            i = nxt
        for mval, mln in merges:
            for one in (mval if isinstance(mval, list) else [mval]):
                if not isinstance(one, dict):
                    raise DrawError("line %d: '<<' must merge a mapping" % mln)
                for k, v in one.items():
                    if k not in result:
                        result[k] = v
        return result

    def _seq(self, lines):
        indent = lines[0].indent
        items = []
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.indent != indent or not self._seq_marker(line.content):
                raise DrawError("line %d: expected a '-' sequence item" % line.lineno)
            after = line.content[1:]
            child, nxt = self._children(lines, i, indent)
            if after.strip() == "":
                items.append(self._block(child) if child else None)
            else:
                lead = len(after) - len(after.lstrip(" "))
                col = indent + 1 + lead
                pseudo = Line(line.lineno, col, after.lstrip(" "))
                items.append(self._block([pseudo] + child))
            i = nxt
        return items

    def _take_anchor(self, rest, lineno):
        m = re.match(r"&([^\s]+)\s*(.*)$", rest)
        if not m:
            raise DrawError("line %d: an anchor name is missing after '&'" % lineno)
        return m.group(1), m.group(2).strip()

    def _key(self, text, lineno):
        if text == "":
            raise DrawError("line %d: a mapping key is empty" % lineno)
        if text[0] in "'\"":
            value, pos = self._quoted(text, 0, lineno)
            if pos != len(text):
                raise DrawError("line %d: unexpected text after a quoted key" % lineno)
            return value
        if text[0] in "!*&":
            raise DrawError("line %d: %r is not a usable key" % (lineno, clean(text)))
        return text

    # -- a scalar or a flow collection as the value of one key or item
    def _scalar(self, rest, lineno):
        c = rest[0]
        if c == "*":
            name = rest[1:].strip()
            if not name or " " in name:
                raise DrawError("line %d: %r is not a usable alias" % (lineno, clean(rest)))
            return self._alias(name, lineno)
        if c == "!":
            raise DrawError("line %d: a type tag ('!') is not supported" % lineno)
        if c in "|>":
            raise DrawError("line %d: a block scalar ('%s') is not supported" % (lineno, c))
        if c == "{":
            return self._flow_top(rest, lineno, self._flow_map)
        if c == "[":
            return self._flow_top(rest, lineno, self._flow_seq)
        if c in "'\"":
            value, pos = self._quoted(rest, 0, lineno)
            if rest[pos:].strip() != "":
                raise DrawError("line %d: unexpected text after a quoted value" % lineno)
            return value
        return self._interpret(rest)

    def _flow_top(self, s, lineno, fn):
        value, pos = fn(s, 0, lineno)
        if s[pos:].strip() != "":
            raise DrawError("line %d: unexpected text after a flow collection" % lineno)
        return value

    @staticmethod
    def _skip_ws(s, pos):
        while pos < len(s) and s[pos] in " \t":
            pos += 1
        return pos

    def _flow_node(self, s, pos, lineno):
        pos = self._skip_ws(s, pos)
        if pos >= len(s):
            raise DrawError("line %d: a value is missing inside a flow collection" % lineno)
        c = s[pos]
        if c == "{":
            return self._flow_map(s, pos, lineno)
        if c == "[":
            return self._flow_seq(s, pos, lineno)
        if c == "*":
            m = re.match(r"\*([^\s,}\]]+)", s[pos:])
            if not m:
                raise DrawError("line %d: an alias name is missing after '*'" % lineno)
            return self._alias(m.group(1), lineno), pos + m.end()
        if c in "!&":
            raise DrawError("line %d: tags and anchors are not supported inside a flow collection"
                            % lineno)
        if c in "'\"":
            return self._quoted(s, pos, lineno)
        return self._plain(s, pos, lineno, ",}]")

    def _flow_map(self, s, pos, lineno):
        pos += 1
        result = {}
        merges = []
        pos = self._skip_ws(s, pos)
        if pos < len(s) and s[pos] == "}":
            return result, pos + 1
        while True:
            pos = self._skip_ws(s, pos)
            if s[pos:pos + 2] == "<<" and self._skip_ws(s, pos + 2) < len(s) and s[self._skip_ws(s, pos + 2)] == ":":
                key = "<<"
                pos = self._skip_ws(s, pos + 2) + 1
            else:
                key, pos = self._flow_key(s, pos, lineno)
                pos = self._skip_ws(s, pos)
                if pos >= len(s) or s[pos] != ":":
                    raise DrawError("line %d: a ':' is missing in a flow mapping" % lineno)
                pos += 1
            value, pos = self._flow_node(s, pos, lineno)
            if key == "<<":
                merges.append(value)
            else:
                if key in result:
                    raise DrawError("line %d: key %r appears twice in a flow mapping"
                                    % (lineno, clean(key)))
                result[key] = value
            pos = self._skip_ws(s, pos)
            if pos >= len(s):
                raise DrawError("line %d: a flow mapping is not closed with '}'" % lineno)
            if s[pos] == ",":
                pos += 1
                pos = self._skip_ws(s, pos)
                if pos < len(s) and s[pos] == "}":
                    pos += 1
                    break
                continue
            if s[pos] == "}":
                pos += 1
                break
            raise DrawError("line %d: expected ',' or '}' in a flow mapping" % lineno)
        for one in merges:
            for m in (one if isinstance(one, list) else [one]):
                if not isinstance(m, dict):
                    raise DrawError("line %d: '<<' must merge a mapping" % lineno)
                for k, v in m.items():
                    if k not in result:
                        result[k] = v
        return result, pos

    def _flow_seq(self, s, pos, lineno):
        pos += 1
        items = []
        pos = self._skip_ws(s, pos)
        if pos < len(s) and s[pos] == "]":
            return items, pos + 1
        while True:
            at = pos
            value, pos = self._flow_node(s, pos, lineno)
            if s[self._skip_ws(s, at)] not in "'\"[{" and ": " in s[at:pos]:
                raise DrawError("line %d: put a 'key: value' pair inside a flow sequence in braces" % lineno)
            items.append(value)
            pos = self._skip_ws(s, pos)
            if pos >= len(s):
                raise DrawError("line %d: a flow sequence is not closed with ']'" % lineno)
            if s[pos] == ",":
                pos += 1
                pos = self._skip_ws(s, pos)
                if pos < len(s) and s[pos] == "]":
                    pos += 1
                    break
                continue
            if s[pos] == "]":
                pos += 1
                break
            raise DrawError("line %d: expected ',' or ']' in a flow sequence" % lineno)
        return items, pos

    def _flow_key(self, s, pos, lineno):
        if s[pos] in "'\"":
            return self._quoted(s, pos, lineno)
        value, pos = self._plain(s, pos, lineno, ":,}]")
        if not isinstance(value, str):
            value = str(value)
        return value, pos

    def _plain(self, s, pos, lineno, stop):
        start = pos
        while pos < len(s) and s[pos] not in stop:
            pos += 1
        text = s[start:pos].strip()
        if text == "":
            raise DrawError("line %d: an empty value is not allowed here" % lineno)
        return self._interpret(text), pos

    def _quoted(self, s, pos, lineno):
        q = s[pos]
        pos += 1
        buf = []
        if q == "'":
            while pos < len(s):
                if s[pos] == "'":
                    if s[pos:pos + 2] == "''":
                        buf.append("'")
                        pos += 2
                        continue
                    return "".join(buf), pos + 1
                buf.append(s[pos])
                pos += 1
            raise DrawError("line %d: a single-quoted string is not closed" % lineno)
        escapes = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/",
                   "0": "\0", "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v", " ": " "}
        while pos < len(s):
            c = s[pos]
            if c == "\\":
                pos += 1
                if pos >= len(s):
                    break
                e = s[pos]
                if e == "u":
                    hexs = s[pos + 1:pos + 5]
                    if len(hexs) == 4 and all(ch in "0123456789abcdefABCDEF" for ch in hexs):
                        buf.append(chr(int(hexs, 16)))
                        pos += 5
                        continue
                    raise DrawError("line %d: a bad \\u escape in a double-quoted string" % lineno)
                buf.append(escapes.get(e, e))
                pos += 1
                continue
            if c == '"':
                return "".join(buf), pos + 1
            buf.append(c)
            pos += 1
        raise DrawError("line %d: a double-quoted string is not closed" % lineno)

    @staticmethod
    def _interpret(text):
        t = text.strip()
        if t in ("", "~", "null", "Null", "NULL"):
            return None
        if t in ("true", "True", "TRUE"):
            return True
        if t in ("false", "False", "FALSE"):
            return False
        if RE_INT.match(t):
            return int(t)
        if RE_FLOAT.match(t) and ("." in t or "e" in t or "E" in t):
            return float(t)
        return t


def parse_yaml(text):
    try:
        return YamlReader().parse(text)
    except RecursionError:
        raise DrawError("the document nests brackets or blocks too deeply to be a diagram")


# ------------------------------------------------------------- model building

def _as_map(value, where):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise DrawError("%s must be a mapping" % where)
    return value


def _warn_keys(mapping, allowed, section, warnings):
    for key in mapping:
        if key not in allowed:
            warnings.append("unknown key %r in %s" % (clean(str(key)), section))


def _num(value, where, default=None):
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DrawError("%s must be a number" % where)
    return _finite(value, where)


def _finite(value, where):
    if not abs(value) <= 1e6:
        raise DrawError("%s is too large" % where)
    return float(value)


def _rel(value, prev, where):
    """Resolve a grid coordinate: an integer, or '+n' / '-n' from the previous."""
    if isinstance(value, bool):
        raise DrawError("%s must be a coordinate" % where)
    if isinstance(value, (int, float)):
        return _finite(value, where)
    if isinstance(value, str) and re.match(r"^[-+]\d+(?:\.\d+)?$", value.strip()):
        if prev is None:
            raise DrawError("%s uses a relative coordinate but there is no previous icon" % where)
        return prev + float(value)
    raise DrawError("%s must be an integer or a relative '+n' / '-n'" % where)


class Model(object):
    def __init__(self):
        self.diagram = {}
        self.title = None
        self.icons = collections.OrderedDict()
        self.notes = collections.OrderedDict()
        self.connections = []
        self.groups = collections.OrderedDict()
        self.warnings = []

    def resolved(self):
        """A JSON-friendly view of the parsed and resolved document."""
        return {
            "diagram": self.diagram,
            "title": self.title,
            "icons": self.icons,
            "notes": self.notes,
            "connections": self.connections,
            "groups": list(self.groups.values()),
        }


def build(doc, warnings=None):
    """Validate the document and resolve coordinates. Returns a Model."""
    if warnings is None:
        warnings = []
    model = Model()
    model.warnings = warnings

    # diagram
    diagram = _as_map(doc.get("diagram"), "diagram")
    _warn_keys(diagram, KEYS_DIAGRAM, "diagram", warnings)
    columns = _num(diagram.get("columns"), "diagram.columns", 1.0)
    rows = _num(diagram.get("rows"), "diagram.rows", 1.0)
    if columns < 1 or rows < 1 or columns > 1000 or rows > 1000:
        raise DrawError("diagram.columns and diagram.rows must be between 1 and 1000")
    margins = _as_map(diagram.get("margins"), "diagram.margins")
    aspect = None
    if diagram.get("aspectRatio") is not None:
        aspect = _aspect(str(diagram.get("aspectRatio")))
    model.diagram = {
        "columns": columns, "rows": rows,
        "fill": check_color(diagram.get("fill", "white"), "diagram.fill"),
        "gridLines": bool(diagram.get("gridLines", False)),
        "groupPadding": _num(diagram.get("groupPadding"), "diagram.groupPadding", 0.3),
        "aspectRatio": aspect,
        "margins": {side: _num(margins.get(side), "diagram.margins.%s" % side, 28.0)
                    for side in ("top", "right", "bottom", "left")},
    }

    # title
    if doc.get("title") is not None:
        title = _as_map(doc.get("title"), "title")
        _warn_keys(title, KEYS_TITLE, "title", warnings)
        ttype = title.get("type", "bar")
        if ttype not in ("box", "bar"):
            warnings.append("title.type %r is not 'box' or 'bar'; using 'bar'" % clean(str(ttype)))
            ttype = "bar"
        model.title = {
            "text": clean(str(title.get("text", ""))),
            "subText": clean(str(title.get("subText", ""))) if title.get("subText") is not None else "",
            "author": clean(str(title.get("author", ""))) if title.get("author") is not None else "",
            "company": clean(str(title.get("company", ""))) if title.get("company") is not None else "",
            "date": clean(str(title.get("date", ""))) if title.get("date") is not None else "",
            "version": clean(str(title.get("version", ""))) if title.get("version") is not None else "",
            "color": check_color(title.get("color", "black"), "title.color"),
            "fill": check_color(title.get("fill", "none"), "title.fill"),
            "stroke": check_color(title.get("stroke", "black"), "title.stroke"),
            "type": ttype,
            "heightPercentage": _num(title.get("heightPercentage"), "title.heightPercentage", 9.0),
        }

    # icons
    icons = _as_map(doc.get("icons"), "icons")
    prev_x = prev_y = None
    for name, raw in icons.items():
        entry = _as_map(raw, "icon %r" % clean(str(name)))
        _warn_keys(entry, KEYS_ICON, "icon %r" % clean(str(name)), warnings)
        gx = _rel(entry.get("x", 0), prev_x, "icon %r x" % clean(str(name)))
        gy = _rel(entry.get("y", 0), prev_y, "icon %r y" % clean(str(name)))
        prev_x, prev_y = gx, gy
        model.icons[name] = {
            "x": gx, "y": gy,
            "w": _num(entry.get("w"), "icon %r w" % clean(str(name)), 1.0),
            "h": _num(entry.get("h"), "icon %r h" % clean(str(name)), 1.0),
            "text": clean(str(entry["text"])) if entry.get("text") is not None else clean(str(name)),
            "color": check_color(entry.get("color", "black"), "icon %r color" % clean(str(name))),
            "fill": check_color(entry.get("fill", "white"), "icon %r fill" % clean(str(name))),
            "stroke": check_color(entry.get("stroke", "#334155"), "icon %r stroke" % clean(str(name))),
            "iconFamily": clean(str(entry.get("iconFamily", ""))),
            "icon": clean(str(entry.get("icon", ""))),
            "textLocation": clean(str(entry.get("textLocation", "bottomMiddle"))),
        }

    # notes
    notes = _as_map(doc.get("notes"), "notes")
    for name, raw in notes.items():
        entry = _as_map(raw, "note %r" % clean(str(name)))
        _warn_keys(entry, KEYS_NOTE, "note %r" % clean(str(name)), warnings)
        model.notes[name] = {
            "x": _num(entry.get("x"), "note %r x" % clean(str(name)), 0.0),
            "y": _num(entry.get("y"), "note %r y" % clean(str(name)), 0.0),
            "w": _num(entry.get("w"), "note %r w" % clean(str(name)), 2.0),
            "h": _num(entry.get("h"), "note %r h" % clean(str(name)), 1.0),
            "text": clean(str(entry.get("text", name))),
            "color": check_color(entry.get("color", "black"), "note %r color" % clean(str(name))),
            "fill": check_color(entry.get("fill", "#fff8c5"), "note %r fill" % clean(str(name))),
            "stroke": check_color(entry.get("stroke", "#c9a227"), "note %r stroke" % clean(str(name))),
            "xAlign": clean(str(entry.get("xAlign", "middle"))),
            "yAlign": clean(str(entry.get("yAlign", "middle"))),
        }

    # groups (resolved before connections so an endpoint can name one)
    group_list = doc.get("groups") or []
    if not isinstance(group_list, list):
        raise DrawError("groups must be a list")
    for idx, raw in enumerate(group_list, 1):
        entry = _as_map(raw, "group %d" % idx)
        _warn_keys(entry, KEYS_GROUP, "group %d" % idx, warnings)
        gname = entry.get("name")
        if not gname:
            raise DrawError("group %d has no name" % idx)
        gname = clean(str(gname))
        if gname in model.groups:
            raise DrawError("group %r is defined twice" % gname)
        members = entry.get("members") or []
        if not isinstance(members, list) or not members:
            raise DrawError("group %r has no members" % gname)
        model.groups[gname] = {
            "name": gname,
            "members": [clean(str(m)) for m in members],
            "color": check_color(entry.get("color", "#64748b"), "group %r color" % gname),
            "fill": check_color(entry.get("fill", "none"), "group %r fill" % gname),
            "stroke": check_color(entry.get("stroke", "#64748b"), "group %r stroke" % gname),
            "textLocation": clean(str(entry.get("textLocation", "topLeft"))),
        }
    _check_group_members(model)

    # connections
    conn_list = doc.get("connections") or []
    if not isinstance(conn_list, list):
        raise DrawError("connections must be a list")
    registry = set(model.icons) | set(model.notes) | set(model.groups)
    for idx, raw in enumerate(conn_list, 1):
        entry = _as_map(raw, "connection %d" % idx)
        _warn_keys(entry, KEYS_CONN, "connection %d" % idx, warnings)
        endpoints = entry.get("endpoints")
        if not isinstance(endpoints, list) or len(endpoints) != 2:
            raise DrawError("connection %d needs exactly two endpoints" % idx)
        refs = []
        for ep in endpoints:
            ref, _sep, port = str(ep).partition(":")
            ref = clean(ref.strip())
            if ref not in registry:
                raise DrawError("connection %d: endpoint %r names no icon, note or group"
                                % (idx, clean(str(ep))))
            refs.append((ref, clean(port.strip())))
        curve = entry.get("curve", "curveLinear")
        if curve not in CURVES:
            warnings.append("connection %d: curve %r is not known; using curveLinear"
                            % (idx, clean(str(curve))))
            curve = "curveLinear"
        model.connections.append({
            "endpoints": refs,
            "curve": curve,
            "color": check_color(entry.get("color", "#334155"), "connection %d color" % idx),
            "stroke": check_color(entry.get("stroke", "#334155"), "connection %d stroke" % idx),
            "strokeWidth": max(0.1, min(20.0, _num(entry.get("strokeWidth"),
                                                   "connection %d strokeWidth" % idx, 1.6))),
            "strokeDashArray": _dash(entry.get("strokeDashArray"), entry.get("lineStyle"),
                                     "connection %d" % idx, warnings),
            "labels": _labels(entry, idx, warnings),
        })
    return model


def _aspect(text):
    m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*$", text)
    if not m:
        raise DrawError("diagram.aspectRatio must look like 'W:H', got %r" % clean(text))
    w, h = float(m.group(1)), float(m.group(2))
    if w <= 0 or h <= 0:
        raise DrawError("diagram.aspectRatio parts must be greater than zero")
    return [w, h]


def _dash(dash, line_style, where, warnings):
    if dash is not None:
        t = str(dash).strip()
        if not RE_DASH.match(t):
            raise DrawError("%s strokeDashArray must be digits, commas and spaces only" % where)
        return t
    style = str(line_style).strip().lower() if line_style is not None else "solid"
    if style == "dashed":
        return "6,4"
    if style == "dotted":
        return "1,4"
    if style not in ("solid", "none"):
        warnings.append("%s lineStyle %r is not solid/dashed/dotted; using solid" % (where, clean(style)))
    return ""


def _labels(entry, idx, warnings):
    out = []
    raw = entry.get("labels")
    if raw is not None:
        if not isinstance(raw, list):
            raise DrawError("connection %d labels must be a list" % idx)
        for item in raw:
            lm = _as_map(item, "connection %d label" % idx)
            _warn_keys(lm, KEYS_LABEL, "connection %d label" % idx, warnings)
            out.append(_one_label(lm.get("text", ""), lm.get("position", "middle"),
                                  lm.get("fontSize"), lm.get("side"), idx, warnings))
    if entry.get("label") is not None:
        out.append(_one_label(entry.get("label"), entry.get("labelPosition", "middle"),
                              None, None, idx, warnings))
    return out


def _one_label(text, position, font_size, side, idx, warnings):
    pos = str(position).strip()
    if pos not in ("start", "middle", "end"):
        warnings.append("connection %d: label position %r is not start/middle/end; using middle"
                        % (idx, clean(pos)))
        pos = "middle"
    size = 12.0
    if font_size is not None and isinstance(font_size, (int, float)) and not isinstance(font_size, bool):
        size = max(6.0, min(48.0, float(font_size)))
    return {"text": clean(str(text)), "position": pos, "fontSize": size,
            "side": "under" if str(side).strip().lower() == "under" else "over"}


def _check_group_members(model):
    names = set(model.groups)
    for gname, group in model.groups.items():
        for member in group["members"]:
            if member not in model.icons and member not in names:
                raise DrawError("group %r lists member %r, which is not an icon or a group"
                                % (gname, clean(member)))
    # reject a cycle so member resolution always ends
    for gname in model.groups:
        _group_icons(model, gname, set())


def _group_icons(model, gname, active):
    if gname in active:
        raise DrawError("group %r contains itself through its members" % gname)
    active = active | {gname}
    out = []
    for member in model.groups[gname]["members"]:
        if member in model.icons:
            out.append(member)
        else:
            out.extend(_group_icons(model, member, active))
    if not out:
        raise DrawError("group %r resolves to no icons" % gname)
    return out


# ------------------------------------------------------------------- drawing

class Geometry(object):
    """Maps grid cells to pixels and holds the drawing area size."""

    def __init__(self, model):
        d = model.diagram
        self.columns = d["columns"]
        self.rows = d["rows"]
        m = d["margins"]
        self.ml, self.mr, self.mt, self.mb = m["left"], m["right"], m["top"], m["bottom"]
        self.cell_h = 92.0
        if d["aspectRatio"]:
            w, h = d["aspectRatio"]
            content_h = self.rows * self.cell_h
            content_w = content_h * (w / h)
            self.cell_w = content_w / self.columns
        else:
            self.cell_w = self.cell_h
        self.title_h = 0.0
        if model.title:
            total = self.rows * self.cell_h + self.mt + self.mb
            share = max(0.0, min(50.0, model.title["heightPercentage"])) / 100.0     # of the whole picture
            self.title_h = max(62.0 if model.title["subText"] else 44.0, share / (1.0 - share) * total)
        self.width = self.ml + self.columns * self.cell_w + self.mr
        self.height = self.title_h + self.mt + self.rows * self.cell_h + self.mb

    def cell_rect(self, gx, gy, gw, gh):
        x = self.ml + gx * self.cell_w
        y = self.title_h + self.mt + gy * self.cell_h
        return x, y, gw * self.cell_w, gh * self.cell_h

    def center(self, gx, gy, gw, gh):
        x, y, w, h = self.cell_rect(gx, gy, gw, gh)
        return x + w / 2.0, y + h / 2.0


def _text_anchor(location):
    loc = location.lower()
    if "left" in loc:
        return "start"
    if "right" in loc:
        return "end"
    return "middle"


def render_svg(model):
    geo = Geometry(model)
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<svg xmlns="http://www.w3.org/2000/svg" width="%.1f" height="%.1f" '
           'viewBox="0 0 %.1f %.1f" font-family="Segoe UI, Arial, sans-serif">'
           % (geo.width, geo.height, geo.width, geo.height),
           '<rect width="100%%" height="100%%" fill="%s"/>' % esc(model.diagram["fill"])]

    if model.diagram["gridLines"]:
        out.append('<g stroke="#e2e8f0" stroke-width="1">')
        for c in range(int(model.diagram["columns"]) + 1):
            x = geo.ml + c * geo.cell_w
            out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>'
                       % (x, geo.title_h + geo.mt, x, geo.title_h + geo.mt + geo.rows * geo.cell_h))
        for r in range(int(model.diagram["rows"]) + 1):
            y = geo.title_h + geo.mt + r * geo.cell_h
            out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f"/>'
                       % (geo.ml, y, geo.ml + geo.columns * geo.cell_w, y))
        out.append('</g>')

    _render_title(model, geo, out)
    _render_groups(model, geo, out)
    _render_connections(model, geo, out)
    _render_icons(model, geo, out)
    _render_notes(model, geo, out)
    out.append('</svg>')
    return "\n".join(out)


def _render_title(model, geo, out):
    t = model.title
    if not t:
        return
    bar_fill = t["fill"] if t["fill"] != "none" else "#f1f5f9"
    out.append('<rect x="0" y="0" width="%.1f" height="%.1f" fill="%s" stroke="%s" stroke-width="%s"/>'
               % (geo.width, geo.title_h, esc(bar_fill), esc(t["stroke"]), "1.5" if t["type"] == "box" else "0"))
    if t["type"] == "box":
        out.append('<line x1="0" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="1.5"/>'
                   % (geo.title_h, geo.width, geo.title_h, esc(t["stroke"])))
    out.append('<text x="18" y="30" font-size="20" font-weight="bold" fill="%s">%s</text>'
               % (esc(t["color"]), esc(t["text"])))
    if t["subText"]:
        out.append('<text x="18" y="50" font-size="13" fill="%s">%s</text>'
                   % (esc(t["color"]), esc(t["subText"])))
    meta = " | ".join(x for x in (t["company"], t["author"], t["date"], t["version"]) if x)
    if meta:
        out.append('<text x="%.1f" y="30" font-size="12" text-anchor="end" fill="%s">%s</text>'
                   % (geo.width - 18, esc(t["color"]), esc(meta)))


def _render_groups(model, geo, out):
    pad = model.diagram["groupPadding"]
    for gname, group in model.groups.items():
        icons = [model.icons[i] for i in _group_icons(model, gname, set())]
        xs = [ic["x"] for ic in icons] + [ic["x"] + ic["w"] for ic in icons]
        ys = [ic["y"] for ic in icons] + [ic["y"] + ic["h"] for ic in icons]
        gx, gy = min(xs) - pad, min(ys) - pad
        gw, gh = (max(xs) - min(xs)) + 2 * pad, (max(ys) - min(ys)) + 2 * pad
        x, y, w, h = geo.cell_rect(gx, gy, gw, gh)
        out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="10" fill="%s" '
                   'stroke="%s" stroke-width="1.5" stroke-dasharray="4,4" opacity="0.9"/>'
                   % (x, y, w, h, esc(group["fill"]), esc(group["stroke"])))
        loc = group["textLocation"]
        anchor = _text_anchor(loc)
        ty = y + h - 8 if "bottom" in loc.lower() else y + h / 2 if loc.lower().startswith(("center", "middle")) else y + 18
        out.append('<text x="%.1f" y="%.1f" font-size="13" font-weight="bold" fill="%s" text-anchor="%s">%s</text>'
                   % ({"start": x + 8, "middle": x + w / 2, "end": x + w - 8}[anchor], ty, esc(group["color"]), anchor,
                      esc(group["name"])))


def _endpoint_centers(model, geo, ref):
    if ref in model.icons:
        ic = model.icons[ref]
        return [geo.center(ic["x"], ic["y"], ic["w"], ic["h"])]
    if ref in model.notes:
        nt = model.notes[ref]
        return [geo.center(nt["x"], nt["y"], nt["w"], nt["h"])]
    centers = []
    for name in _group_icons(model, ref, set()):
        ic = model.icons[name]
        centers.append(geo.center(ic["x"], ic["y"], ic["w"], ic["h"]))
    return centers


def _curve_points(p1, p2, curve):
    x1, y1 = p1
    x2, y2 = p2
    if curve == "curveStepBefore":
        return [(x1, y1), (x1, y2), (x2, y2)]
    if curve == "curveStepAfter":
        return [(x1, y1), (x2, y1), (x2, y2)]
    if curve == "curveStep":
        mx = (x1 + x2) / 2.0
        return [(x1, y1), (mx, y1), (mx, y2), (x2, y2)]
    return [(x1, y1), (x2, y2)]


def _along(a, b, dist):
    """A point 'dist' pixels from a toward b (clamped to the segment length)."""
    dx, dy = b[0] - a[0], b[1] - a[1]
    length = (dx * dx + dy * dy) ** 0.5 or 1.0
    f = min(1.0, dist / length)
    return (a[0] + dx * f, a[1] + dy * f)


def _point_at(points, where, inset=60.0):
    """Where a label or port sits on a connection. start and end are pulled in
    along the line so the text clears the icon at that end."""
    if where == "start":
        return _along(points[0], points[1], inset)
    if where == "end":
        return _along(points[-1], points[-2], inset)
    mid = len(points) // 2
    if len(points) % 2:
        return points[mid]
    a, b = points[mid - 1], points[mid]
    return ((a[0] + b[0]) / 2.0, (a[1] + b[1]) / 2.0)


def _render_connections(model, geo, out):
    for conn in model.connections:
        (ref_a, port_a), (ref_b, port_b) = conn["endpoints"]
        starts = _endpoint_centers(model, geo, ref_a)
        ends = _endpoint_centers(model, geo, ref_b)
        dash = ' stroke-dasharray="%s"' % esc(conn["strokeDashArray"]) if conn["strokeDashArray"] else ""
        first = True
        for p1 in starts:
            for p2 in ends:
                points = _curve_points(p1, p2, conn["curve"])
                poly = " ".join("%.1f,%.1f" % (px, py) for px, py in points)
                out.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="%.2f"%s/>'
                           % (poly, esc(conn["stroke"]), conn["strokeWidth"], dash))
                if first:
                    _render_ports(points, port_a, port_b, conn["color"], out)
                    for lab in conn["labels"]:
                        _render_label(points, lab, conn["color"], out)
                    first = False


def _render_ports(points, port_a, port_b, color, out):
    for port, where in ((port_a, "start"), (port_b, "end")):
        if not port:
            continue
        px, py = _point_at(points, where, inset=50.0)
        out.append('<text x="%.1f" y="%.1f" font-size="10" fill="%s" text-anchor="middle">%s</text>'
                   % (px, py - 8, esc(color), esc(port)))


def _render_label(points, lab, color, out):
    px, py = _point_at(points, lab["position"])
    dy = 14 if lab["side"] == "under" else -6
    out.append('<text x="%.1f" y="%.1f" font-size="%.1f" fill="%s" text-anchor="middle">%s</text>'
               % (px, py + dy, lab["fontSize"], esc(color), esc(lab["text"])))


def _render_icons(model, geo, out):
    for name, ic in model.icons.items():
        x, y, w, h = geo.cell_rect(ic["x"], ic["y"], ic["w"], ic["h"])
        inset = min(geo.cell_w, geo.cell_h) * 0.16
        bx, by, bw, bh = x + inset, y + inset, max(8.0, w - 2 * inset), max(8.0, h - 2 * inset)
        out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="8" fill="%s" '
                   'stroke="%s" stroke-width="2"/>'
                   % (bx, by, bw, bh, esc(ic["fill"]), esc(ic["stroke"])))
        caption = ic["icon"] or ic["iconFamily"]
        if caption:
            cap_fill = ic["color"] if ic["color"] != "none" else "#334155"
            out.append('<text x="%.1f" y="%.1f" font-size="10" fill="%s" text-anchor="middle">%s</text>'
                       % (bx + bw / 2, by + bh / 2 + 4, esc(cap_fill), esc(caption)))
        _place_icon_label(ic, bx, by, bw, bh, out)


def _place_icon_label(ic, bx, by, bw, bh, out):
    loc = ic["textLocation"].lower()
    anchor = _text_anchor(ic["textLocation"])
    cx = bx + bw / 2 if anchor == "middle" else (bx if anchor == "start" else bx + bw)
    if "top" in loc:
        tx, ty = cx, by - 6
    elif "center" in loc or "middle" == loc:
        tx, ty = cx, by + bh / 2 - 8
    else:
        tx, ty = cx, by + bh + 15
    out.append('<text x="%.1f" y="%.1f" font-size="12" fill="%s" text-anchor="%s">%s</text>'
               % (tx, ty, esc(ic["color"]), anchor, esc(ic["text"])))


def _render_notes(model, geo, out):
    for name, nt in model.notes.items():
        x, y, w, h = geo.cell_rect(nt["x"], nt["y"], nt["w"], nt["h"])
        out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="4" fill="%s" '
                   'stroke="%s" stroke-width="1.2"/>'
                   % (x + 6, y + 6, max(8.0, w - 12), max(8.0, h - 12), esc(nt["fill"]), esc(nt["stroke"])))
        anchor = _text_anchor(nt["xAlign"])
        ty = y + {"top": 22, "bottom": h - 14}.get(nt["yAlign"].lower(), h / 2)
        out.append('<text x="%.1f" y="%.1f" font-size="12" fill="%s" text-anchor="%s">%s</text>'
                   % ({"start": x + 14, "middle": x + w / 2, "end": x + w - 14}[anchor], ty, esc(nt["color"]), anchor,
                      esc(nt["text"])))


# ------------------------------------------------------------- file handling

def read_text(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            text = fh.read()
    except OSError as exc:
        raise DrawError("cannot read %s: %s" % (path, exc.strerror or exc))
    except UnicodeDecodeError:
        raise DrawError("%s is not UTF-8 text" % path)
    if not text.strip():
        raise DrawError("%s is empty" % path)
    return text


def write_new(path, text):
    """Create the file; never replace one that already exists."""
    try:
        with open(path, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    except FileExistsError:
        raise DrawError("%s already exists; choose a new file name" % path)
    except OSError as exc:
        raise DrawError("cannot write %s: %s" % (path, exc.strerror or exc))


def _json_ready(value):
    if isinstance(value, collections.OrderedDict):
        return {k: _json_ready(v) for k, v in value.items()}
    if isinstance(value, dict):
        return {k: _json_ready(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_ready(v) for v in value]
    return value


# ---------------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(prog="netdraw.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("document", nargs="?", help="the YAML description to draw")
    p.add_argument("--svg", metavar="FILE", help="write the picture to a new SVG file")
    p.add_argument("--json", action="store_true", help="print the parsed and resolved document")
    p.add_argument("--check", action="store_true", help="validate the document only")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.document:
        parser.error("give a YAML document to draw")
    try:
        return run(args)
    except DrawError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run(args):
    text = read_text(args.document)
    doc = parse_yaml(text)
    warnings = []
    model = build(doc, warnings)
    for w in warnings:
        print("warning: %s" % w, file=sys.stderr)
    if args.svg:
        write_new(args.svg, render_svg(model))
        print("picture written to %s" % args.svg)
    if args.json:
        print(json.dumps(_json_ready(model.resolved()), sort_keys=True, indent=2))
    if args.check:
        print("OK: %d icon(s), %d note(s), %d connection(s), %d group(s); %d warning(s)"
              % (len(model.icons), len(model.notes), len(model.connections),
                 len(model.groups), len(warnings)))
    if not (args.svg or args.json or args.check):
        print("parsed: %d icon(s), %d note(s), %d connection(s), %d group(s); %d warning(s). "
              "Use --svg, --json or --check." % (len(model.icons), len(model.notes),
                                                 len(model.connections), len(model.groups), len(warnings)))
    return 0


# --------------------------------------------------------------- fixtures

FIXTURE_LABELS = """\
diagram:
  fill: "white"
  rows: 5
  columns: 7
  gridLines: false
  groupPadding: 0.4

title:
  color: "black"
  fill: "white"
  logoFill: "none"
  stroke: "black"
  text: "Connection Labels"
  subText: "Endpoint labels, centered labels, sizing, and placement"
  type: "bar"
  heightPercentage: 6

cisco: &cisco
  color: "black"
  fill: "white"
  iconFamily: "cisco2026"
  icon: "router"
  stroke: "#334155"
  textLocation: "bottomMiddle"

icons:
  source:
    <<: *cisco
    text: "Source"
    x: 1
    y: 2

  target:
    <<: *cisco
    text: "Target"
    x: 5
    y: 2

  service:
    <<: *cisco
    text: "Service"
    x: 3
    y: 0

connection: &connection
  color: "#334155"
  stroke: "#334155"

connections:
  - <<: *connection
    endpoints: ["source:eth0", "target:eth1"]

  - <<: *connection
    labels:
      - { text: "HTTPS", position: start, side: under }
      - { text: "443", position: middle, fontSize: 16, side: under }
      - { text: "primary", position: end, side: under }
    endpoints: [source, target]

  - <<: *connection
    label: "request path"
    labelPosition: "start"
    endpoints: [source, service]

  - <<: *connection
    label: "response path"
    labelPosition: "end"
    strokeDashArray: "6,4"
    endpoints: [service, target]
"""

FIXTURE_CURVES = """\
diagram:
  aspectRatio: "14:8.5"
  columns: 7
  fill: "lightgrey"
  rows: 5
title:
  color: black
  fill: "none"
  logoFill: none
  stroke: "black"
  text: "Curves"
  type: "bar"
azure: &azure
  color: "black"
  fill: "darkgrey"
  iconFamily: "azureEnterprise"
  iconFill: "white"
  iconStroke: "none"
  stroke: "none"
icons:
  serverrack1: {<<: *azure, x: 0, y: 4, icon: "serverrack"}
  serverrack2: {<<: *azure, x: 3, y: 2, icon: "serverrack"}
  serverrack3: {<<: *azure, x: 6, y: 0, icon: "serverrack"}
connection: &connection
  color: "black"
  stroke: "black"
  strokeDashArray: "0,0"
connections:
  - { <<: *connection, curve: curveLinear, endpoints: ["serverrack1:curveLinear", "serverrack2:curveLinear"] }
  - { <<: *connection, curve: curveStepBefore, endpoints: ["serverrack1:curveStepBefore", "serverrack2:curveStepBefore"] }
  - { <<: *connection, curve: curveStepAfter, endpoints: ["serverrack1:curveStepAfter", "serverrack2:curveStepAfter"] }
  - { <<: *connection, curve: curveStep, endpoints: ["serverrack2:curveStep", "serverrack3:curveStep"] }
"""


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    def run_cli(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def parses(text):
        return parse_yaml(text)

    def rejects(text):
        try:
            parse_yaml(text)
            return None
        except DrawError as exc:
            return str(exc)

    # -- YAML subset: scalars, flow, block
    doc = parses('a: 1\nb: 2.5\nc: true\nd: false\ne: null\nf: "text"\ng: plain\nh: none\n')
    check("scalar types", doc == {"a": 1, "b": 2.5, "c": True, "d": False, "e": None,
                                  "f": "text", "g": "plain", "h": "none"}, repr(doc))
    doc = parses("outer:\n  inner:\n    x: 1\n  list:\n    - a\n    - b\n")
    check("nested block mapping and sequence",
          doc == {"outer": {"inner": {"x": 1}, "list": ["a", "b"]}}, repr(doc))
    doc = parses("flow: {a: 1, b: [2, 3], c: {d: 4}}\nseq: [x, y, z]\n")
    check("flow collections", doc == {"flow": {"a": 1, "b": [2, 3], "c": {"d": 4}},
                                      "seq": ["x", "y", "z"]}, repr(doc))
    doc = parses("s1: 'it''s here'\ns2: \"line\\nbreak\\tgap\"\n")
    check("quoted scalars with escapes", doc == {"s1": "it's here", "s2": "line\nbreak\tgap"}, repr(doc))

    # anchors, aliases, merge
    doc = parses("base: &b\n  color: red\n  size: 3\none:\n  <<: *b\n  size: 9\n")
    check("merge key, explicit wins", doc["one"] == {"color": "red", "size": 9}, repr(doc["one"]))
    check("anchor value kept as its own key", doc["base"] == {"color": "red", "size": 3}, repr(doc["base"]))
    doc = parses("base: &b {p: 1, q: 2}\nc: {<<: *b, q: 5}\n")
    check("merge inside a flow mapping", doc["c"] == {"p": 1, "q": 5}, repr(doc["c"]))
    doc = parses("a: &x [1, 2]\nb: *x\n")
    check("alias to a sequence is a copy", doc["b"] == [1, 2] and doc["a"] is not doc["b"], repr(doc))

    # rejects: outside the subset, each names a line
    for text, want in (
            ("a: !!str x\n", "line 1"),
            ("a: |\n  block\n", "line 1"),
            ("a: >\n  folded\n", "line 1"),
            ("---\na: 1\n---\nb: 2\n", "line 3"),
            ("? complex\n: value\n", "line 1"),
            ("a: *missing\n", "no anchor"),
            ("a: 1\n\tb: 2\n", "line 2"),
            ("a: {b: 1\n", "not closed"),
            ("a: [1, 2\n", "not closed"),
            ("a: 'unclosed\n", "not closed"),
            ("key_without_colon\n", "must be a mapping"),
            ("- 1\n- 2\n", "must be a mapping")):
        got = rejects(text)
        check("reject %r" % text[:18], got is not None and want in got, repr(got))

    # the billion-laughs shape is stopped by the node cap
    bomb = "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
    for ch in "bcdefghij":
        prev = chr(ord(ch) - 1)
        bomb += "%s: &%s [*%s, *%s, *%s, *%s, *%s, *%s, *%s, *%s, *%s, *%s]\n" % (
            ch, ch, prev, prev, prev, prev, prev, prev, prev, prev, prev, prev)
    bomb += "top: *j\n"
    got = rejects(bomb)
    check("alias expansion is capped", got is not None and "too many nodes" in got, repr(got))

    # relative coordinates
    doc = parses("icons:\n  a: {x: 2, y: 1}\n  b: {x: \"+3\", y: \"-1\"}\n")
    model = build(doc)
    check("relative coordinates", model.icons["b"]["x"] == 5.0 and model.icons["b"]["y"] == 0.0,
          repr(model.icons["b"]))
    check("relative with no previous icon is rejected",
          rejects_build("icons:\n  a: {x: \"+1\", y: 0}\n") is not None)

    # -- colour validation: both classes
    check("a hex colour passes", check_color("#334155", "x") == "#334155")
    check("a named colour passes", check_color("lightgrey", "x") == "lightgrey")
    check("'none' passes", check_color("none", "x") == "none")
    for bad in ('red"/><script>', "rgb(1,2,3)", "#12", "#xyzxyz", "blue;red", "url(#a)"):
        raised = False
        try:
            check_color(bad, "x")
        except DrawError:
            raised = True
        check("colour %r rejected" % bad, raised)

    # -- the two required fixtures parse and draw
    for label, fixture in (("labels", FIXTURE_LABELS), ("curves", FIXTURE_CURVES)):
        doc = parses(fixture)
        warnings = []
        model = build(doc, warnings)
        svg = render_svg(model)
        check("fixture %s parses with no warnings" % label, warnings == [], repr(warnings))
        check("fixture %s draws an svg" % label, svg.startswith("<?xml") and "<svg " in svg
              and svg.rstrip().endswith("</svg>"), svg[:60])
        check("fixture %s has an icon rect per icon" % label,
              svg.count('rx="8"') == len(model.icons), "%d %d" % (svg.count('rx="8"'), len(model.icons)))

    # labels fixture: four connections, the resolved document, port and label text
    doc = parses(FIXTURE_LABELS)
    model = build(doc)
    check("labels: merge pulled icon defaults in",
          model.icons["source"]["iconFamily"] == "cisco2026" and model.icons["source"]["icon"] == "router",
          repr(model.icons["source"]))
    check("labels: four connections", len(model.connections) == 4, repr(len(model.connections)))
    svg = render_svg(model)
    check("labels: port labels present", ">eth0<" in svg and ">eth1<" in svg, "")
    check("labels: centered label 443 present", ">443<" in svg, "")
    check("labels: response path is dashed", 'stroke-dasharray="6,4"' in svg, "")

    # curves fixture: each curve shape produces a polyline with the right corners
    doc = parses(FIXTURE_CURVES)
    model = build(doc)
    curves = [c["curve"] for c in model.connections]
    check("curves: all four curve kinds", curves == ["curveLinear", "curveStepBefore",
          "curveStepAfter", "curveStep"], repr(curves))
    geo = Geometry(model)
    p1 = geo.center(0, 4, 1, 1)
    p2 = geo.center(3, 2, 1, 1)
    check("curveLinear is two points", _curve_points(p1, p2, "curveLinear") == [p1, p2])
    check("curveStepBefore turns at the start x",
          _curve_points(p1, p2, "curveStepBefore") == [p1, (p1[0], p2[1]), p2])
    check("curveStepAfter turns at the start y",
          _curve_points(p1, p2, "curveStepAfter") == [p1, (p2[0], p1[1]), p2])
    check("curveStep has a middle step", len(_curve_points(p1, p2, "curveStep")) == 4)

    # groups: a group endpoint draws a line to every member
    group_doc = (
        "icons:\n  a: {x: 0, y: 0}\n  b: {x: 0, y: 1}\n  c: {x: 3, y: 0}\n"
        "groups:\n  - name: pair\n    members: [a, b]\n"
        "connections:\n  - {endpoints: [pair, c]}\n")
    doc = parses(group_doc)
    model = build(doc)
    svg = render_svg(model)
    check("group draws one rect", svg.count('stroke-dasharray="4,4"') == 1, "")
    check("group endpoint draws a line per member", svg.count("<polyline") == 2,
          repr(svg.count("<polyline")))
    check("group member that is missing is rejected",
          rejects_build("icons:\n  a: {x: 0, y: 0}\n"
                        "groups:\n  - name: g\n    members: [a, ghost]\n") is not None)
    check("a group cycle is rejected",
          rejects_build("icons:\n  a: {x: 0, y: 0}\n"
                        "groups:\n  - {name: g, members: [h]}\n  - {name: h, members: [g]}\n") is not None)

    # connection to an unknown key is an error
    check("connection to an unknown key is rejected",
          rejects_build("icons:\n  a: {x: 0, y: 0}\n"
                        "connections:\n  - {endpoints: [a, ghost]}\n") is not None)
    check("a connection needs exactly two endpoints",
          rejects_build("icons:\n  a: {x: 0, y: 0}\n  b: {x: 1, y: 0}\n"
                        "connections:\n  - {endpoints: [a]}\n") is not None)

    # unknown keys become warnings, named with the section; the document still builds
    warnings = []
    build(parses("diagram:\n  columns: 2\n  rows: 2\n  wobble: 3\n"
                 "icons:\n  a: {x: 0, y: 0, sparkle: 1}\n"), warnings)
    check("unknown keys warn, named with the section",
          any("wobble" in w and "diagram" in w for w in warnings)
          and any("sparkle" in w and "icon" in w for w in warnings), repr(warnings))

    # hostile strings: markup and control characters come out escaped or cleaned
    hostile = ('diagram: {columns: 2, rows: 2}\n'
               'icons:\n  a:\n    x: 0\n    y: 0\n'
               '    text: "<script>alert(1)</script>"\n'
               'connections:\n'
               '  - {endpoints: [a, a], label: "x\\"/><g onload=bad()>"}\n')
    doc = parses(hostile)
    model = build(doc)
    svg = render_svg(model)
    check("markup in a name is escaped", "<script>" not in svg and "&lt;script&gt;" in svg, "")
    check("markup in a label is escaped", "onload=bad" in svg and "/><g" not in svg,
          "label should be escaped, not raw markup")
    hostile2 = parses('icons:\n  a:\n    x: 0\n    y: 0\n    text: "line1\\nctrl\\u001b[2Jend"\n')
    svg = render_svg(build(hostile2))
    check("control characters are cleaned from a name", "\x1b" not in svg and "line1ctrl" in svg, "")

    # colour injection through a value is refused before any drawing
    check("a markup colour value is refused",
          rejects_build('diagram: {columns: 1, rows: 1, fill: "white\\"/><script>"}\n') is not None)

    # -- the CLI flags, each with an assertion on the output
    with _temp_dir() as tmp:
        src = os.path.join(tmp, "doc.yml")
        with open(src, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(FIXTURE_LABELS)
        svg_out = os.path.join(tmp, "out.svg")
        code, out, err = run_cli(src, "--svg", svg_out)
        body = open(svg_out, encoding="utf-8").read() if code == 0 else ""
        check("--svg writes a file", code == 0 and "picture written to" in out
              and body.startswith("<?xml") and "</svg>" in body, out + err)
        code, out, err = run_cli(src, "--svg", svg_out)
        check("--svg will not replace an existing file", code == 1 and "already exists" in err, err)
        code, out, err = run_cli(src, "--json")
        parsed = json.loads(out) if code == 0 else {}
        check("--json prints the resolved document", code == 0
              and parsed["icons"]["source"]["x"] == 1 and len(parsed["connections"]) == 4, out[:80] + err)
        code, out, err = run_cli(src, "--check")
        check("--check validates only", code == 0 and out.startswith("OK:")
              and "3 icon(s)" in out and "4 connection(s)" in out, out + err)

        curves_src = os.path.join(tmp, "curves.yml")
        with open(curves_src, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(FIXTURE_CURVES)
        code, out, err = run_cli(curves_src, "--check")
        check("curves fixture passes --check with no warning",
              code == 0 and "0 warning(s)" in out and err == "", out + err)

        # bad and missing inputs
        empty = os.path.join(tmp, "empty.yml")
        open(empty, "w").close()
        bad = os.path.join(tmp, "bad.yml")
        with open(bad, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("a: |\n  block scalar\n")
        for label, argv, want_code, want_text in (
                ("missing file", [os.path.join(tmp, "absent.yml"), "--check"], 1, "cannot read"),
                ("a folder", [tmp, "--check"], 1, "cannot read"),
                ("empty file", [empty, "--check"], 1, "is empty"),
                ("outside the subset", [bad, "--check"], 1, "block scalar"),
                ("no document given", ["--check"], 2, ""),
                ("unknown flag", [src, "--nope"], 2, "")):
            code, out, err = run_cli(*argv)
            check("cli: %s" % label, code == want_code and (want_text == "" or want_text in err),
                  "%r %r" % (code, err))

    # -- forms of the same document that other YAML writers produce
    for name, text, want in (
            ("items as far left as their key", "a:\n- 1\n- b: 2\n  c: [x, y]\nd: z\n", {"a": [1, {"b": 2, "c": ["x", "y"]}], "d": "z"}),
            ("an apostrophe inside a word", "a: Bob's router # note\nb: don't\n", {"a": "Bob's router", "b": "don't"}),
            ("quotes, escapes and a comment", "a: \"x \\\" # y\" # z\n'k: 1': 'it''s: #1'\n", {"a": 'x " # y', "k: 1": "it's: #1"})):
        check("yaml: " + name, parse_yaml(text) == want, repr(parse_yaml(text)))
    base = {"diagram": {"rows": 2, "columns": 2}, "icons": {"a": {"text": "Z" + chr(0xFC) + "rich" + chr(7)}, "b": {"x": 1}}}
    pic = render_svg(build(dict(base, title={"text": "t", "subText": "s", "heightPercentage": 30},
                                groups=[{"name": "g", "members": ["a", "b"], "textLocation": "bottomRight"}],
                                notes={"n": {"text": "memo", "xAlign": "right", "yAlign": "top", "w": 1}})))
    check("letters of every language are drawn", ">Z" + chr(0xFC) + "rich</text>" in pic, pic[:200])
    check("the places of group and note texts are used", 'text-anchor="end">g</text>' in pic and 'text-anchor="end">memo</text>' in pic)
    height = float(re.search(r'<svg [^>]*height="([0-9.]+)"', pic).group(1))
    bar = float(re.search(r'<rect x="0" y="0" width="[0-9.]+" height="([0-9.]+)"', pic).group(1))
    check("the title takes its share of the height", abs(bar / height - 0.30) < 0.005, repr((bar, height)))
    for name, doc in (("a group twice", dict(base, groups=[{"name": "g", "members": ["a"]}] * 2)),
                      ("a coordinate without end", dict(base, icons={"a": {"x": float("inf")}}))):
        try:
            build(doc)
            check("refused: " + name, False)
        except DrawError:
            check("refused: " + name, True)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; the picture is also verified by rendering a fixture in a browser, "
          "which the tests here do not do)" % total[0])
    return 0


def rejects_build(text):
    """Return the error text when building fails, else None (used by selftest)."""
    try:
        build(parse_yaml(text))
        return None
    except DrawError as exc:
        return str(exc)


def _text_values(svg):
    """The text that sits between SVG tags, for the control-character check."""
    return "".join(re.findall(r">([^<]*)<", svg))


@contextlib.contextmanager
def _temp_dir():
    import tempfile
    d = tempfile.mkdtemp()
    try:
        yield d
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
