"""HTML rendering with escaping on by default.

`render(template, **values)` substitutes ${name} placeholders. Every value is
HTML-escaped unless it is a Markup instance, which is only produced by this
module's helpers (so the escaping cannot be forgotten at a call site).
"""

import datetime
import html
import string
from urllib.parse import urlencode

from defender.common import display


class Markup(str):
    """A string that is already safe HTML."""

    def __add__(self, other):
        return Markup(str.__add__(self, escape(other)))


def escape(value):
    if isinstance(value, Markup):
        return value
    if value is None:
        return Markup("")
    return Markup(html.escape(display(value), quote=True))


def render(template, **values):
    return Markup(string.Template(template).substitute(
        {k: escape(v) for k, v in values.items()}))


def join(parts, sep=""):
    return Markup(escape(sep).join(escape(p) for p in parts))


VOID = {"input", "br", "hr", "meta", "link", "img"}


def tag(element, content="", /, **attrs):
    """<element attr="...">content</element>; attrs ending in _ lose it (class_)."""
    attr_html = "".join(
        ' %s="%s"' % (k.rstrip("_").replace("_", "-"), escape(v))
        for k, v in attrs.items() if v is not None and v is not False)
    if element in VOID:
        return Markup("<%s%s>" % (element, attr_html))
    return Markup("<%s%s>%s</%s>" % (element, attr_html, escape(content), element))


def link(href, text, **attrs):
    return tag("a", text, href=href, **attrs)


def url(path, **params):
    clean = {k: v for k, v in params.items() if v not in (None, "")}
    return path + ("?" + urlencode(clean) if clean else "")


def ts(epoch):
    """Unix seconds -> '2026-12-15 17:05:44 UTC' in a <time> element."""
    if not epoch:
        return Markup("&ndash;")
    dt = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
    return tag("time", dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
               datetime=dt.strftime("%Y-%m-%dT%H:%M:%SZ"))


def ago(epoch, now):
    if not epoch:
        return "never"
    s = max(0, int(now) - int(epoch))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= size:
            return "%d%s ago" % (s // size, unit)
    return "%ds ago" % s


def table(headers, rows, empty="Nothing here yet.", class_="data"):
    if not rows:
        return tag("p", empty, class_="empty")
    head = tag("thead", tag("tr", join(tag("th", h) for h in headers)))
    body = tag("tbody", join(tag("tr", join(tag("td", c) for c in row)) for row in rows))
    return tag("table", head + body, class_=class_)


def csrf_field(req):
    return render('<input type="hidden" name="csrf" value="${v}">',
                  v=req.session["csrf"] if req.session else "")


# Navigation: (path, label). Feature modules append to it when they register.
NAV = [("/", "Overview")]

LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} &middot; Matchbox Defender</title>
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<header class="top">
  <a class="brand" href="/">Matchbox Defender</a>
  <nav>${nav}</nav>
  <div class="me">${me}</div>
</header>
<main>
${flash}
<h1>${title}</h1>
${body}
</main>
</body>
</html>
"""


def page(req, title, body, flash=None):
    nav, me = Markup(""), Markup("")
    if req.session:
        nav = join(link(p, label, class_="active" if _active(req.path, p) else None)
                   for p, label in NAV)
        me = render('<span>${user}</span> <form method="post" action="/logout" class="inline">'
                    '${csrf}<button class="link">Sign out</button></form>',
                    user=req.session["username"], csrf=csrf_field(req))
    flash_html = tag("div", flash[1], class_="flash " + flash[0]) if flash else Markup("")
    return render(LAYOUT, title=title, body=body, nav=nav, me=me, flash=flash_html)


def _active(current, path):
    return current == path if path == "/" else current.startswith(path)
