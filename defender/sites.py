"""Map each access log file to the site that writes it.

The default `combined` log format does not record the host, so the site is
taken from which server block writes the file: its first `server_name`, which
is what nginx's `$server_name` holds and what the block map keys on.
"""

import os
import re

from defender import nginxconf


class SiteMap:
    """Result of attribution: log path -> site, plus problems found."""

    def __init__(self):
        self.sites = {}        # realpath -> site name (unambiguous only)
        self.ambiguous = {}    # realpath -> sorted list of candidate names
        self.declared = {}     # realpath -> set of names (all, for reporting)
        self.unsupported = []  # regex first server_names, which cannot key a block

    def site_for(self, path):
        """Site for a log file path (or a rotated copy of it), or None."""
        site = self.sites.get(os.path.realpath(path))
        if site is None and live_name(path) != path:
            site = self.sites.get(os.path.realpath(live_name(path)))
        return site

    def problems(self):
        return ["%s is written by several sites (%s); skipped"
                % (path, ", ".join(names))
                for path, names in sorted(self.ambiguous.items())] + [
            "server block with regex server_name %s cannot be blocked by path; "
            "put a plain name first" % name for name in self.unsupported]


ROTATED_RE = re.compile(r"(\.\d+)?(\.gz)?$")


def live_name(path):
    """`access.log.1` / `access.log.2.gz` -> `access.log` (logrotate's naming)."""
    return ROTATED_RE.sub("", path) or path


def _access_logs(directives, prefix):
    """access_log paths declared directly in a block; [] if none, None if off."""
    paths = []
    for d in nginxconf.find(directives, "access_log"):
        if not d.args:
            continue
        if d.args[0] == "off":
            return None
        if d.args[0].startswith("syslog:"):
            continue
        paths.append(nginxconf.resolve(d.args[0], prefix))
    return paths


def from_nginx_dump(dump_text, prefix=None):
    """Build a SiteMap from `nginx -T` output."""
    tree = nginxconf.load_tree(dump_text, prefix)
    files = nginxconf.split_dump(dump_text)
    if prefix is None and files:
        prefix = os.path.dirname(files[0][0])
    result = SiteMap()
    for http, server in nginxconf.http_servers(tree):
        names = [a for d in nginxconf.find(server.block, "server_name") for a in d.args]
        if not names or names[0] in ("", "_"):
            continue
        if names[0].startswith("~"):
            result.unsupported.append(names[0])
            continue
        logs = _access_logs(server.block, prefix)
        if logs == []:
            logs = _access_logs(http.block, prefix) or []
        for path in logs or []:
            if "$" in path:
                continue  # variable log paths cannot be attributed statically
            real = os.path.realpath(path)
            result.declared.setdefault(real, set()).add(names[0])
    for real, names in result.declared.items():
        if len(names) == 1:
            result.sites[real] = next(iter(names))
        else:
            result.ambiguous[real] = sorted(names)
    return result


def from_filenames(paths, host_regex):
    """Build a SiteMap from log filenames using a regex with a `host` group."""
    rx = re.compile(host_regex)
    result = SiteMap()
    for path in paths:
        match = rx.search(os.path.basename(live_name(path)))
        if match and match.group("host"):
            real = os.path.realpath(path)
            result.sites[real] = match.group("host")
            result.declared[real] = {match.group("host")}
    return result
