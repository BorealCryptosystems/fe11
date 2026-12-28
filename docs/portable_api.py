# SPDX-License-Identifier: Apache-2.0
"""Make Rustdoc HTML portable without changing rendered source or contracts."""
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path
import re


def portable_html(content, member):
    """Normalize URL attributes and use a crate-relative source description.

    Rustdoc on Windows can emit backslashes in source URLs and absolute paths
    in source-page descriptions. Only markup metadata is rewritten; text nodes,
    including the displayed Rust source, remain byte-for-byte unchanged, apart
    from the generated font-preload URL template handled explicitly below.
    """
    changes = []
    lines = content.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    class Markup(HTMLParser):
        def handle_starttag(self, tag, attrs):
            raw = self.get_starttag_text()
            updated = re.sub(
                r'\b(href|src|data-root-path|data-static-root-path)="([^"]*)"',
                lambda m: m[1] + '="' + escape(unescape(m[2]).replace('\\', '/'), quote=True) + '"', raw)
            if tag == 'meta' and dict(attrs).get('name') == 'description' and member.startswith('src/'):
                description = 'Source of the Rust file `' + member[4:].removesuffix('.html') + '`.'
                updated = re.sub(r'\bcontent="[^"]*"', 'content="' + escape(description, quote=True) + '"', updated)
            if updated != raw:
                line, column = self.getpos()
                start = offsets[line - 1] + column
                changes.append((start, start + len(raw), updated))

        handle_startendtag = handle_starttag

    Markup(convert_charrefs=False).feed(content)
    for start, end, replacement in reversed(changes):
        content = content[:start] + replacement + content[end:]
    # Rustdoc's generated font loader contains one URL template inside script
    # text rather than an HTML attribute. Normalize only this known path form.
    content = re.sub(r'href="([.\\/]+static\.files/)\$\{f\}"',
                     lambda m: 'href="' + m[1].replace('\\', '/') + '${f}"', content)
    return content


def normalize_tree(root):
    for path in Path(root).rglob('*.html'):
        before = path.read_text(encoding='utf8')
        after = portable_html(before, path.relative_to(root).as_posix())
        if after != before:
            path.write_text(after, encoding='utf8', newline='\n')
