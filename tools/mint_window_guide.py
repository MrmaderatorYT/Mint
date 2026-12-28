#!/usr/bin/env python3
"""Write docs/user/windows.md and docs/user/windows-uk.md from the help of the app.

The app explains each window of its Ghidra-style look in res/values*/ghidra_help.xml. These pages repeat those
texts for people who read before they install, so the texts are changed only there.

Usage: mint_window_guide.py [--check]
With --check nothing is written, and the exit status is 1 when a page is not up to date.
"""

import argparse
from pathlib import Path
import re
import sys
import textwrap
import xml.etree.ElementTree as ElementTree


ROOT = Path(__file__).resolve().parents[1]
WIDTH = 80
# The topics about the windows in the order of the app: WorkspaceHelp.GHIDRA_GROUPS.
WINDOWS = (1, 21, 2, 4, 5, 3, 6, 23, 7, 8, 15, 22, 9)
DICTIONARY = 24
PAGES = {
    "values": ("windows.md", """\
# What each window shows

Mint can show a program in windows like those of Ghidra. This page explains
each of them: what it is, what it is for and how to read it. The app has the
same texts: touch the question mark in the title of a window, or press `F1`.

[Coming from Ghidra](from-ghidra.md) tells how to choose this look and compares
the names and the keys. [Українською](windows-uk.md).

Status of this page: `mixed`. The windows were rendered on a computer with the
real engine and sample files. The examples are illustrations: names, addresses
and numbers depend on your program.

<!-- Written by tools/mint_window_guide.py from the help of the app. Change the texts there. -->
""", "Contents"),
    "values-uk": ("windows-uk.md", """\
# Що показує кожне вікно

Mint може показувати програму у вікнах, схожих на вікна Ghidra. Ця сторінка
пояснює кожне з них: що це, навіщо воно і як його читати. Ті самі тексти є в
застосунку: натисніть знак питання в заголовку вікна або клавішу `F1`.

[In English](windows.md). Як вибрати цей вигляд і чим він відрізняється від
Ghidra, розповідає сторінка [Coming from Ghidra](from-ghidra.md) (англійською).

Стан сторінки: `mixed`. Вікна перевірено на комп’ютері зі справжнім рушієм і
файлами-зразками. Приклади умовні: назви, адреси й числа залежать від вашої
програми.

<!-- Written by tools/mint_window_guide.py from the help of the app. Change the texts there. -->
""", "Зміст"),
}


def unescape(text):
    """The text of a string resource as the app shows it."""
    quoted = len(text) > 1 and text.startswith('"') and text.endswith('"')
    return re.sub(r"\\(.)", lambda found: "\n" if found[1] == "n" else found[1], text[1:-1] if quoted else text)


def topics(folder):
    root = ElementTree.parse(ROOT / "app/src/main/res" / folder / "ghidra_help.xml").getroot()
    lists = {found.get("name"): [unescape(item.text or "") for item in found.findall("item")]
             for found in root.findall("string-array")}
    return list(zip(*(lists["ghidra_help_" + name] for name in ("topics", "bodies", "examples", "explanations"))))


def markdown(text):
    """One paragraph, heading or entry of a list without characters that Markdown would take for its own."""
    return re.sub(r"(?<!\w)([*_])|([*_])(?!\w)|([<\[\]|])", lambda found: "\\" + found[0], text)


def body(text):
    out = []
    for line in text.split("\n"):
        if line.startswith("# "):
            out += ["", "**" + markdown(line[2:]) + "**", ""]
        elif line.startswith("• "):
            out.append(textwrap.fill("- " + markdown(line[2:]), WIDTH, subsequent_indent="  ",
                                     break_long_words=False, break_on_hyphens=False))
        elif line:
            # A list needs an empty line in front of it, and so does the text after one.
            out += ["", textwrap.fill(markdown(line), WIDTH, break_long_words=False, break_on_hyphens=False), ""]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip("\n")


def spaced(text):
    """Puts an empty line between a paragraph and the list that follows it."""
    return re.sub(r"(?m)^(?!- |  )(.+)\n(?=- )", r"\1\n\n", text)


def anchor(title):
    return re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-")


def page(folder):
    name, head, contents = PAGES[folder]
    all_topics = topics(folder)
    parts = [head]
    order = (DICTIONARY, *WINDOWS)
    parts.append("## " + contents + "\n\n" + "\n".join(
        "- [" + all_topics[index][0] + "](#" + anchor(all_topics[index][0]) + ")" for index in order) + "\n")
    for index in order:
        title, text, example, explanation = all_topics[index]
        parts.append("## " + title + "\n\n" + spaced(body(text)) + "\n\n```text\n" + example.rstrip("\n") + "\n```\n\n"
                     + textwrap.fill(markdown(explanation), WIDTH, break_long_words=False, break_on_hyphens=False) + "\n")
    return name, "\n".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only tell whether the pages are up to date")
    arguments = parser.parse_args()
    old = []
    for folder in PAGES:
        name, text = page(folder)
        path = ROOT / "docs/user" / name
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            continue
        old.append(name)
        if not arguments.check:
            path.write_text(text, encoding="utf-8")
    if arguments.check and old:
        print("not up to date: " + ", ".join(old) + "; run python3 tools/mint_window_guide.py", file=sys.stderr)
        return 1
    print("up to date" if not old else "written: " + ", ".join(old))
    return 0


if __name__ == "__main__":
    sys.exit(main())
