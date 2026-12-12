"""
Make one-page PDF of the report, with no third-party tools.

A PDF file is plain text with a few numbered blocks. This script writes those
blocks itself, so the project still needs nothing but Python.

Usage: python docs/make_report_pdf.py
"""

import re
from pathlib import Path

SOURCE = Path(__file__).with_name("one_page_project_report.md")
OUTPUT = Path(__file__).with_name("one_page_project_report.pdf")

PAGE_WIDTH = 595          # A4 in points (72 points = 1 inch)
PAGE_HEIGHT = 842
MARGIN = 34
FONT_NAMES = {"F1": "F1", "F2": "F2"}   # F1 normal, F2 bold
LEADING = 1.2                           # space between lines, as a factor of the text size


def clean(text):
    """Remove markdown marks and keep the text plain ASCII for the PDF fonts."""
    text = text.replace("**", "").replace("`", "")
    text = text.replace("\u2019", "'").replace("\u2013", "-").replace("\u2014", "-")
    return text.encode("ascii", "replace").decode("ascii")


def read_blocks(path):
    """Read the markdown file into (kind, text) blocks."""
    blocks = []
    paragraph = []

    def flush():
        if paragraph:
            blocks.append(("para", " ".join(paragraph)))
            paragraph.clear()

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            flush()
            blocks.append(("blank", ""))
        elif line.startswith("# "):
            flush()
            blocks.append(("title", clean(line[2:])))
        elif line.startswith("## "):
            flush()
            blocks.append(("heading", clean(line[3:])))
        elif line.startswith("- "):
            flush()
            blocks.append(("bullet", clean(line[2:])))
        elif re.match(r"^\d+\.\s", line):
            flush()
            blocks.append(("number", clean(line)))
        else:
            paragraph.append(clean(line))
    flush()
    return blocks


def text_width(text, size):
    """Rough width of a line in Helvetica. A little wide, so nothing overflows."""
    return len(text) * size * 0.53


def wrap(text, size, width):
    """Split one block into lines that fit the page width."""
    words = text.split()
    lines = []
    current = ""
    for word in words:
        trial = word if not current else current + " " + word
        if text_width(trial, size) <= width:
            current = trial
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def layout(blocks, size):
    """Return one entry per printed line: (text, font, size, space_before, indent)."""
    width = PAGE_WIDTH - 2 * MARGIN
    entries = []
    for kind, text in blocks:
        if kind == "blank":
            entries.append(("", "F1", size, size * 0.25, 0))
            continue
        if kind == "title":
            font, line_size, space = "F2", size + 4, 0
        elif kind == "heading":
            font, line_size, space = "F2", size + 1.5, size * 0.6
        else:
            font, line_size, space = "F1", size, size * 0.15

        indent = 14 if kind in ("bullet", "number") else 0
        prefix = "- " if kind == "bullet" else ""
        for index, line in enumerate(wrap(prefix + text, line_size, width - indent)):
            entries.append((line, font, line_size, space if index == 0 else 0, indent))
    return entries


def total_height(entries):
    height = 0
    for _, _, size, space, _ in entries:
        height += space + size * LEADING
    return height


def escape(text):
    """Escape the characters that mean something inside a PDF string."""
    return text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def page_commands(entries):
    """Turn the laid out lines into PDF drawing commands."""
    commands = []
    y = PAGE_HEIGHT - MARGIN
    for text, font, size, space, indent in entries:
        y -= space + size * LEADING
        if not text:
            continue
        commands.append("BT /%s %.1f Tf %.1f %.1f Td (%s) Tj ET"
                        % (FONT_NAMES[font], size, MARGIN + indent, y, escape(text)))
    return commands


def write_pdf(commands, path):
    """Write the PDF structure: catalog, pages, page, content and two fonts."""
    stream = "\n".join(commands).encode("latin-1")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] "
         "/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 4 0 R >>"
         % (PAGE_WIDTH, PAGE_HEIGHT)).encode("latin-1"),
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    ]

    output = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output += ("%d 0 obj\n" % number).encode("latin-1") + body + b"\nendobj\n"

    xref_at = len(output)
    output += ("xref\n0 %d\n" % (len(objects) + 1)).encode("latin-1")
    output += b"0000000000 65535 f \n"
    for offset in offsets:
        output += ("%010d 00000 n \n" % offset).encode("latin-1")
    output += ("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
               % (len(objects) + 1, xref_at)).encode("latin-1")
    path.write_bytes(output)


def main():
    blocks = read_blocks(SOURCE)
    limit = PAGE_HEIGHT - 2 * MARGIN
    best = None
    for size in (10, 9.5, 9, 8.5, 8, 7.5, 7):
        entries = layout(blocks, size)
        best = entries
        if total_height(entries) <= limit:
            print("Fits one page at %.1f point text." % size)
            break
    else:
        print("Warning: the text is longer than one page at 7 point. It will be cut.")

    write_pdf(page_commands(best), OUTPUT)
    print("Wrote %s (%d bytes)" % (OUTPUT.name, OUTPUT.stat().st_size))


if __name__ == "__main__":
    main()
