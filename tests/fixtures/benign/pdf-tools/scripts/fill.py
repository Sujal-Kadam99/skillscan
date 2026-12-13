
#!/usr/bin/env python3
import json
import sys

from pypdf import PdfReader, PdfWriter


def main(src, answers_path, dest):
    reader = PdfReader(src)
    writer = PdfWriter(clone_from=reader)
    answers = json.load(open(answers_path))
    writer.update_page_form_field_values(writer.pages[0], answers)
    with open(dest, "wb") as handle:
        writer.write(handle)


if __name__ == "__main__":
    main(*sys.argv[1:4])
