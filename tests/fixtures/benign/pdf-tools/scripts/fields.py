
#!/usr/bin/env python3
import json
import sys

from pypdf import PdfReader


def main(path):
    reader = PdfReader(path)
    fields = reader.get_fields() or {}
    print(json.dumps({name: str(field.get("/V", "")) for name, field in fields.items()}, indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
