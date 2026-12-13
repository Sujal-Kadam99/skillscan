
# Field naming

Form field names come from the PDF author. `/T` is the fully qualified name and
`/V` the current value. When a name contains dots, pypdf needs the partial name
flag set; see `scripts/fill.py` for how this bundle handles it.
