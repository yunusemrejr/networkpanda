# OUI vendor table

`oui.tsv` is generated from the IEEE MA-L (24-bit Organizationally Unique Identifier) registry.

- Source: https://standards-oui.ieee.org/oui/oui.csv (IEEE MA-L registry)
- Regenerated: 2026-12-14
- Format: `AABBCC<TAB>Vendor name` (uppercase hex prefix, whitespace-collapsed vendor name, sorted by prefix)
- Only MA-L assignments with a 6-hex-digit prefix are included; MA-M/MA-S and malformed rows are skipped.

Regenerate from a freshly downloaded `oui.csv`:

```sh
python3 - <<'PY'
import csv, re
rows = {}
with open('/tmp/oui.csv', newline='', encoding='utf-8', errors='replace') as f:
    for row in csv.DictReader(f):
        a = (row.get('Assignment') or '').strip().upper()
        org = ' '.join((row.get('Organization Name') or '').replace('\t', ' ').split())
        if (row.get('Registry') or '').strip() == 'MA-L' and re.fullmatch(r'[0-9A-F]{6}', a) and org:
            rows[a] = org
with open('crates/np-core/data/oui.tsv', 'w', encoding='utf-8', newline='\n') as f:
    for a in sorted(rows):
        f.write(f'{a}\t{rows[a]}\n')
PY
```
