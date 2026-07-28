"""Convert SNMP_Traps_32.1.md (ExtremeXOS Traps Reference) into a
trap-descriptions properties file for the analyzer knowledge base."""
import os
import re
import sys

# Paths resolve relative to this script's own directory (knowledge_base/),
# so the converter works from any copy of the project.
# Override: python convert_traps_md.py [input.md] [output.properties]
_HERE = os.path.dirname(os.path.abspath(__file__))
MD  = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_HERE, 'SNMP_Traps_32.1.md')
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(_HERE, 'extreme-traps-32.1.properties')

text = open(MD, encoding='utf-8', errors='replace').read()
lines = text.splitlines()

FOOTER_RE = re.compile(r'ExtremeXOS|Switch Engine.*SNMP|Traps Reference|^\s*$|^## \d+$|^\d+\s*$')
TRAP_RE   = re.compile(r'^Trap\s*:\s*(\S+)')
OID_RE    = re.compile(r'^## OID\s*:\s*"([\d.]+)"')

def clean_desc(buf):
    out = []
    for ln in buf:
        ln = ln.strip()
        if not ln or ln in ('## Description', 'Object ID'):
            continue
        if FOOTER_RE.search(ln) and not ln.startswith('A ') :
            # footer/page junk — but keep normal sentences that merely match ^$ etc.
            if 'ExtremeXOS' in ln or 'Traps Reference' in ln or re.fullmatch(r'#* ?\d+', ln):
                continue
        out.append(ln)
    d = ' '.join(out)
    d = re.sub(r'##+ ?', '', d); d = re.sub(r'\s+', ' ', d).strip()
    # First 1-2 sentences, capped at 220 chars
    m = re.match(r'(.{20,220}?\.)\s', d + ' ')
    if m:
        d = m.group(1)
    return d[:220]

entries = {}          # oid -> (name, desc)
desc_buf, in_desc = [], False
pending_desc = ''
pending_name = ''

for i, ln in enumerate(lines):
    s = ln.strip()
    if s == '## Description':
        in_desc, desc_buf = True, []
        continue
    if s == 'Object ID':
        in_desc = False
        pending_desc = clean_desc(desc_buf)
        continue
    if in_desc:
        desc_buf.append(ln)
        continue
    m = TRAP_RE.match(s)
    if m:
        pending_name = m.group(1).strip()
        continue
    m = OID_RE.match(s)
    if m and pending_name:
        oid = m.group(1)
        if oid not in entries:      # keep first occurrence
            entries[oid] = (pending_name, pending_desc)
        pending_name, pending_desc = '', pending_desc

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('# Auto-generated from SNMP_Traps_32.1.md (ExtremeXOS & Switch Engine\n')
    f.write('# SNMP Traps Reference v32.1, June 2022). Do not hand-edit — put manual\n')
    f.write('# additions in trap-descriptions.properties instead.\n')
    f.write(f'# {len(entries)} trap definitions.\n\n')
    for oid in sorted(entries, key=lambda o: [int(x) for x in o.split('.')]):
        name, desc = entries[oid]
        line = f'{oid} = {name}'
        if desc:
            line += f' — {desc}'
        f.write(line + '\n')

print(f'wrote {len(entries)} entries to {OUT}')
# Spot checks
for probe in ('1.3.6.1.4.1.1916.4.15.0.2', '1.3.6.1.6.3.1.1.5.3', '1.3.6.1.4.1.1916.1.1.1.45.2.1'):
    if probe in entries:
        n, d = entries[probe]
        print(f'  {probe} -> {n} | {d[:80]}')
