---
name: xorcrypt
description: Arbete i xorcrypt-repot (kursens slutinlämning, shellcode-XOR-verktyg). Använd när en uppgift rör xorcrypt.py, loader-format, escaped-text-tolkning eller detta repo.
---

# xorcrypt

Kursprojekt (obligatorisk slutinlämning ~jan–feb): Python CLI som XOR-krypterar
shellcode till loader-vänliga format. XOR är *obfuskering, inte kryptering* —
det ska stå kvar i README:n.

## Innan du kodar

- Läs README.md — alla beteenden (key-precedens, format, escaped-tolkning)
  är dokumenterade där. Ändra aldrig beteende utan att uppdatera README i
  **samma commit**.
- Sök efter existerande helper innan du skriver en ny:
  `grep -n "def " xorcrypt.py` — filen ska förbli liten och beroendefri
  (Python stdlib only, inga pip-paket).

## Kurskrav som får inte brytas

- **argparse** för alla flaggor (utskriftsmeny = underkänt).
- Clean errors och timestamps på utdata.
- Flerformaten `raw`/`python`/`c` och escaped-text-indata ska fungera kvar.

## Inner loop (verifierade kommandon)

Round-trip (kryptera med nyckel, dekryptera med samma, jämför — ska vara
identiska):

```bash
python3 xorcrypt.py --in raw.bin --out /tmp/e.bin --key 0x42 --format raw
python3 xorcrypt.py --in /tmp/e.bin --out /tmp/d.bin --key 0x42 --format raw
cmp raw.bin /tmp/d.bin && echo PASS
```

Kör en ratchet för TODO/FIXME-markörer (ska aldrig öka):

```bash
python3 ~/.hermes/scripts/ratchet_check.py . --baseline .ratchet.json
```

## Finish gate

1. Round-trip PASS (ovan).
2. `py_compile` utan fel: `python3 -m py_compile xorcrypt.py`.
3. Ratchet ok (ovan).
4. README uppdaterad om beteendet ändrats — **samma commit**.
5. Commit med tydligt meddelande; märk API-brytande ändringar med
   `Breaking:` först i commit-raden.
