# Laborator 5 — Informații invizibile: forensics și steganografie

**Student:** Lisnic Marius, grupa SI-265
**Profesor:** Cristian G.

Cod în Python. Se predă codul și output-ul, nu capturi de ecran.

## Structură

```
Laborator_5/
├── arsenal/forensics/decode.py   # Lucrarea A: decoder universal
├── arsenal/forensics/fisa.json   # fișa unui mesaj decodat (A7)
├── forensics.py                  # Lucrarea B, B1–B4: magic bytes, strings, EXIF/GPS, carving
├── stego.py                      # Lucrarea B, B5–B6: steganografie LSB
├── teste/test_decode.py          # testul care trece (A7)
├── probe/pregateste.py           # generează fișierele de analizat
└── raport.md                     # ce am decodat, spart, găsit
```

## Cum rulez

```bash
pip install pillow
# daca vrei GPS in foto.jpg generata de pregateste.py:
pip install piexif

# 0. generez fisierele de analizat
python probe/pregateste.py

# --- Lucrarea A ---
python arsenal/forensics/decode.py probe/mesaj.txt --fisier         # straturi de codare
python arsenal/forensics/decode.py --xor probe/xor.bin              # sparge XOR
python arsenal/forensics/decode.py --hash probe/hashuri.txt --wordlist probe/wordlist.txt
python teste/test_decode.py                                         # sau: python -m pytest teste/ -q

# --- Lucrarea B ---
python forensics.py probe/foto.jpg        # magic bytes, strings, EXIF/GPS
python forensics.py probe/ascuns.png      # carving: scoate arhiva ascunsa
python stego.py ascunde probe/foto.jpg stego.png "FLAG{ascuns_in_pixeli}"
python stego.py dezvaluie stego.png
```

> Dacă primești de la asistent scriptul oficial `probe/pregateste.py`, folosește-l pe
> acela și rulează din nou — valorile (cheia XOR, parolele, GPS, flag-urile) se pot
> schimba, deci actualizează `raport.md` cu noul output.
