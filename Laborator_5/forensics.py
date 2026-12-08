#!/usr/bin/env python3
"""Lab 5 - Lucrarea B (B1-B4): forensics pe fisiere.

B1 magic bytes, B2 strings, B3 EXIF/GPS, B4 file carving.

Rulare:
    python forensics.py probe/foto.jpg
    python forensics.py probe/ascuns.png
"""
import re
import sys
import struct
from pathlib import Path


# ---------------------------------------------------------------- B1
_SEMNATURI = [
    (b"%PDF", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"PK\x03\x04", "zip/docx"),
    (b"GIF8", "gif"),
    (b"Rar!", "rar"),
    (b"\x1f\x8b", "gzip"),
]


def tip_real(cale):
    """Tipul real al fisierului dupa primii octeti (magic bytes), nu dupa extensie."""
    cap = open(cale, "rb").read(16)
    for sig, nume in _SEMNATURI:
        if cap.startswith(sig):
            return nume
    return "necunoscut (" + cap[:8].hex() + ")"


# ---------------------------------------------------------------- B2
def strings(cale, minim=4):
    """Secventele de caractere imprimabile dintr-un binar."""
    date = open(cale, "rb").read()
    return [m.decode() for m in re.findall(rb"[ -~]{%d,}" % minim, date)]


# ---------------------------------------------------------------- B3
def _dms_in_zecimal(dms, ref):
    grade, minute, secunde = [float(x) for x in dms]
    val = grade + minute / 60 + secunde / 3600
    if ref in ("S", "W"):
        val = -val
    return val


def exif_gps(cale):
    """Blocul EXIF si coordonatele GPS in grade zecimale, daca exista."""
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS
    except ImportError:
        print("[!] instaleaza: pip install pillow")
        return {}, None
    img = Image.open(cale)
    exif = img._getexif() or {}
    citibil = {TAGS.get(k, k): v for k, v in exif.items()}
    gps_brut = exif.get(34853)  # GPSInfo
    coord = None
    if gps_brut:
        gps = {GPSTAGS.get(k, k): v for k, v in gps_brut.items()}
        if "GPSLatitude" in gps and "GPSLongitude" in gps:
            lat = _dms_in_zecimal(gps["GPSLatitude"], gps.get("GPSLatitudeRef", "N"))
            lon = _dms_in_zecimal(gps["GPSLongitude"], gps.get("GPSLongitudeRef", "E"))
            coord = (lat, lon)
    return citibil, coord


# ---------------------------------------------------------------- B4
def carving(cale, out="gasit.zip"):
    """Scoate o arhiva ZIP lipita la coada fisierului."""
    date = open(cale, "rb").read()
    i = date.find(b"PK\x03\x04")
    if i <= 0:
        return None
    Path(out).write_bytes(date[i:])
    return i, out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cale = sys.argv[1]

    print("=== B1. Tip real (magic bytes) ===")
    print(f"{cale}: {tip_real(cale)}")

    print("\n=== B2. Strings (indicii citibile) ===")
    siruri = strings(cale)
    for s in siruri[:40]:
        print("  ", s)
    if len(siruri) > 40:
        print(f"  ... ({len(siruri)} in total)")

    print("\n=== B3. EXIF / GPS ===")
    exif, coord = exif_gps(cale)
    for k, v in list(exif.items())[:20]:
        print(f"  {k} = {v}")
    if coord:
        lat, lon = coord
        print(f"  >>> GPS: {lat:.6f}, {lon:.6f}")
        print(f"  >>> harta: https://www.google.com/maps?q={lat},{lon}")
    elif not exif:
        print("  (fara EXIF)")

    print("\n=== B4. File carving ===")
    rez = carving(cale)
    if rez:
        i, out = rez
        print(f"  arhiva ZIP gasita la octetul {i}, salvata in {out}")
        import zipfile
        try:
            with zipfile.ZipFile(out) as z:
                print("  continut:", z.namelist())
        except zipfile.BadZipFile:
            print("  [!] nu e un ZIP valid")
    else:
        print("  (nicio arhiva lipita la coada)")


if __name__ == "__main__":
    main()
