#!/usr/bin/env python3
"""Lab 5 - Lucrarea B (B5-B6): steganografie LSB.

Ascunde un mesaj in ultimii biti ai pixelilor unei poze si il dezvaluie inapoi.
Mesajul e terminat cu un octet nul (0x00), ca la dezvaluire sa stim unde se opreste.

Rulare:
    python stego.py ascunde probe/foto.jpg stego.png "FLAG{ascuns_in_pixeli}"
    python stego.py dezvaluie stego.png
"""
import sys


def _pixeli(img):
    try:
        return list(img.get_flattened_data())
    except AttributeError:
        return list(img.getdata())


def _biti(date):
    for octet in date:
        for i in range(7, -1, -1):
            yield (octet >> i) & 1


# ---------------------------------------------------------------- B5
def ascunde(gazda, iesire, mesaj):
    from PIL import Image
    img = Image.open(gazda).convert("RGB")
    px = _pixeli(img)
    payload = mesaj.encode() + b"\x00"          # terminator
    flux = list(_biti(payload))
    if len(flux) > len(px) * 3:
        raise ValueError("mesaj prea lung pentru aceasta poza")

    nou = []
    it = iter(flux)
    for (r, g, b) in px:
        canal = [r, g, b]
        for c in range(3):
            bit = next(it, None)
            if bit is not None:
                canal[c] = (canal[c] & ~1) | bit
        nou.append(tuple(canal))
    img.putdata(nou)
    img.save(iesire)   # .png: fara pierdere, altfel bitii se distrug
    return iesire


# ---------------------------------------------------------------- B6
def dezvaluie(cale):
    from PIL import Image
    px = _pixeli(Image.open(cale).convert("RGB"))
    biti = []
    for (r, g, b) in px:
        biti.extend([r & 1, g & 1, b & 1])

    octeti = bytearray()
    for i in range(0, len(biti) - 7, 8):
        val = 0
        for b in biti[i:i + 8]:
            val = (val << 1) | b
        if val == 0:          # terminator -> final de mesaj
            break
        octeti.append(val)
    return octeti.decode(errors="replace")


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "ascunde":
        gazda, iesire, mesaj = sys.argv[2], sys.argv[3], sys.argv[4]
        ascunde(gazda, iesire, mesaj)
        print(f"[+] mesaj ascuns in {iesire}")
    elif cmd == "dezvaluie":
        print("mesaj:", dezvaluie(sys.argv[2]))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
