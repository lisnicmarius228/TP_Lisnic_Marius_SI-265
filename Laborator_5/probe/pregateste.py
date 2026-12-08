#!/usr/bin/env python3
import os
import base64
import hashlib
import zipfile
import struct
from pathlib import Path

AICI = Path(__file__).resolve().parent
os.chdir(AICI)

# --- mesaj in mai multe straturi: text -> base64 -> base64 ----------------
clar = "SI-265 Lisnic Marius"
strat = base64.b64encode(base64.b64encode(clar.encode())).decode()
Path("mesaj.txt").write_text(strat)

# --- xor pe un octet ------------------------------------------------------
cheie = 0x5A
text = b"Secretul din laborator: XOR cu un octet"
Path("xor.bin").write_bytes(bytes(b ^ cheie for b in text))

# --- hash-uri de spart (md5, sha1, sha256) + wordlist ---------------------
parole = ["parola", "admin123", "luminarium"]
cuvinte = ["qwerty", "123456", "parola", "admin123", "luminarium", "pwncollege"]
Path("wordlist.txt").write_text("\n".join(cuvinte) + "\n")
with open("hashuri.txt", "w") as f:
    f.write(hashlib.md5(parole[0].encode()).hexdigest() + "\n")
    f.write(hashlib.sha1(parole[1].encode()).hexdigest() + "\n")
    f.write(hashlib.sha256(parole[2].encode()).hexdigest() + "\n")

# --- foto.jpg cu EXIF + GPS ----------------------------------------------
try:
    from PIL import Image
    import piexif
    img = Image.new("RGB", (320, 240), (90, 120, 160))
    def deg(v):
        g = int(v); m = int((v - g) * 60); s = int((((v - g) * 60) - m) * 60 * 100)
        return ((g, 1), (m, 1), (s, 100))
    lat, lon = 47.024512, 28.832157  # Chisinau, UTM
    gps = {
        piexif.GPSIFD.GPSLatitudeRef: "N",
        piexif.GPSIFD.GPSLatitude: deg(lat),
        piexif.GPSIFD.GPSLongitudeRef: "E",
        piexif.GPSIFD.GPSLongitude: deg(lon),
    }
    exif = {"0th": {piexif.ImageIFD.Make: "UTM", piexif.ImageIFD.Model: "Lab5"}, "GPS": gps}
    img.save("foto.jpg", exif=piexif.dump(exif))
except ImportError:
    # fara piexif: scriem EXIF/GPS manual, minimal
    from PIL import Image
    Image.new("RGB", (320, 240), (90, 120, 160)).save("foto.jpg")
    print("[i] piexif lipseste -> foto.jpg fara GPS (pip install piexif pentru GPS)")

# --- ascuns.png cu o arhiva ZIP lipita la coada ---------------------------
from PIL import Image
Image.new("RGB", (200, 200), (30, 30, 30)).save("ascuns.png")
zip_path = "_tmp_secret.zip"
with zipfile.ZipFile(zip_path, "w") as z:
    z.writestr("secret.txt", "FLAG{fisier_ascuns_prin_carving}")
with open("ascuns.png", "ab") as png, open(zip_path, "rb") as z:
    png.write(z.read())
os.remove(zip_path)

# --- challenge.bin: base64( xor( text ) ) + un hash de verificat ----------
secret = b"FLAG{challenge_forensics}"
xk = 0x17
ch = base64.b64encode(bytes(b ^ xk for b in secret))
Path("challenge.bin").write_bytes(ch + b"\n" + hashlib.sha256(b"cheie").hexdigest().encode())

print("[+] Fisiere generate in probe/:", sorted(p.name for p in AICI.iterdir()))
