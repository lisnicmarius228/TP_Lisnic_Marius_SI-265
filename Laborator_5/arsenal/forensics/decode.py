#!/usr/bin/env python3
"""Lab 5 - Lucrarea A: decoder universal.

Recunoaste stratul de codare al unui sir (base64 / hex / url), il desface,
desface mai multe straturi la rand, sparge un XOR cu cheie de un octet si
sparge un hash de parola prin dictionar.

Rulare:
    python arsenal/forensics/decode.py "NTM1OTU3NTk="        # un sir
    python arsenal/forensics/decode.py probe/mesaj.txt --fisier
    python arsenal/forensics/decode.py --xor probe/xor.bin
    python arsenal/forensics/decode.py --hash probe/hashuri.txt --wordlist probe/wordlist.txt
"""
import re
import json
import base64
import hashlib
import argparse
from pathlib import Path
from urllib.parse import unquote


# ---------------------------------------------------------------- A2
def ghici_strat(s):
    """Ghiceste codarea dupa forma sirului. Ordinea conteaza:
    intai url (%xx), apoi hex (strict), apoi base64 (alfabetul cel mai larg)."""
    if "%" in s and re.search(r"%[0-9A-Fa-f]{2}", s):
        return "url"
    compact = s.strip()
    if len(compact) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", compact):
        return "hex"
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) % 4 == 0:
        return "base64"
    return "necunoscut"


# ---------------------------------------------------------------- A3
def desfa(s):
    """Decodeaza un strat. Intoarce (strat, rezultat_bytes)."""
    strat = ghici_strat(s)
    if strat == "base64":
        return strat, base64.b64decode(s)
    if strat == "hex":
        return strat, bytes.fromhex(s.strip())
    if strat == "url":
        return strat, unquote(s).encode()
    return strat, s.encode()


# ---------------------------------------------------------------- A4
def citibil(b):
    """True daca toti octetii sunt imprimabili ASCII (32..126)."""
    return len(b) > 0 and all(32 <= c < 127 for c in b)


def desfa_straturi(val, maxim=8):
    """Decodeaza in bucla cat timp rezultatul e tot o codare recunoscuta.
    Se opreste la primul rezultat citibil care nu mai arata a codare (sau
    dupa `maxim` pasi, ca sa nu intre in bucla infinita)."""
    straturi = []
    ultim = val.encode() if isinstance(val, str) else val
    for _ in range(maxim):
        s = val if isinstance(val, str) else val.decode(errors="replace")
        if ghici_strat(s) == "necunoscut":
            break
        strat, b = desfa(s)
        straturi.append(strat)
        ultim = b
        if citibil(b) and ghici_strat(b.decode()) == "necunoscut":
            return straturi, b
        try:
            val = b.decode()
        except UnicodeDecodeError:
            break
    return straturi, ultim


# ---------------------------------------------------------------- A5
def sparge_xor(date):
    """Incearca toate cele 256 de chei de un octet; intoarce (cheie, text)."""
    rezultate = []
    for k in range(256):
        clar = bytes(b ^ k for b in date)
        if citibil(clar):
            rezultate.append((k, clar.decode()))
    return rezultate


# ---------------------------------------------------------------- A6
_ALGO = {32: "md5", 40: "sha1", 64: "sha256"}


def sparge_hash(tinta, cuvinte):
    """Identifica algoritmul dupa lungime si cauta parola in wordlist."""
    tinta = tinta.strip().lower()
    algo = _ALGO.get(len(tinta))
    if algo is None:
        return algo, None
    h = getattr(hashlib, algo)
    for cuv in cuvinte:
        cuv = cuv.strip()
        if h(cuv.encode()).hexdigest() == tinta:
            return algo, cuv
    return algo, None


# ---------------------------------------------------------------- A7
def main():
    p = argparse.ArgumentParser(description="Decoder universal (Lab 5, Lucrarea A)")
    p.add_argument("intrare", nargs="?", help="un sir sau o cale de fisier")
    p.add_argument("--fisier", action="store_true", help="trateaza intrarea ca fisier")
    p.add_argument("--xor", metavar="CALE", help="sparge XOR pe un fisier binar")
    p.add_argument("--hash", metavar="CALE", help="fisier cu hash-uri de spart")
    p.add_argument("--wordlist", metavar="CALE", default="probe/wordlist.txt")
    p.add_argument("-o", "--out", default="arsenal/forensics/fisa.json")
    a = p.parse_args()

    fisa = {}

    if a.xor:
        date = Path(a.xor).read_bytes()
        rez = sparge_xor(date)
        for k, text in rez:
            print(f"XOR  cheie={k} ({k:#04x}): {text}")
        fisa["xor"] = [{"cheie": k, "text": t} for k, t in rez]

    if a.hash:
        try:
            cuvinte = Path(a.wordlist).read_text(encoding="latin1").splitlines()
        except FileNotFoundError:
            cuvinte = []
            print(f"[!] lipseste wordlist-ul: {a.wordlist}")
        fisa["hash"] = []
        for linie in Path(a.hash).read_text().splitlines():
            linie = linie.strip()
            if not linie:
                continue
            algo, parola = sparge_hash(linie, cuvinte)
            print(f"HASH {linie[:12]}...  algoritm={algo}  parola={parola}")
            fisa["hash"].append({"hash": linie, "algoritm": algo, "parola": parola})

    if a.intrare is not None:
        if a.fisier:
            s = Path(a.intrare).read_text().strip()
        else:
            s = a.intrare
        straturi, b = desfa_straturi(s)
        try:
            rezultat = b.decode()
        except UnicodeDecodeError:
            rezultat = b.hex()
        print(f"straturi: {' -> '.join(straturi) or 'necunoscut'}")
        print(f"rezultat: {rezultat}")
        fisa["straturi"] = straturi
        fisa["rezultat"] = rezultat

    if fisa:
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(fisa, ensure_ascii=False, indent=2))
        print(f"[+] fisa salvata in {out}")
    else:
        p.print_help()


if __name__ == "__main__":
    main()
