"""Test scurt care tine decoderul cinstit (A7).
Rulare din radacina Laborator_5:
    python -m pytest teste/ -q      (sau)      python teste/test_decode.py
"""
import sys
from pathlib import Path

# ca sa mearga si cu `python teste/test_decode.py`, nu doar cu pytest
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from arsenal.forensics.decode import (
    desfa, ghici_strat, citibil, desfa_straturi, sparge_xor, sparge_hash,
)
import hashlib


def test_ghici_strat():
    assert ghici_strat("%2Fetc") == "url"
    assert ghici_strat("48656c6c6f") == "hex"
    assert ghici_strat("U2FsdXQ=") == "base64"


def test_base64():
    strat, b = desfa("U2FsdXQ=")
    assert strat == "base64"
    assert b == b"Salut"


def test_citibil():
    assert citibil(b"Salut")
    assert not citibil(b"\x00\x01\x02")


def test_straturi_multiple():
    # bucla se opreste la primul rezultat citibil (asa cere fisa, A4)
    straturi, b = desfa_straturi("U2FsdXQ=")
    assert citibil(b)
    assert b == b"Salut"


def test_xor():
    cheie = 0x42
    clar = b"mesaj de test"
    cif = bytes(c ^ cheie for c in clar)
    rez = sparge_xor(cif)
    assert any(k == cheie and t == clar.decode() for k, t in rez)


def test_hash():
    parola = "parola123"
    h = hashlib.md5(parola.encode()).hexdigest()
    algo, gasit = sparge_hash(h, ["gresit", parola, "altceva"])
    assert algo == "md5"
    assert gasit == parola


if __name__ == "__main__":
    for nume, fn in sorted(globals().items()):
        if nume.startswith("test_") and callable(fn):
            fn()
            print("OK", nume)
    print("Toate testele au trecut.")
