# Raport — Laborator 5: forensics și steganografie

**Student:** Lisnic Marius, grupa SI-265 · **Profesor:** Cristian G.

Fișierele de analizat au fost generate cu `python probe/pregateste.py`. Mai jos sunt
rezultatele obținute de uneltele scrise de mine. Comenzile exacte sunt în `README.md`.

## Lucrarea A — decoder universal

**Mesaj în straturi** (`probe/mesaj.txt`)
Decoderul a recunoscut două straturi `base64` suprapuse și le-a desfăcut în buclă:

```
straturi: base64 -> base64
rezultat: SI-265 Lisnic Marius
```

**XOR cu cheie de un octet** (`probe/xor.bin`)
Din cele 256 de chei posibile, una singură dă text citibil:

```
cheie = 0x5A (90)
text  = Secretul din laborator: XOR cu un octet
```

**Hash-uri de parolă** (`probe/hashuri.txt`, dicționar `probe/wordlist.txt`)
Algoritmul e identificat după lungimea hash-ului, apoi parola e găsită în wordlist:

| Algoritm | Lungime | Parola găsită |
|----------|---------|---------------|
| md5      | 32      | `parola`      |
| sha1     | 40      | `admin123`    |
| sha256   | 64      | `luminarium`  |

Testul `teste/test_decode.py` trece (recunoaștere strat, base64, citibil, straturi
multiple, XOR, hash).

## Lucrarea B — forensics pe fișiere și mesaj ascuns

**B1. Tip real (magic bytes)** — `foto.jpg` → `jpeg` (`FF D8 FF`), `ascuns.png` → `png`
(`89 50 4E 47`). Tipul se citește din primii octeți, nu din extensie.

**B2. Strings** — în `ascuns.png` apare un indiciu citibil: `secret.txt` și conținutul
`FLAG{fisier_ascuns_prin_carving}`, plus semnătura `PK` a unei arhive.

**B3. EXIF / GPS** (`probe/foto.jpg`)

```
Make = UTM · Model = Lab5
GPS: 47.024511, 28.832156
harta: https://www.google.com/maps?q=47.024511,28.832156
```

Coordonatele vin ca (grade, minute, secunde) + emisfera și au fost convertite în grade
zecimale. De aici valoarea EXIF pentru OSINT și motivul să ștergi metadatele înainte de
a publica o poză.

**B4. File carving** (`probe/ascuns.png`) — o arhivă ZIP e lipită la coada imaginii,
începând de la octetul **588**. Extrasă în `gasit.zip`, conține `secret.txt`:
`FLAG{fisier_ascuns_prin_carving}`.

**B5–B6. Steganografie LSB** — am ascuns un mesaj în ultimul bit al canalelor RGB din
`foto.jpg`, am salvat `stego.png` (PNG, fără pierdere) și l-am citit înapoi:

```
mesaj dezvăluit: FLAG{ascuns_in_pixeli}
```

Dezvăluirea e inversul ascunderii: adun ultimii biți, îi grupez câte 8 în octeți și mă
opresc la primul octet nul (terminatorul mesajului).

## Opțional — challenge.bin

Fișierul combină un strat de encoding peste un XOR: linia 1 este
`base64( xor_0x17( mesaj ) )`, iar linia 2 este un `sha256` de verificare. Pașii:
base64-decode → XOR cu `0x17` pe fiecare octet → `FLAG{challenge_forensics}`.
