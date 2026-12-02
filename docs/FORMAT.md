# Format pliku Powerlock v3

Status: **propozycja do przeglądu** (przed implementacją). Wersja dokumentu: 0.1, 2026-12-02.

Ten dokument opisuje format plików tworzonych przez Powerlock 3.0. Celem jest, żeby dało się go zaimplementować niezależnie (np. w innym języku) wyłącznie na jego podstawie. Powerlock nie wymyśla własnych prymitywów kryptograficznych: używa Argon2id, HKDF-SHA256 i AES-256-GCM w konstrukcji strumieniowej (STREAM), zgodnej z opisem Hoang, Reyhanitabar, Rogaway, Vizár (2015).

Słowa „MUSI”, „NIE WOLNO”, „POWINIEN” mają znaczenie jak w RFC 2119.

## 1. Cele i zakres

- Poufność i integralność całego pliku: każda zmiana, obcięcie, doklejenie lub zamiana kolejności bloków MUSI zostać wykryta.
- Stałe zużycie pamięci (strumień w blokach), niezależnie od rozmiaru pliku.
- Wersjonowanie: przyszłe zmiany nie mogą psuć odczytu starych plików.
- Odczyt plików z wersji 2.x (bez nagłówka) jest obsługiwany osobno, patrz sekcja 9.

Poza zakresem (format tego NIE ukrywa): przybliżony rozmiar pliku, liczba plików w katalogu, czasy modyfikacji, istnienie pliku. Szczegóły w `docs/THREAT_MODEL.md`.

## 2. Oznaczenia i stałe

- Liczby wielobajtowe: big-endian (BE).
- Hasło: ciąg znaków znormalizowany do Unicode NFC, zakodowany jako UTF-8. Hasło puste jest niedozwolone.
- Rozszerzenie plików: `.plk` (czytnik akceptuje dowolną nazwę; rozpoznaje po magic).

| Stała | Wartość |
| --- | --- |
| `MAGIC` | `50 4C 4B 33` (ASCII `PLK3`) |
| Klucz | 32 bajty (AES-256) |
| Tag GCM | 16 bajtów |
| Nonce GCM | 12 bajtów |
| Domyślny rozmiar bloku | 2^20 B (1 MiB) |

## 3. Układ pliku

```
[ nagłówek ][ blok 0 ][ blok 1 ] ... [ blok N ]
```

Nagłówek ma dwie postacie, zależnie od pola `kdf_id`. Wspólny prefiks (8 bajtów):

| Offset | Rozmiar | Pole | Opis |
| --- | --- | --- | --- |
| 0 | 4 | `magic` | `PLK3` |
| 4 | 1 | `kdf_id` | 1 = Argon2id z hasła, 2 = HKDF z klucza katalogu |
| 5 | 1 | `flags` | bit 0 = pierwszy blok to metadane; bity 1–7 MUSZĄ być 0 |
| 6 | 1 | `chunk_log2` | log2 rozmiaru bloku jawnego tekstu, dozwolone 16–24 |
| 7 | 1 | `reserved` | MUSI być 0 |

### 3.1 Nagłówek dla `kdf_id = 1` (43 bajty)

| Offset | Rozmiar | Pole |
| --- | --- | --- |
| 8 | 4 | `m_kib`: pamięć Argon2id w KiB |
| 12 | 4 | `t`: liczba przebiegów |
| 16 | 4 | `p`: równoległość |
| 20 | 16 | `salt`: losowa sól, nowa dla każdego pliku |
| 36 | 7 | `nonce_prefix`: losowy, nowy dla każdego pliku |

Klucz pliku: `key = Argon2id(password, salt, m_kib, t, p, outlen = 32)` (wersja 0x13, RFC 9106).

Domyślne parametry przy zapisie: `m_kib = 65536` (64 MiB), `t = 3`, `p = 4` (drugie zalecenie RFC 9106). Zapisujący powinien podnosić je w nowych wydaniach, nie obniżać.

### 3.2 Nagłówek dla `kdf_id = 2` (31 bajtów)

| Offset | Rozmiar | Pole |
| --- | --- | --- |
| 8 | 16 | `file_salt`: losowa, nowa dla każdego pliku |
| 24 | 7 | `nonce_prefix`: losowy, nowy dla każdego pliku |

Klucz pliku: `key = HKDF-SHA256(ikm = dirkey, salt = file_salt, info = "powerlock-v3-file", L = 32)`. `dirkey` pochodzi z pliku `.powerlock-dir` (sekcja 7).

### 3.3 Walidacja nagłówka przez czytnik

Czytnik MUSI odrzucić plik (bez próby deszyfrowania), gdy: `magic` się nie zgadza, `m_kib < 8 × p` (wymóg Argon2), `kdf_id` jest nieznany, ustawiony jest nieznany bit `flags`, `reserved != 0`, `chunk_log2` poza 16–24, albo plik jest krótszy niż nagłówek.

Ochrona przed atakiem przez zasoby (parametry pochodzą z niezaufanego pliku): czytnik MUSI odrzucić `m_kib > 1 048 576` (1 GiB), `t > 10` lub `p > 16`. Czytnik powinien ostrzec, gdy `m_kib < 19 456` (19 MiB) lub `t < 2` (słabsze niż minimum OWASP), ale nie odmawia, bo to nie szkodzi nikomu poza autorem takiego pliku.

## 4. Bloki

Dane są dzielone na bloki jawnego tekstu po `2^chunk_log2` bajtów. Każdy blok jest szyfrowany osobno AES-256-GCM i zapisywany jako `ciphertext || tag` (długość jawnego tekstu + 16).

**Reguły długości.** Blok metadanych (sekcja 5) ma stałą długość. Wszystkie bloki danych oprócz ostatniego mają dokładnie pełny rozmiar. Ostatni blok ma od 0 do pełnego rozmiaru bajtów. Pusty blok jest dozwolony wyłącznie jako jedyny blok danych pustego pliku; plik, którego długość jest wielokrotnością rozmiaru bloku, kończy się pełnym blokiem oznaczonym jako ostatni (bez pustego bloku doklejonego na końcu).

**Nonce bloku** (12 bajtów):

```
nonce = nonce_prefix (7 B) || counter (4 B, BE) || last (1 B)
```

- `counter` zaczyna się od 0 i rośnie o 1 dla każdego bloku, wliczając blok metadanych.
- `last` = `0x01` dla ostatniego bloku pliku, w przeciwnym razie `0x00`.
- Przekroczenie `counter = 2^32 − 1` jest błędem zapisu.

**Dane uwierzytelniane (AAD)** każdego bloku: cały nagłówek pliku, bajt w bajt.

Wynik: zmiana dowolnego bajtu nagłówka, bloku, jego kolejności lub liczby bloków psuje tag któregoś bloku. Przy obcięciu pliku na granicy bloku ostatni pozostały blok został zaszyfrowany z `last = 0`, a czytnik, widząc koniec pliku, sprawdza go z `last = 1`, więc jego tag się nie zgadza.

**Ustalanie, który blok jest ostatni (czytnik).** Czytnik czyta kolejne `rozmiar_bloku + 16` bajtów. Blok jest ostatni, jeśli po jego odczytaniu nie ma już żadnych bajtów w pliku lub odczytano mniej niż pełny rozmiar. Czytnik nie może w tej sprawie ufać żadnemu polu pliku.

## 5. Metadane (flaga `flags & 1`)

Gdy bit 0 jest ustawiony, blok o `counter = 0` zawiera metadane zamiast danych, a dane zaczynają się od `counter = 1`. Blok metadanych nigdy nie jest ostatni. Ma **zawsze dokładnie 512 bajtów jawnego tekstu** (528 bajtów z tagiem), niezależnie od `chunk_log2`, więc czytnik zna jego długość bez pomocy jakiegokolwiek pola; ukrywa to też długość nazwy.

Jawny tekst bloku metadanych:

| Rozmiar | Pole |
| --- | --- |
| 2 (u16) | `name_len`, 1–255 |
| `name_len` | `name`: oryginalna nazwa pliku, UTF-8, bez separatorów ścieżek |
| 8 (u64) | `size`: rozmiar jawnego tekstu w bajtach |
| reszta do 512 | wypełnienie zerami; czytnik MUSI sprawdzić, że są to same zera |

Przy odszyfrowaniu czytnik MUSI: użyć wyłącznie ostatniego składnika nazwy (`basename`), odrzucić nazwy zawierające `/`, `\`, `NUL`, równe `.` lub `..`, zakończyć się błędem, gdy `size` nie zgadza się z liczbą odszyfrowanych bajtów, i nie wolno mu nadpisać istniejącego pliku bez wyraźnego żądania.

Tryb `-et` (ukrywanie nazw): zapis nazwy w metadanych i nazwa pliku wyjściowego w postaci `<16 znaków hex losowych>.plk`. Nazwa nie jest nigdzie szyfrowana oddzielnie, więc nie ma osobnego szyfrowania nazw ani trybu ECB.

## 6. Zapis i odczyt: wymagania operacyjne

- **Zapis atomowy.** Wynik zapisywany do pliku tymczasowego w tym samym katalogu co docelowy (uprawnienia 0600), po zakończeniu `fsync`, potem `os.replace`. Istniejącego pliku docelowego nie wolno nadpisać bez `--force`. Przy błędzie plik tymczasowy jest usuwany.
- **Odczyt.** Odszyfrowany tekst zapisywany jest do pliku tymczasowego w katalogu docelowym i dopiero po poprawnym zweryfikowaniu ostatniego bloku zmieniana jest jego nazwa. Do czasu weryfikacji ostatniego bloku nie wolno traktować wyniku jako wiarygodnego.
- **Błędy.** Niepoprawny tag dowolnego bloku, nagłówka lub brak ostatniego bloku to jeden błąd: „złe hasło albo plik uszkodzony”. Komunikat nie rozróżnia przyczyn.
- **Hasła w pamięci.** Implementacja nie powinna przechowywać hasła dłużej, niż trzeba do wyprowadzenia klucza, i nie wolno jej zapisywać go na dysku ani w keyringu bez jawnej flagi użytkownika.

## 7. Katalogi

Szyfrowanie katalogu wyprowadza klucz z hasła **raz**, bo Argon2id jest celowo drogi (około 0,1–0,3 s na plik), a katalog może mieć tysiące plików.

Wynik zawiera:

1. Plik `.powerlock-dir`: zwykły plik v3 z `kdf_id = 1`. Jego klucz (wynik Argon2id) to `dirkey`. Jawny tekst to manifest (UTF-8 JSON), zawsze z `chunk_log2 = 20`.
2. Dla każdego pliku w katalogu: plik v3 z `kdf_id = 2`, nazwa `<ścieżka względna>.plk` albo, w trybie `-et`, `<16 znaków hex>.plk` w jednym płaskim katalogu.

Manifest:

```json
{
  "version": 1,
  "files": [
    {"path": "a/b.txt", "stored": "a/b.txt.plk", "size": 1234}
  ],
  "dirs": ["a", "pusty-katalog"]
}
```

- `path`: ścieżka względna z `/` jako separatorem, bez `..` i bez ścieżek absolutnych.
- `stored`: ścieżka pliku zaszyfrowanego względem katalogu wynikowego.
- `dirs` (opcjonalne, domyślnie puste): wszystkie katalogi względne, w tym puste, żeby można było odtworzyć drzewo. Każdy wpis jest walidowany tak jak `path`.
- W trybie `-et` struktura katalogów istnieje wyłącznie w manifeście.
- `size` musi być nieujemną liczbą całkowitą (nie wartością logiczną); `path` i `stored` nie mogą się powtarzać, a `stored` nie może być równe `.powerlock-dir`. Manifest większy niż 64 MiB jest odrzucany.
- Dowiązania symboliczne i pliki specjalne są pomijane przy szyfrowaniu (nigdy nie są śledzone) i zgłaszane użytkownikowi.

**Atomowość.** Operacja na katalogu jest „wszystko albo nic": wynik powstaje w katalogu tymczasowym obok celu, manifest jest zapisywany jako ostatni, a katalog dopiero wtedy zmienia nazwę na docelową. Cel musi nie istnieć lub być pusty i nie może leżeć wewnątrz katalogu źródłowego. Przy błędzie (zły tag, brak pliku, błędne hasło) nie zostaje ani wynik, ani katalog tymczasowy. Odszyfrowanie działa tak samo.

Przy odszyfrowaniu czytnik: wyprowadza `dirkey` z `.powerlock-dir` i hasła, odszyfrowuje manifest, następnie każdy wpis. Kończy się niezerowym kodem wyjścia, gdy brakuje któregokolwiek pliku z manifestu, rozmiar się nie zgadza lub tag któregoś pliku jest niepoprawny. Pliki nieobecne w manifeście są ignorowane z ostrzeżeniem. Czytnik waliduje każdą `path` jak nazwę w sekcji 5 (żadnego wyjścia poza katalog docelowy, żadnych dowiązań symbolicznych).

`dirkey` nigdy nie jest używany bezpośrednio do szyfrowania plików danych; tylko `.powerlock-dir` używa go bezpośrednio, a pozostałe pliki mają niezależne klucze z HKDF.

## 8. Dobór parametrów i zmiany w przyszłości

- Zmiana algorytmu lub parametrów, których ten dokument nie dopuszcza, wymaga nowego `magic` (`PLK4`) lub nowego `kdf_id`. Czytnik wersji 3.x MUSI odrzucać `kdf_id`, których nie zna.
- Podniesienie domyślnych parametrów Argon2id nie zmienia formatu, bo parametry są w nagłówku.
- Rozmiar bloku jest w nagłówku (`chunk_log2`), więc może się zmienić bez zmiany formatu.

## 9. Zgodność z wersją 2.x (tylko odczyt)

Pliki v2 nie mają nagłówka. Układ: `salt (16) || iv (16) || hmac (32) || ciphertext`, AES-256-CBC z paddingiem PKCS#7, klucze z PBKDF2-HMAC-SHA256 (100 000 iteracji, 64 bajty: pierwsze 32 to klucz szyfru, kolejne 32 to klucz HMAC), HMAC-SHA256 liczony wyłącznie z szyfrogramu.

Wykrywanie: plik zaczynający się od `PLK3` jest czytany jako v3, każdy inny jako v2. Prawdopodobieństwo, że prawidłowy plik v2 zaczyna się od `PLK3` (jego sól jest losowa), wynosi 2^−32; flaga `--legacy` wymusza odczyt jako v2. Nazwy plików zaszyfrowane w v2 trybem ECB (`-dt`) są obsługiwane wyłącznie przez `legacy_v2`. Migracja `--migrate` czyta v2, zapisuje v3 i sprawdza wynik, oryginałów nie usuwa.

Zapis w formacie v2 nie jest już wspierany.

## 10. Testy zgodności

Do implementacji dołączane są (w `tests/fixtures/`):

- pliki v2 wygenerowane kodem z wydania 2.0.1 (pusty plik, 1 B, 1 MiB, nazwa szyfrowana ECB),
- wektory testowe v3 z deterministycznymi wartościami `salt` i `nonce_prefix` (generowane po pierwszej implementacji i niezależnie zweryfikowane drugą, krótką implementacją referencyjną),
- pliki uszkodzone: zmieniony każdy bajt nagłówka, obcięty, z doklejonym blokiem, z zamienionymi blokami.

Każdy plik uszkodzony MUSI dać błąd uwierzytelnienia lub błąd walidacji nagłówka, nigdy częściowy wynik.

## 11. Otwarte pytania (do przeglądu)

1. Czy 7-bajtowy losowy `nonce_prefix` jest wystarczający? Dla jednego klucza pliku (kdf 1, unikalna sól) tak. Dla plików kdf 2 różne klucze wynikają z różnych `file_salt`, więc kolizja prefiksu nie ma znaczenia; ocena do potwierdzenia w przeglądzie.
2. Czy ograniczyć `p` do 1 dla przenośności (Argon2 z `p > 1` bywa wolny na słabych procesorach)? Propozycja: zostawić 4.
3. Czy plik z flagą metadanych i `-et` ma dodatkowo wypełniać (padding) rozmiar? Obecnie nie.
