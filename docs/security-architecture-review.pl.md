# Przegląd architektury bezpieczeństwa dokumentacji (offline)

Dokument opisuje rozszerzenie ARTEX o przegląd architektury bezpieczeństwa i modelowanie zagrożeń na podstawie **dokumentacji systemu**: wielu plików Markdown i diagramów SVG, ułożonych w katalogi i powiązanych odnośnikami. Rozszerzenie korzysta z istniejących mechanizmów: narzędzia `analyze_attachment`, Model Routing z politykami prywatności (`docs/llm-routing.pl.md`), LLM Recording i kopert danych. Mechanizm wykonywania pentestów, sandbox, intercept i bramka celu są bez zmian. Nie ma nowych usług ani CI/CD.

## 1. Jak użyć

1. W czacie wybrać agenta **Security Architect** (klucz `security_architect`).
2. Załączyć pliki `.md`/`.markdown`/`.svg` albo archiwum `.zip` z całą dokumentacją (struktura katalogów zostaje zachowana).
3. Napisać np. „Zrób przegląd architektury bezpieczeństwa tej dokumentacji”.

Agent wywołuje kolejno akcje narzędzia `analyze_attachment`: `docset_build` → `docset_index`/`docset_search`/`docset_read`/`docset_ask` → `security_review` (→ `review_status` / `review_resume`). Raport Markdown trafia do `<data>/sessions/conv-<id>/docsets/<nazwa>/reports/security-review-<czas>.md`, raporty poszczególnych dokumentów do `reports/documents/`, a rejestr pokrycia do `coverage.json`. Akcja `report` czyta raport stronami.

### 1.1. Tryby analizy (`coverage`)

| Tryb | Parametr | Co jest analizowane |
|---|---|---|
| **Full Coverage** (domyślny) | `coverage=full` | wszystkie obsługiwane dokumenty zestawu (lub `paths`) i **wszystkie ich sekcje oraz diagramy**; nic nie jest pomijane z powodu rozmiaru |
| **Targeted Review** | `coverage=targeted`, `paths=[...]` (wymagane) | wszystkie sekcje wskazanych plików/katalogów |
| **Quick Review** | `coverage=quick`, `max_chunks=N` (domyślnie 48) | dokumenty o najwyższej istotności (z klasyfikacji) w limicie N wywołań; reszta ma status `skipped` z przyczyną, dokument przycięty – `partial` |

Pominięcie jest zawsze jawne: każdy dokument w zakresie ma w rejestrze status i przyczynę. Jedynym twardym limitem jest 6000 jednostek na przebieg – większy plan jest **odrzucany przed startem** z prośbą o zawężenie `paths`, nigdy przycinany po cichu.

### 1.2. Praca w tle, postęp, wznowienie

- `security_review` uruchamia przegląd **w tle w procesie serwera** (bez nowej usługi) i czeka na wynik do `wait_seconds` (domyślnie 240 s, maks. 900). Mały zestaw zwraca wynik od razu; duży działa dalej po zakończeniu tury czatu (pierwszy rzeczywisty przebieg został przerwany przez budżet czasu tury po ~20 min).
- Postęp trafia na bieżąco do aktywności rozmowy (każda część: plik, sekcje, linie, model, czas, ucięcie odpowiedzi; każdy dokument: status i sekcje X/Y).
- `review_status` – rejestr pokrycia trwającego lub ostatniego przebiegu (po restarcie serwera stan `running` jest pokazywany jako `interrupted`).
- `review_resume` – kontynuuje ostatni przebieg (ten sam tryb, ścieżki i opcje, chyba że podane inaczej): części poprawnie przeanalizowane są **brane z magazynu bez wywołań modelu**, uruchamiane są tylko części `pending`/`failed` (z `retry_partial=true` także ucięte `partial`), po czym raport jest składany od nowa. Bez wcześniejszego rejestru działa jak `security_review` z ponownym użyciem wyników.
- `review_cancel` – zatrzymuje przebieg; przeanalizowane części zostają.

## 2. Agent Security Architect

- Działa **wyłącznie offline**. Ma jedno narzędzie, `analyze_attachment`, wymuszone w kodzie (`agent/security_architect.go`, `offlineAgentTools`) niezależnie od przypisań w bazie. Nie ma powłoki (Bash), narzędzi plikowych, WebFetch, wyszukiwania w sieci, MCP, skilli ani narzędzi odroczonych. Nie dostaje katalogu roboczego ani środowiska powłoki. Test: `TestSecurityArchitectToolsAreOfflineOnly`.
- Nie może uruchamiać testów na infrastrukturze: nie ma narzędzi pentestowych ani zadań.
- Nowa rozmowa z tym agentem dostaje politykę prywatności `local_only`. Rozmowa bez jawnej polityki (`inherit`) jest dla zadań dokumentacji traktowana jak `local_only`. Wysłanie danych do modelu zdalnego wymaga świadomej zmiany polityki rozmowy na `remote_allowed` **i** trasy z `allow_remote`.
- Prompt (`SecurityArchitectDefaultPrompt`, edytowalny w Agenci) wymaga przy każdym ustaleniu: źródła (plik, linie, sekcja), poziomu pewności i rozróżnienia **FAKT UDOKUMENTOWANY / HIPOTEZA / BRAK INFORMACJI**. Wersja 2 dodaje: wybór trybu (`full` dla „całego zestawu”, nigdy pomijanie dokumentu z powodu rozmiaru), obsługę pracy w tle (`review_status`, `review_resume`, bez ponownego `security_review` w trakcie) oraz **obowiązek podania rzeczywistego zakresu** z rejestru na początku odpowiedzi; analiza może być nazwana kompletną tylko przy `FULL COVERAGE`, a wnioski z indeksu/wyszukiwania nie mogą udawać analizy dokumentów.
- Agent jest tworzony raz przy starcie (flaga `security_architect_seed_v1`). Usunięty lub zmieniony przez użytkownika nie jest odtwarzany. Prompt zainstalowanego agenta jest jednorazowo podnoszony do wersji 2 (flaga `security_architect_prompt_v2`) **tylko wtedy, gdy jest bajt w bajt równy pierwszej wersji**; prompt zmieniony przez użytkownika zostaje bez zmian (log `prompt was edited; kept as is`).
- Opis i schemat narzędzia w bazie są odświeżane jednorazowo (flaga `tool_schema_refresh_analyze_attachment_coverage_v2`).

## 3. Przetwarzanie dokumentów (kod, bez modelu)

**Markdown** (`attachproc/markdown.go`):
- hierarchia nagłówków ATX i setext, front matter, kotwice w stylu GitHub (z sufiksami duplikatów);
- tabele (kolumny, liczba wierszy), bloki kodu (język, `#` w kodzie nie jest nagłówkiem), listy;
- odnośniki: inline, referencyjne (rozwiązywane przez definicje), autolinki, HTML `<a>`/`<img>`; rodzaje: kotwica, względny, zewnętrzny, mail, brakująca definicja;
- podział na **sekcje semantyczne**; dopiero sekcja dłuższa niż ok. 12 KiB jest dzielona na części na pustych liniach poza kodem i tabelami;
- każda sekcja ma odwołanie `S<n>` = `plik#Lod-Ldo (§ ścieżka > nagłówków)`; przesunięcia bajtowe są przesunięciami w pliku (BOM jest zachowany).

**SVG** (`attachproc/svg.go`):
- parsowanie ścisłym `encoding/xml` bez mapy encji i bez `CharsetReader`: **encje zewnętrzne i własne nie są rozwijane** (XXE, billion laughs), dokument z niezdefiniowaną encją jest częściowy;
- nic nie jest wykonywane ani pobierane: skrypty, `on*`, `foreignObject`, zewnętrzne `href`, `@import`, `<image>`, DOCTYPE/ENTITY są tylko **odnotowywane** jako uwagi bezpieczeństwa;
- wyodrębniane są: tytuł, opis, etykiety tekstowe (z grupą), węzły i **jawnie zdefiniowane relacje**: Graphviz (`g.node`/`g.edge` z tytułem `A->B`), Mermaid (`flowchart-X-n`, `L-A-B-n`), PlantUML (`data-entity-1/2`, komentarze `link A to B`), draw.io (model `mxfile`, także skompresowany, limit 8 MiB), atrybuty `data-source`/`data-target`; same linie/ścieżki są tylko liczone (`connectors`), nie zgadywane jako relacje;
- **strzałki rysowane ręcznie** (`<line>`, `<polyline>`, `<path>` ze znacznikiem, bez transformacji w przodkach) są dopasowywane **kodem, po geometrii**, do prostokątów, których dotykają (albo do linii życia – przerywanej pionowej linii wychodzącej z prostokąta, jak w diagramach sekwencji); nazwą prostokąta jest jego najwyższy tekst, etykietą strzałki – najbliższy tekst (do 30 px) spoza prostokątów. Wynik to `inferred_relations` ze źródłem „geometry (inferred from the drawing)”: w raporcie zawsze **hipoteza o niskiej pewności**, nigdy fakt. Gdy plik deklaruje relacje jawnie (Graphviz, Mermaid…), geometria nie jest używana. Strzałki niedopasowane zostają policzone jako `unresolved_connectors`;
- **oryginały nie są zmieniane**. Do renderowania używana jest kopia oczyszczona przez `SanitizeSVG` (lista dozwolonych elementów, bez `href` innych niż `#`, `on*`, `url()` zewnętrznych, `javascript:`, `@import`, `<image>`, `foreignObject` → `<text>`). Arkusz `<style>` jest **odbudowywany** tylko z prostych reguł prezentacyjnych (lista dozwolonych właściwości: `fill`, `stroke*`, `font*`, `opacity`, `text-anchor`, `marker-*`…); odrzucane są reguły at (`@import`, `@font-face`…), `url()`, `var()`, `expression`, `behavior`, escape'y i znaczniki wewnątrz stylu.

**Renderowanie SVG→PNG** (opcjonalne, `server/svg_render.go`): `rsvg-convert` (pakiet `librsvg2-bin` w obrazie) uruchamiany na oczyszczonej kopii, przez stdin, z pustym środowiskiem, limitem 20 s i 8 MiB PNG; PNG powyżej 4 MiB jest renderowany ponownie w szerokości 1000 px. Tło bierze się z reguły `svg{background:…}` diagramu (zweryfikowany kolor), inaczej białe. Brak programu nie jest błędem: diagramy są wtedy analizowane z tekstu i geometrii.

## 4. Zestawy dokumentacji (`attachproc/docset.go`, `server/chat_docsets.go`)

- Zestaw `<data>/sessions/conv-<id>/docsets/<nazwa>/` (domyślnie `docs`): `files/` (kopia), `index.json`, `analysis/` (pamięć podręczna wyników modeli), `rendered/`, `reports/`. Oryginały w `uploads/` są tylko czytane. Wszystkie operacje plikowe idą przez `os.Root` (bez wyjścia poza katalog, bez dowiązań).
- **ZIP**, limity domyślne: 10 000 wpisów, 2 000 plików, 16 MiB na plik, 256 MiB łącznie, współczynnik kompresji 200, głębokość 16, ścieżka 512 znaków. Odrzucane wpisy: `..`, ścieżki bezwzględne, litery dysków, `\`, znaki sterujące, dowiązania, pliki specjalne, szyfrowane, nieznane metody kompresji, ukryte/`__MACOSX`, zagnieżdżone archiwa, pliki inne niż dokumentacja, duplikaty i kolizje wielkości liter. Przekroczenie współczynnika, liczby plików lub sumy rozmiarów (liczonej z faktycznie rozpakowanych bajtów, więc „kłamiący nagłówek” nic nie daje) **odrzuca całe archiwum**. Zapis z `O_EXCL`.
- Budowa odbywa się w `files.new` i jest podmieniana atomowo.
- **Indeks** (wersja 2): pliki z SHA-256, tytułem, sekcjami, diagramem (`D<n>`); odnośniki między dokumentami rozwiązane do: dokument, kotwica, brak pliku, brak kotwicy, poza zestawem; **deduplikacja** plików i sekcji po skrócie; statystyki. Dokumentacja publikowana jako płaska strona (`x.html`, `../assets/y.svg`), a przesłana w katalogach źródłowych, jest rozwiązywana: `x.html` → `x.md` obok, a gdy go nie ma – **jedyny** plik zestawu o tej nazwie (pole `via`: `md_for_html` / `basename`; niejednoznaczne nazwy zostają nierozwiązane). Kotwice są porównywane także bez znaków diakrytycznych i separatorów (`#obciazenie` = „Obciążenie”). Indeks starszej wersji jest przebudowywany automatycznie z plików zestawu (oryginały bez zmian, źródła zachowane).
- **Wykrywanie danych wrażliwych** lokalnie (klucze prywatne, klucze AWS, tokeny GitHub/Slack, JWT, poświadczenia w URL, przypisania sekretów (bez placeholderów), prywatne adresy IP, e-maile, oznaczenia klauzul EN/PL). Indeks zapisuje tylko rodzaj i numer linii, **nigdy wartość**.
- `docset_search`: ranking BM25 w kodzie, bez modelu. `docset_read`: plik, sekcja albo diagram z numerami linii. `docset_ask`: pytanie do wielu dokumentów; kontekst z wyszukiwania, odpowiedź z odwołaniami rozwiązanymi do plików i linii, odwołania nieistniejące są oznaczane.
- **Ponowne użycie**: (1) ustrukturyzowany wynik każdej części mapy jest zapisywany w `analysis/units/<klucz>.json`, gdzie klucz to skrót ścieżki pliku, skrótów sekcji, przesunięć linii i wersji polecenia – **niezależny od modelu i od numeracji `S<n>`** (odwołania są przy odczycie przepisywane na bieżącą numerację); (2) pozostałe wywołania (klasyfikacja, wizja, przegląd) są zapisywane w `analysis/` pod kluczem (zadanie, profil, instrukcje, wejście, obrazy). **Do pamięci podręcznej trafiają tylko odpowiedzi poprawne** (kompletny JSON); odpowiedź ucięta lub nieczytelna nigdy nie jest ponownie używana (pierwszy przebieg zapisywał ucięte odpowiedzi i powtórka je „używała ponownie”).

## 5. Przegląd (`security_review`) i Model Routing

Nowe rodzaje zadań routera (migracja fork `0004_doc_review_jobs.sql`):

| Etap | Zadanie | Domyślnie | Zalecana trasa w tym wdrożeniu |
|---|---|---|---|
| Klasyfikacja dokumentów | `doc_classify` | globalny profil lokalny | OR-Nemotron-Lightning, `allow_remote` (tylko dokumenty niewrażliwe) |
| Ekstrakcja per dokument | `doc_extract` | globalny profil lokalny | qwen4 (bez trasy = globalny) |
| Analiza wizualna diagramu (opcja `vision`) | `diagram_vision` | globalny profil lokalny | OR-Nemotron-Super-VL, `allow_remote` |
| Przegląd międzydokumentowy | `architecture_review` | globalny profil lokalny | OR-Nemotron-Ultra, `allow_remote` |
| Kontrola jakości raportu (opcja `quality_review`) | `report_qa` | jak dotąd | Claude-sub-sonnet-5-5 |

Zasady prywatności (wszystkie decyzje idą przez istniejące `executeLLMJob` i trafiają do `llm_route_decisions` oraz LLM Recording):
- **Domyślnie wszystko zostaje lokalnie**: bez tras, przy polityce `local_only` rozmowy agenta albo przy `inherit` w rozmowie Security Architect.
- Każde wywołanie, którego wejście zawiera plik oznaczony jako wrażliwy, jest **wymuszone lokalnie** (`ForceLocal` → polityka `local_only` dla tego wywołania). Klasyfikacja i ekstrakcja grupują pliki wrażliwe osobno, więc pliki niewrażliwe mogą nadal użyć trasy zdalnej. Przegląd międzydokumentowy i kontrola jakości są lokalne, jeśli w zakresie jest **jakikolwiek** plik wrażliwy. Parametr `paths` pozwala zawęzić zakres.
- Odmowa trasy zdalnej nie jest obchodzona: router wraca do lokalnego profilu globalnego, a raport wymienia każdy etap z modelem, lokalnością i numerem decyzji.
- Obrazy do modelu wizyjnego idą przez osobnego dostawcę OpenAI-zgodnego (`agent/vision.go`) z tymi samymi zabezpieczeniami HTTP co pozostałe profile (klient z limitami, polityka przekierowań, nagrywanie). Profil musi mieć jawny `base_url`; profile subskrypcji Claude nie przyjmują obrazów. Model nie dostaje narzędzi.
- `diagram_vision` i `architecture_review` liczą się do limitu równoległych zdalnych przeglądów.

Przebieg `security_review` (map-reduce):

1. **klasyfikacja** dokumentów (z konspektów);
2. **mapa** (`doc_extract`): każdy dokument dzielony jest na części do **12 KiB** tekstu z numerami linii (granica części = granica sekcji; sekcja dłuższa jest dzielona po liniach, najchętniej na pustej linii; nic nie jest przycinane); części nie łączą plików. Każda część daje JSON (komponenty, przepływy danych, magazyny, zależności zewnętrzne, granice zaufania, uwierzytelnianie, autoryzacja, kontrole, luki) z odwołaniami `S<n>`/`D<n>`. Diagram to osobna część (etykiety + relacje jawne + relacje z geometrii);
   - odpowiedź **ucięta** (`stop_reason=max_tokens`) lub nieczytelna → część dzielona na pół i analizowana ponownie (do 5 poziomów); w magazynie zostaje znacznik podziału, więc wznowienie od razu sięga po połówki;
   - odpowiedź prozą zamiast JSON → jedna ponowna próba ze ściślejszym poleceniem;
   - części niepodzielnej z uciętą odpowiedzią zostają **kompletne pozycje** (naprawa JSON kodem), a status to `partial` z przyczyną; inaczej `failed` z przyczyną;
3. **redukcja dokumentu** (kod): wyniki części → model dokumentu → `reports/documents/<plik>.md`;
4. **redukcja zestawu** (kod): modele dokumentów + relacje jawne z diagramów (fakty) + relacje z geometrii (hipotezy) → model zestawu; opcjonalnie wizja;
5. **przegląd STRIDE / OWASP ASVS** (`architecture_review`) partiami; partia z uciętą odpowiedzią jest dzielona na mniejsze (do 4 poziomów), a gdy się nie da – zostają kompletne pozycje z adnotacją;
6. raport składany **kodem** → opcjonalna kontrola jakości.

Limit wyjścia zadań dokumentacyjnych (`doc_extract`, `doc_classify`, `diagram_vision`, `architecture_review`) wynosi **16 384** tokenów (pozostałe zadania 8192). Przy 8192 lokalny model z rozumowaniem (`reasoning_effort=high`) ucinał 24 z 26 odpowiedzi w połowie JSON-a.

Kod pilnuje wiarygodności:
- odwołania modeli do nieistniejących `S<n>`/`D<n>` są odrzucane i liczone w raporcie;
- „fakt” bez poprawnego źródła jest obniżany do „hipotezy”, a jego pewność „wysoka” do „średniej”;
- niespójności wykrywane kodem (zerwane odnośniki, brakujące kotwice, nieistniejące definicje odnośników, odnośniki poza zestaw, duplikaty plików, elementy diagramów nieobecne w tekście) są faktami z wysoką pewnością.

## 6. Raport

Sekcje (język `pl` domyślnie albo `en`):
0. zakres, modele, pliki wrażliwe, ograniczenia; **0.1. Rzeczywisty zakres analizy**: tryb, wyraźne „Pełne pokrycie” albo „UWAGA: analiza NIEPEŁNA”, liczby dokumentów wg statusu, sekcje przeanalizowane / wszystkie, wywołania, części użyte ponownie, tokeny oraz tabela dokumentów (status, sekcje X/Y, co znaleziono, modele, czas, tokeny, przyczyna, wynik wizji, odnośnik do raportu dokumentu);
1. inwentaryzacja komponentów (oraz magazyny danych i zależności zewnętrzne);
2. mapa zależności z grafem Mermaid; 2.1. powiązania między dokumentami;
3. granice zaufania; 3.1. uwierzytelnianie, autoryzacja i kontrole;
4. macierz zagrożeń STRIDE; 4.1. zagrożenia;
5. macierz ryzyka 5×5 (prawdopodobieństwo × wpływ; 1–4 niskie, 5–9 średnie, 10–19 wysokie, 20–25 krytyczne);
6. brakujące wymagania bezpieczeństwa (OWASP ASVS); 6.1. niespójności i luki dokumentacji;
7. rekomendacje naprawcze;
8. pytania do właściciela systemu;
9. źródła (plik, rodzaj, odwołania, kategoria, SHA-256);
10. ocena jakości (opcjonalnie).

Każdy wiersz ma kolumny **Dowód** (Fakt / Hipoteza / Brak informacji), **Pewność** i **Źródła** (`plik#Lx-Ly (§ sekcja)`). Raport stwierdza wprost, że brak zabezpieczenia w dokumentacji oznacza brak informacji, a nie dowód jego nieistnienia.

## 7. Konfiguracja tras (opcjonalnie)

W zakładce **System → LLM → Model Routing** pojawiły się cztery nowe wiersze. Bez konfiguracji wszystkie etapy używają lokalnego profilu globalnego (qwen4). Zalecane ustawienie z tabeli w §5 można też wpisać SQL-em (po kopii zapasowej):

```sql
INSERT INTO llm_job_routes (job_kind, profile_id, allow_remote) VALUES
  ('doc_classify', 5, true), ('diagram_vision', 4, true), ('architecture_review', 3, true)
ON CONFLICT (job_kind) DO UPDATE SET profile_id = EXCLUDED.profile_id, allow_remote = EXCLUDED.allow_remote;
```

Cofnięcie: `DELETE FROM llm_job_routes WHERE job_kind IN ('doc_extract','doc_classify','diagram_vision','architecture_review');`. Nawet z trasami dane wychodzą tylko z rozmów z polityką `remote_allowed` i tylko te, które nie zawierają plików wrażliwych.

## 7a. Rejestr pokrycia (`coverage.json`)

Dla każdego dokumentu w zakresie (także pominiętych i błędnych): `status` (`pending`, `processing`, `completed`, `partial`, `failed`, `skipped`), `reason`, `sections_total`, `sections_analyzed`, `sections_partial`, `models`, `elapsed_ms`, `input_tokens`, `output_tokens`, `vision` (dla diagramów) i lista części (`units`: odwołania, zakres linii, rozmiar, status, przyczyna, model, numer decyzji routera, tokeny, czas, liczba wywołań, czy użyta ponownie, na ile części podzielona). Do tego etapy (`classify`, `map`, `vision`, `review`, `quality_review`) ze statusem i przyczyną, sumy przebiegu oraz `coverage_complete`. Plik jest zapisywany atomowo po każdej części.

Statusy dokumentu: `completed` – wszystkie części kompletne; `partial` – część przeanalizowana (albo przycięta przez limit trybu Quick); `failed` – żadna część nie dała wyniku; `skipped` – identyczny z innym plikiem, poza zakresem albo niewybrany w Quick Review.

## 7b. Diagnostyka błędu „11 pominiętych diagramów SVG” (2026-12-14, rozmowa 9, zestaw `vm-docs`)

Ustalone na podstawie logów kontenera, `llm_route_decisions`, aktywności rozmowy i plików w `analysis/` (LLM Recording było wyłączone):

| Hipoteza | Wynik |
|---|---|
| Parser SVG | **działa**: 11/11 plików bez błędu, 11–51 etykiet każdy; brak relacji jawnych (diagramy rysowane ręcznie). |
| Rzeczywista przyczyna | Wszystkie 11 SVG trafiły do jednej grupy ekstrakcji (1/20). **24 z 26 odpowiedzi modelu w cache były ucięte w połowie JSON-a** (~6 KB tekstu) przy limicie 8192 tokenów wyjścia i `reasoning_effort=high` profilu qwen4; kod uznawał je za „nieczytelne” i odrzucał całą grupę. Agent opisał to jako „błąd narzędzia ekstrakcji”. Raport miał 0 komponentów. |
| Częściowa analiza `vm-flota.md`, `wdrozenie.md` | Grupy ekstrakcji sięgały kilkudziesięciu KB (np. 4 pliki w jednym wywołaniu) – odpowiedzi ucięte jak wyżej. |
| Pominięte `vm-maszyny.md`, `szablony.md`, `bledy.md`, `problemy.md`, `vm-user-web-klient.md` | Pierwszy przebieg przerwany przez **budżet czasu tury czatu** po ~20 min („tool execution interrupted”); w drugim odpowiedzi tych grup były ucięte. Agent uzupełnił wnioski przez `docset_ask` (wycinki z wyszukiwania). |
| Bezpieczna konwersja SVG→PNG | `rsvg-convert` jest w obrazie, ale **sanitizer usuwał cały `<style>`**: prostokąty bez stylu rysowały się na czarno, zasłaniając tekst – obraz bezużyteczny dla modelu wizyjnego. Naprawione (styl oczyszczony, tło z diagramu, ponowne renderowanie starych PNG). |
| Generowanie obrazu / limity rozmiaru | PNG 40–200 KB przy 1600 px – daleko poniżej 8 MiB; dodano zmniejszanie > 4 MiB. |
| Multimodalność providera OpenAI / Nemotron Super VL | Etap wizji **nie był uruchomiony** (`vision=false`, brak decyzji `diagram_vision`). Provider wysyła `image_url` z `data:image/png;base64`; uodporniony na `content` jako listę części, odmowę (`refusal`) i pustą odpowiedź przy wyczerpaniu limitu przez rozumowanie (jawny błąd zamiast pustego wyniku). Bez wywołania zdalnego (polityka `local_only`) nie da się potwierdzić działania samego modelu Nemotron Super VL – patrz niżej. |
| Polityki prywatności | Rozmowa ma `local_only`; żaden z 11 diagramów nie jest oznaczony przez lokalny skan jako wrażliwy, ale cała rozmowa jest lokalna, więc `diagram_vision` pójdzie do lokalnego profilu globalnego (qwen4). Jeśli ten model nie obsługuje obrazów, każdy diagram dostaje status wizji „odczyt wizualny niedostępny: …”, a analiza zostaje oparta na tekście i geometrii. Wysłanie diagramów do Nemotron Super VL wymaga świadomej zmiany polityki rozmowy na `remote_allowed` i trasy `diagram_vision` z `allow_remote`; pliki wrażliwe i tak zostają lokalnie. |

Alternatywa bez modelu wizyjnego (zawsze działa, lokalnie): etykiety + relacje z geometrii. Na `vm-docs` kod dopasował **77 z 77** strzałek w 11 diagramach (np. „Jail vm-ssl → Billing [HTTPS]”, „vm → vmd [1. połączenie z gniazdem unix /run/vm/vmd.sock]”); część z nich kończy się na notatkach, dlatego są hipotezami. Ponadto 1033 „zerwanych” odnośników `*.html` i `../assets/*.svg` okazało się poprawnymi odnośnikami opublikowanej strony – teraz 444 odnośniki między plikami są rozwiązane, a 779 kotwic nadanych przez generator strony (np. `#stany`, `#err-busy`) jest raportowanych zbiorczo jako rozbieżność źródeł.

## 8. Ograniczenia

- Wykrywanie danych wrażliwych jest heurystyczne (wzorce). Dokumentacja poufna bez typowych wzorców nie zostanie oznaczona, dlatego domyślna polityka agenta to `local_only`.
- Relacje z diagramów są wyodrębniane tylko wtedy, gdy narzędzie zapisało je jawnie. Strzałki narysowane ręcznie są liczone, ale ich końce ocenia dopiero model (jako hipotezy) albo model wizyjny.
- Wynik zależy od modeli. Kod zapewnia źródła, rodzaje dowodów i strukturę, ale nie poprawność merytoryczną zagrożeń: raport jest materiałem do przeglądu przez człowieka.
- Full i Targeted nie mają limitu wywołań poza twardym limitem 6000 części na przebieg (odrzucenie przed startem). Quick: domyślnie 48 wywołań. Wizja: maks. 6 diagramów w Quick, 200 w pozostałych trybach. Raport w wyniku narzędzia maks. 48 KiB (całość w pliku); w raporcie wymienione jest ostatnie 60 wywołań, pełna lista jest w `coverage.json`.
- Czas: części mapy wykonują się sekwencyjnie (lokalny GPU). Na `vm-docs` (930 KB, 658 sekcji) to ok. 80–110 części, przy ~75 s na wywołanie lokalnego qwen4 – rząd 2 godzin dla pełnego pokrycia; wznowienie nie powtarza zakończonych części.
- Przebieg w tle nie przetrwa restartu serwera: po restarcie rejestr pokazuje `interrupted`, a `review_resume` kontynuuje od miejsca przerwania.
- Relacje z geometrii nie obsługują elementów pod `transform` ani krzywych dochodzących do obiektów innych niż prostokąty; takie strzałki zostają nierozwiązane.
- Bez `rsvg-convert` opcja `vision` jest pomijana z uwagą w raporcie.

## 9. Testy

- `attachproc`: `TestParseMarkdownStructure`, `TestMarkdownPartsSplitAtBlocks`, `TestParseSVGGraphviz`, `TestParseSVGHostileContentIsInert` (XXE, billion laughs, skrypty, `on*`, zewnętrzne zasoby, sanitizacja), `TestParseSVGDeclaredRelations` (Mermaid, PlantUML, atrybuty), `TestParseSVGDrawioModel`, `TestExtractZipSafety` (traversal, ścieżki bezwzględne, dowiązania, zagnieżdżone archiwa, kolizje), `TestExtractZipBombAndLimits` (bomba, limity, kłamiący nagłówek), `TestBuildIndexLinksDuplicatesSensitivity`, `TestSearchText`, `TestCleanArchivePath`.
- `agent`: `TestSecurityArchitectToolsAreOfflineOnly`, `TestVisionProviderRequest`.
- `server` (tymczasowy Postgres): `TestSecurityReviewOfDocumentationSet`, który obejmuje ZIP + SVG, wyszukiwanie, czytanie, polityka domyślna bez wywołań zdalnych mimo tras, `remote_allowed` z plikiem wrażliwym (żadne zdalne wejście nie zawiera pliku ani wartości sekretu, przegląd całości lokalnie), zawężenie `paths` (przegląd zdalny dozwolony), ponowne użycie wyników, sekcje raportu, `docset_ask` z odwołaniami i audyt decyzji. Do tego `TestSecurityArchitectConversationIsLocal` (seed agenta, `local_only`, `ForceLocal`).
- `llmroute`: nowe rodzaje zadań i ich klasyfikacja jako przeglądy.
- Pokrycie i SVG: `TestParseSVGGeometryRelations` (pudełka, ścieżki, polilinie, linie życia, transformacje, pierwszeństwo relacji jawnych), `TestPathPoints`, `TestSanitizeSVGKeepsSafeStyle` (`url()`, `@import`, `behavior`, znaczniki w stylu, tło), `TestBuildIndexResolvesPublishedLinks` (`.html`→`.md`, nazwa pliku, kotwice bez diakrytyków), `TestSalvageJSON`, `TestPlanSplitKeepsEveryLine`, `TestSecurityReviewFullCoverage` (pełne pokrycie z uciętymi odpowiedziami i podziałem, dokument błędny z przyczyną, raport 0.1, raporty dokumentów, relacja z geometrii jako hipoteza, `review_resume` wywołujący model tylko dla 1 brakującej części, Quick Review z pominięciami, praca w tle: `wait_seconds=0`, `review_status`, blokada drugiego startu, anulowanie i wznowienie), `TestSecurityArchitectPromptUpgrade`. Testy tła także pod `-race`.

## 10. Wycofanie (rollback)

### 10.1. Wersja z pokryciem (commit „full coverage map-reduce”)

Nie ma migracji bazy. Po przywróceniu poprzedniego obrazu trzeba przywrócić prompt v1 agenta i opis narzędzia, bo starszy binarny nie zna akcji `review_*` ani parametru `coverage`:

```bash
docker compose -p artex-claude -f docker-compose.migration.yml stop artex
docker compose -p artex-claude -f docker-compose.migration.yml exec -T postgres \
  psql -U artex -d artex -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
-- prompt: back to the version-1 row (only if v2 was applied automatically)
UPDATE agents a SET current_prompt_id = p.id FROM agent_prompts p
 WHERE a.key = 'security_architect' AND p.agent_id = a.id AND p.version = 1
   AND EXISTS (SELECT 1 FROM agent_prompts q WHERE q.id = a.current_prompt_id AND q.note LIKE 'built-in default v2%');
DELETE FROM settings WHERE key IN ('security_architect_prompt_v2', 'tool_schema_refresh_analyze_attachment_coverage_v2',
                                   'tool_schema_refresh_analyze_attachment_docsets_v1'); -- old binary refreshes its own tool text
COMMIT;
SQL
docker tag artex-claude:rollback-<commit> artex-claude:local
docker compose -p artex-claude -f docker-compose.migration.yml up -d artex
```

Pliki `coverage.json`, `analysis/units/`, `reports/documents/` i indeks w wersji 2 mogą zostać: starszy binarny ich nie czyta, a indeks w wersji 2 uzna za nieznany i poprosi o `docset_build` (przebudowa z uploadów).

### 10.2. Pierwsza wersja (przegląd dokumentacji)

**A. Bez cofania kodu:** usunąć trasy nowych zadań (§7) i/lub wyłączyć agenta Security Architect w Agenci. Narzędzie dla agenta Auto działa jak wcześniej (akcje `docset_*` są dostępne, ale nieużywane bez prośby).

**B. Cofnięcie obrazu** (lokalna instalacja, obraz poprzedni oznaczony `artex-claude:rollback-<commit>`):

```bash
docker compose -p artex-claude -f docker-compose.migration.yml stop artex
docker compose -p artex-claude -f docker-compose.migration.yml exec -T postgres \
  psql -U artex -d artex -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
DELETE FROM llm_job_routes WHERE job_kind IN ('doc_extract','doc_classify','diagram_vision','architecture_review');
ALTER TABLE llm_job_routes DROP CONSTRAINT IF EXISTS llm_job_routes_kind;
ALTER TABLE llm_job_routes ADD CONSTRAINT llm_job_routes_kind CHECK (job_kind IN
  ('parse','normalize','dedup','summarize','evidence_analysis','report_review','report_qa'));
DELETE FROM fork_schema_migrations WHERE version = 4;
-- the old binary does not know the offline restriction: it would give this agent the default chat tools
UPDATE agents SET enabled = false WHERE key = 'security_architect';
COMMIT;
SQL
docker tag artex-claude:rollback-<commit> artex-claude:local
docker compose -p artex-claude -f docker-compose.migration.yml up -d artex
```

Usunięcie wpisu `version = 4` jest **konieczne**: starszy binarny odmawia startu, gdy w bazie jest migracja, której nie zna. **Wyłączenie agenta też jest konieczne**: starszy kod nie zna ograniczenia offline i dałby mu domyślne narzędzia czatu (powłoka, pliki, WebFetch). Flagi seedów i pliki w `docsets/` mogą zostać. Po ponownym wdrożeniu nowej wersji agenta trzeba włączyć ręcznie (seed jest jednorazowy).

**C. Git:** `git revert <commit>` na gałęzi albo powrót do poprzedniego commita.
