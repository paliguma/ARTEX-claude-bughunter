# Przegląd architektury bezpieczeństwa dokumentacji (offline)

Dokument opisuje rozszerzenie ARTEX o przegląd architektury bezpieczeństwa i modelowanie zagrożeń na podstawie **dokumentacji systemu**: wielu plików Markdown i diagramów SVG, ułożonych w katalogi i powiązanych odnośnikami. Rozszerzenie korzysta z istniejących mechanizmów: narzędzia `analyze_attachment`, Model Routing z politykami prywatności (`docs/llm-routing.pl.md`), LLM Recording i kopert danych. Mechanizm wykonywania pentestów, sandbox, intercept i bramka celu są bez zmian. Nie ma nowych usług ani CI/CD.

## 1. Jak użyć

1. W czacie wybrać agenta **Security Architect** (klucz `security_architect`).
2. Załączyć pliki `.md`/`.markdown`/`.svg` albo archiwum `.zip` z całą dokumentacją (struktura katalogów zostaje zachowana).
3. Napisać np. „Zrób przegląd architektury bezpieczeństwa tej dokumentacji”.

Agent wywołuje kolejno akcje narzędzia `analyze_attachment`: `docset_build` → `docset_index`/`docset_search`/`docset_read`/`docset_ask` → `security_review`. Raport Markdown trafia do `<data>/sessions/conv-<id>/docsets/<nazwa>/reports/security-review-<czas>.md`. Akcja `report` czyta go stronami.

## 2. Agent Security Architect

- Działa **wyłącznie offline**. Ma jedno narzędzie, `analyze_attachment`, wymuszone w kodzie (`agent/security_architect.go`, `offlineAgentTools`) niezależnie od przypisań w bazie. Nie ma powłoki (Bash), narzędzi plikowych, WebFetch, wyszukiwania w sieci, MCP, skilli ani narzędzi odroczonych. Nie dostaje katalogu roboczego ani środowiska powłoki. Test: `TestSecurityArchitectToolsAreOfflineOnly`.
- Nie może uruchamiać testów na infrastrukturze: nie ma narzędzi pentestowych ani zadań.
- Nowa rozmowa z tym agentem dostaje politykę prywatności `local_only`. Rozmowa bez jawnej polityki (`inherit`) jest dla zadań dokumentacji traktowana jak `local_only`. Wysłanie danych do modelu zdalnego wymaga świadomej zmiany polityki rozmowy na `remote_allowed` **i** trasy z `allow_remote`.
- Prompt (`SecurityArchitectDefaultPrompt`, edytowalny w Agenci) wymaga przy każdym ustaleniu: źródła (plik, linie, sekcja), poziomu pewności i rozróżnienia **FAKT UDOKUMENTOWANY / HIPOTEZA / BRAK INFORMACJI**.
- Agent jest tworzony raz przy starcie (flaga `security_architect_seed_v1`). Usunięty lub zmieniony przez użytkownika nie jest odtwarzany.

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
- **oryginały nie są zmieniane**. Do renderowania używana jest kopia oczyszczona przez `SanitizeSVG` (lista dozwolonych elementów, bez `href` innych niż `#`, `on*`, `url()` zewnętrznych, `javascript:`, `@import`, `<image>`, `foreignObject` → `<text>`).

**Renderowanie SVG→PNG** (opcjonalne, `server/svg_render.go`): `rsvg-convert` (pakiet `librsvg2-bin` w obrazie) uruchamiany na oczyszczonej kopii, przez stdin, z pustym środowiskiem, limitem 20 s i 8 MiB PNG. Brak programu nie jest błędem: diagramy są wtedy analizowane tylko z tekstu.

## 4. Zestawy dokumentacji (`attachproc/docset.go`, `server/chat_docsets.go`)

- Zestaw `<data>/sessions/conv-<id>/docsets/<nazwa>/` (domyślnie `docs`): `files/` (kopia), `index.json`, `analysis/` (pamięć podręczna wyników modeli), `rendered/`, `reports/`. Oryginały w `uploads/` są tylko czytane. Wszystkie operacje plikowe idą przez `os.Root` (bez wyjścia poza katalog, bez dowiązań).
- **ZIP**, limity domyślne: 10 000 wpisów, 2 000 plików, 16 MiB na plik, 256 MiB łącznie, współczynnik kompresji 200, głębokość 16, ścieżka 512 znaków. Odrzucane wpisy: `..`, ścieżki bezwzględne, litery dysków, `\`, znaki sterujące, dowiązania, pliki specjalne, szyfrowane, nieznane metody kompresji, ukryte/`__MACOSX`, zagnieżdżone archiwa, pliki inne niż dokumentacja, duplikaty i kolizje wielkości liter. Przekroczenie współczynnika, liczby plików lub sumy rozmiarów (liczonej z faktycznie rozpakowanych bajtów, więc „kłamiący nagłówek” nic nie daje) **odrzuca całe archiwum**. Zapis z `O_EXCL`.
- Budowa odbywa się w `files.new` i jest podmieniana atomowo.
- **Indeks**: pliki z SHA-256, tytułem, sekcjami, diagramem (`D<n>`); odnośniki między dokumentami rozwiązane do: dokument, kotwica, brak pliku, brak kotwicy, poza zestawem; **deduplikacja** plików i sekcji po skrócie; statystyki.
- **Wykrywanie danych wrażliwych** lokalnie (klucze prywatne, klucze AWS, tokeny GitHub/Slack, JWT, poświadczenia w URL, przypisania sekretów (bez placeholderów), prywatne adresy IP, e-maile, oznaczenia klauzul EN/PL). Indeks zapisuje tylko rodzaj i numer linii, **nigdy wartość**.
- `docset_search`: ranking BM25 w kodzie, bez modelu. `docset_read`: plik, sekcja albo diagram z numerami linii. `docset_ask`: pytanie do wielu dokumentów; kontekst z wyszukiwania, odpowiedź z odwołaniami rozwiązanymi do plików i linii, odwołania nieistniejące są oznaczane.
- **Ponowne użycie**: wynik każdego wywołania modelu jest zapisywany w `analysis/` pod kluczem (zadanie, profil wybrany przez router, instrukcje, wejście, obrazy). Kolejny przegląd tego samego zestawu wywołuje model tylko dla zmienionych części („result reused” w postępie).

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

Przebieg `security_review`: klasyfikacja → ekstrakcja JSON (komponenty, przepływy danych, magazyny, zewnętrzne zależności, granice zaufania, uwierzytelnianie, autoryzacja, kontrole, luki) → relacje jawne z diagramów (fakty) → opcjonalnie wizja → przegląd STRIDE / OWASP ASVS (partiami, jeśli nie mieści się w kontekście) → raport składany **kodem** → opcjonalna kontrola jakości.

Kod pilnuje wiarygodności:
- odwołania modeli do nieistniejących `S<n>`/`D<n>` są odrzucane i liczone w raporcie;
- „fakt” bez poprawnego źródła jest obniżany do „hipotezy”, a jego pewność „wysoka” do „średniej”;
- niespójności wykrywane kodem (zerwane odnośniki, brakujące kotwice, nieistniejące definicje odnośników, odnośniki poza zestaw, duplikaty plików, elementy diagramów nieobecne w tekście) są faktami z wysoką pewnością.

## 6. Raport

Sekcje (język `pl` domyślnie albo `en`):
0. zakres, modele, pliki wrażliwe, ograniczenia;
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

## 8. Ograniczenia

- Wykrywanie danych wrażliwych jest heurystyczne (wzorce). Dokumentacja poufna bez typowych wzorców nie zostanie oznaczona, dlatego domyślna polityka agenta to `local_only`.
- Relacje z diagramów są wyodrębniane tylko wtedy, gdy narzędzie zapisało je jawnie. Strzałki narysowane ręcznie są liczone, ale ich końce ocenia dopiero model (jako hipotezy) albo model wizyjny.
- Wynik zależy od modeli. Kod zapewnia źródła, rodzaje dowodów i strukturę, ale nie poprawność merytoryczną zagrożeń: raport jest materiałem do przeglądu przez człowieka.
- Ekstrakcja ma limit wywołań (domyślnie 48, maks. 96), wizja maks. 6 diagramów, raport w wyniku narzędzia maks. 48 KiB (całość w pliku).
- Bez `rsvg-convert` opcja `vision` jest pomijana z uwagą w raporcie.

## 9. Testy

- `attachproc`: `TestParseMarkdownStructure`, `TestMarkdownPartsSplitAtBlocks`, `TestParseSVGGraphviz`, `TestParseSVGHostileContentIsInert` (XXE, billion laughs, skrypty, `on*`, zewnętrzne zasoby, sanitizacja), `TestParseSVGDeclaredRelations` (Mermaid, PlantUML, atrybuty), `TestParseSVGDrawioModel`, `TestExtractZipSafety` (traversal, ścieżki bezwzględne, dowiązania, zagnieżdżone archiwa, kolizje), `TestExtractZipBombAndLimits` (bomba, limity, kłamiący nagłówek), `TestBuildIndexLinksDuplicatesSensitivity`, `TestSearchText`, `TestCleanArchivePath`.
- `agent`: `TestSecurityArchitectToolsAreOfflineOnly`, `TestVisionProviderRequest`.
- `server` (tymczasowy Postgres): `TestSecurityReviewOfDocumentationSet`, który obejmuje ZIP + SVG, wyszukiwanie, czytanie, polityka domyślna bez wywołań zdalnych mimo tras, `remote_allowed` z plikiem wrażliwym (żadne zdalne wejście nie zawiera pliku ani wartości sekretu, przegląd całości lokalnie), zawężenie `paths` (przegląd zdalny dozwolony), ponowne użycie wyników, sekcje raportu, `docset_ask` z odwołaniami i audyt decyzji. Do tego `TestSecurityArchitectConversationIsLocal` (seed agenta, `local_only`, `ForceLocal`).
- `llmroute`: nowe rodzaje zadań i ich klasyfikacja jako przeglądy.

## 10. Wycofanie (rollback)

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
