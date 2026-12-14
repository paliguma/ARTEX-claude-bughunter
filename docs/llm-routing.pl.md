# Routing LLM dla zadań offline i polityki prywatności danych

Gałąź: `feat/llm-offline-routing` (bazuje na `4afcd068`). Dokument opisuje architekturę, konfigurację, API, wyniki testów i procedurę wycofania.

## 1. Cel i zakres

- Rutynowe przetwarzanie danych (parsowanie, normalizacja, deduplikacja, streszczanie) domyślnie trafia do **lokalnego** modelu (Qwen4 na stacji GPU), czyli do globalnego profilu aktywnego.
- Analiza dowodów offline, przegląd raportu i kontrola jakości raportu mogą trafić do **zdalnego** modelu (Claude-sub-sonnet-5-5 przez most claude-oauth). Dzieje się to tylko przy **dwóch jawnych zgodach**: polityce `remote_allowed` oraz `allow_remote` włączonym na trasie danego rodzaju zadania.
- Dochodzą polityki prywatności zadań i rozmów. Pod `local_only` dane trafiają wyłącznie do profili, które administrator zadeklarował jako lokalne.

**Bez zmian:** pętla wykonawcza plannera/workera (`agent/`), sandbox, egzekwowanie scope, intercept (łącznie z sędzią intercept: jego profil, tryb, `fail_action` i decyzje), approvals, budżety, twardy próg 90% mostu Claude, obsługa odmów (`claude_bridge_refusal.go`, `isContentPolicyRefusal`).

## 2. Model danych (migracja fork `0003_llm_routing.sql`)

| Obiekt | Znaczenie |
|---|---|
| `llm_profile_locality(profile_id, locality)` | Lokalność profilu: `local` / `remote`. Brak wiersza oznacza `unknown`. |
| `task_llm_privacy(task_id, policy)` | Polityka zadania: `local_only` / `remote_allowed`. Brak wiersza oznacza `inherit`. |
| `conversation_llm_privacy(conversation_id, policy)` | To samo dla rozmów. |
| `llm_job_routes(job_kind, profile_id, allow_remote)` | Trasa rodzaju zadania. `profile_id NULL` oznacza globalny profil aktywny. |
| `llm_route_decisions` | Audyt każdej decyzji zadania offline, także odmów. |
| `llm_usage.route_*`, `llm_records.route_*` | Znacznik trasy: `route_job`, `route_source`, `route_locality`, `route_decision_id`. |

Ustawienia (tabela `settings`):

| Klucz | Domyślnie | Znaczenie |
|---|---|---|
| `llm_privacy_default_policy` | `unrestricted` | Domyślna polityka: `unrestricted` / `local_only` / `remote_allowed`. |
| `llm_routing_soft_quota_enabled` | `false` | Miękki próg Claude (opcjonalny). |
| `llm_routing_soft_quota_threshold` | `0.8` | Próg miękki. Musi być niższy niż 0.9. |
| `llm_routing_soft_quota_action` | `local` | `local`: wykonanie na lokalnym profilu globalnym. `deny`: odmowa. |
| `llm_routing_remote_review_max_concurrency` | `2` | Limit równoległych zdalnych zadań przeglądowych (1–16). |

Wszystkie zmiany schematu są **addytywne**. Nowe tabele mają klucze obce z `ON DELETE CASCADE` / `SET NULL`. Kolumny `route_*` są nullowalne, a wywołanie bez znacznika używa dokładnie dotychczasowego `INSERT`.

## 3. Zasady decyzji

### 3.1 Lokalność
Lokalność ustawia **tylko administrator** (zakładka „Model routing” lub `PUT /api/llm/profiles/{id}/locality`). Nic nie jest wywnioskowane z adresu IP ani URL. Nowy profil ma lokalność `unknown`, a `unknown` **nigdy** nie jest traktowane jako lokalne (fail-closed). ARTEX ma dziś jedno konto (`perm.Authenticated`), więc „administrator” to zalogowany operator.

### 3.2 Polityka efektywna
Obowiązuje pierwsza jawna wartość w kolejności: zadanie → rozmowa → domyślna globalna. Odczyt nieprawidłowej wartości z bazy daje `local_only` (fail-closed).

### 3.3 Istniejące ścieżki (powiązania agentów, łańcuchy zadań, rozmowy)
- `unrestricted` i `remote_allowed`: zachowanie **identyczne jak przed zmianą**.
- `local_only` (implementacja w `server/task_llm.go` `currentFor` i lustrach, `server/llm_privacy_chat.go`):
  - Powiązanie agenta z profilem nielokalnym jest **pomijane dla tego zadania**, ale nadal działa dla innych zadań. Rola przechodzi do łańcucha zadania albo do profilu globalnego.
  - Aktywny profil łańcucha, który nie jest lokalny, blokuje zadanie. Używany jest ten sam mechanizm co przy wyczerpanym łańcuchu: intencje dostają `llm_quota_exhausted` i czekają. Operator wznawia zadanie, zapisując ustawienia LLM zadania.
  - Nielokalny albo środowiskowy profil globalny daje tę samą blokadę.
  - Pula failover jest zawężana do członków lokalnych (`poolChainFiltered`).
  - Klient triage (dedup przy `report_finding`) jest wyłączany, jeśli jego profil nie jest lokalny. Triage jest doradczy, więc zgłoszenie findingu nie zostaje zablokowane.
  - API odrzuca (409) próbę dodania profilu nielokalnego do łańcucha zadania `local_only` i próbę ustawienia `local_only` na zadaniu, którego łańcuch zawiera profil nielokalny. Analogiczne reguły obowiązują dla profilu rozmowy.
  - Rozmowa utworzona przez wyzwalacz (np. `reporter` po findingu) dziedziczy `local_only` po zadaniu źródłowym. Jeśli zapis polityki się nie powiedzie, rozmowa nie startuje.

### 3.4 Odwołania `@finding`/`@asset` i pytania poboczne `/btw`
- Odwołanie ładuje rekord z bazy po typie i ID i dokleja go do wiadomości dla modelu. Zadania źródłowe rekordu to: zadanie findingu (`findings.task_id`), zadania jego assetów oraz zadania assetu (`assets.task_ids`). `@company` niesie firmę i jej scope, które nie należą do żadnego zadania.
- **Reguła:** jeśli którekolwiek zadanie źródłowe ma efektywną politykę `local_only`, wiadomość jest przyjmowana tylko w zakresie, który też jest `local_only` (zadanie albo rozmowa). Jego model jest wtedy lokalny na mocy p. 3.3. W przeciwnym razie odpowiedź to **409**, wydana przed zapisaniem tury, a treść rekordu nie trafia do odpowiedzi.
- Reguła obejmuje wszystkie 5 wejść: rozmowy (`/api/conversations/{id}/messages`), czat głównego agenta zadania, wiadomość do wstrzymanego workera, pytanie poboczne `/btw`, mosty czatowe (`bridgeText`). Implementacja: `checkMentionPrivacy` w `server/llm_privacy_chat.go`.
- `/btw` używa modelu zapisanego w migawce kontekstu rodzica (`sideProvider`), a nie `currentFor`. Migawka może pochodzić sprzed zmiany polityki, dlatego pod `local_only` rodzica model migawki musi być zadeklarowany jako lokalny. W przeciwnym razie zwracane jest 409 (`sideQuestionPrivacy`), a operator uruchamia głównego agenta ponownie, żeby odświeżyć migawkę.

### 3.5 Sędzia intercept i triage (modele poza łańcuchem zadania)
- **Sędzia intercept** dostaje argumenty wywołań narzędzi, czyli komendy zadań z celami. Jego profil (`llm_judge_profile_id`, 0 = profil aktywny) **nie jest** przekierowywany ani wyłączany przez politykę prywatności. Powód: błąd lub brak sędziego prowadzi do `fail_action`, a w trybie `freeform` może ono być ustawione na `allow`. Blokada prywatności mogłaby więc zamienić decyzję sędziego w automatyczną zgodę, co osłabiłoby kontrolę.
- Zamiast tego `GET /api/llm/routing` zwraca `side_models` (rola, włączony, profil, lokalność, skutek pod `local_only`). Zakładka „Model routing” pokazuje sekcję „Models outside the task chain” z ostrzeżeniem, gdy sędzia jest włączony, a jego profil nie jest lokalny. Rozwiązanie leży po stronie operatora: wybrać lokalny profil sędziego w ustawieniach Intercept. Odczyt nie zmienia konfiguracji sędziego, co sprawdza test `TestRoutingReportsSideModels`.
- **Triage** (doradczy dedup findingów) jest wyłączany dla zadań `local_only`, gdy jego profil nie jest lokalny. Zgłoszenie findingu przechodzi bez triage. Polityka jest sprawdzana **przy każdym wywołaniu** (`privacyTriageClient`), a nie przy budowie pakietu agentów zadania. Zmiana polityki domyślnej albo lokalności profilu działa więc od razu, także dla zadań, które już działają. Odmowa korzysta z istniejącej ścieżki „fail open” triage (`agent/triage.go`).

### 3.6 Zadania offline (`POST /api/llm/jobs`)
1. Wybierany jest kandydat: jawny `profile_id` z żądania, potem trasa rodzaju zadania, potem profil globalny.
2. Kandydat nielokalny wymaga polityki `remote_allowed` **oraz** `allow_remote` na trasie. W przeciwnym razie następuje fallback na profil globalny, jeśli jest lokalny i użyteczny, albo odmowa. Jawnie zażądany profil nigdy nie jest zamieniany po cichu: dostaje odmowę.
3. Gdy subskrypcja Claude ma twardą blokadę (wyczerpanie, 90%, extra usage), zadanie dostaje odmowę i nie jest przenoszone na inny profil, zgodnie z regułą mostu.
4. Opcjonalny próg miękki: przy wykorzystaniu okna ≥ progu (domyślnie 80%) zadanie przechodzi na lokalny profil globalny albo dostaje odmowę.
5. Przy zdalnych zadaniach przeglądowych (`evidence_analysis`, `report_review`, `report_qa`) działa limit równoległości. Po jego przekroczeniu zwracany jest 429.
6. Decyzja trafia do `llm_route_decisions`. Wywołanie to **jedno** `Complete` bez narzędzi i bez failoveru, na „gołym” providerze wybranego profilu. Dane wejściowe są ujęte w znaczniki `DATA BEGIN/END` i opisane w prompcie systemowym jako dane, nie instrukcje.
7. Wiersz `llm_usage` (i `llm_records`, gdy nagrywanie jest włączone) dostaje znacznik `route_job`, `route_source`, `route_locality` i `route_decision_id`. Zużycie zadania offline z `task_id` **nie** liczy się do budżetu zadania (`TaskLLMSpend` liczy tylko planner/worker/judge/compactor).

Kody odpowiedzi: 200 (wykonano), 403 (polityka), 429 (próg miękki, twarda blokada, limit równoległości), 503 (brak użytecznego profilu), 502 (błąd modelu), 400/413 (walidacja; wejście ≤ 256 KiB, instrukcje ≤ 8 KiB).

Rodzaje zadań: `parse`, `normalize`, `dedup`, `summarize`, `evidence_analysis`, `report_review`, `report_qa`.

## 4. API

| Metoda i ścieżka | Opis |
|---|---|
| `GET /api/llm/routing` | Ustawienia, trasy, profile z lokalnością, profil globalny, zajęte sloty, `side_models` (sędzia, triage). |
| `PUT /api/llm/routing` | Zapis `{settings, jobs}` z walidacją: próg < 90%, limit 1–16, istniejące profile, unikalne rodzaje. |
| `PUT /api/llm/profiles/{id}/locality` | `{locality: local\|remote\|unknown}`. |
| `POST /api/llm/routing/preview` | Podgląd decyzji bez wywołania modelu i bez zapisu. |
| `POST /api/llm/jobs` | Wykonanie zadania: `{job_kind, input, instructions?, profile_id?, task_id?, conversation_id?}`. |
| `GET /api/llm/routing/decisions?limit=` | Ostatnie decyzje. |
| `GET /api/llm/routing/usage?days=` | Tokeny wg `(route_job, route_source, route_locality)`. |
| `GET/PUT /api/tasks/{id}/llm/privacy` | Polityka zadania. PUT zwraca też rozwiązanie modeli per rola. |
| `GET/PUT /api/conversations/{id}/llm/privacy` | Polityka rozmowy. |
| `GET /api/tasks/{id}/llm/resolution` | (rozszerzone) uwzględnia politykę, dochodzi rola `goals`. |

**Uprawnienia.** Wszystkie powyższe trasy są zarejestrowane z `perm.Authenticated`, więc wymagają ważnej sesji operatora (JWT i aktywny wiersz sesji). Bez tokenu albo ze sfałszowanym tokenem odpowiedź to 401 (test `TestRoutingRoutesNeedSession`, ogólnie też `TestEveryRouteHasPermission`). ARTEX ma jedno konto operatora (`server/perm` zna tylko `Public` i `Authenticated`), więc nie ma osobnej roli „administrator”: lokalność, zgody na zdalne przetwarzanie i trasy zmienia zalogowany operator. Agenci (planner, worker, główny agent) nie mają tokenu sesji ani narzędzia, które zmienia te ustawienia. Zapis jest możliwy tylko przez te handlery HTTP (`db.SetProfileLocality`, `SetTaskLLMPrivacy`, `SetConversationLLMPrivacy`, `SaveLLMJobRoutes` nie mają innych wywołań). Zakładka „Model routing” nie wprowadza nowego modelu ról. Rozdzielenie ról wymagałoby zmian w `server/perm`, które wykraczają poza zakres tej zmiany.

Przykład (dane syntetyczne):

```bash
curl -s -X POST "$ARTEX/api/llm/jobs" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"job_kind":"dedup","input":"host=a.example;port=443\nhost=A.EXAMPLE;port=443"}'
```

## 5. Interfejs

- System → LLM → zakładka **„Model routing”** (`web/src/app/(main)/system/llm/_components/routing.tsx`). Zakładka używa istniejących komponentów (Select, Switch, Badge, Input, Button) i stylów zakładki „Retry & backoff”. Ma sekcje: lokalność profili, modele poza łańcuchem zadania (sędzia, triage) z ostrzeżeniem, domyślna polityka, trasy zadań, miękki próg Claude, limit równoległości, zużycie wg tras, ostatnie decyzje.
- **Zadanie:** w oknie „Task LLM config chain” (przycisk z ikoną mózgu w nagłówku zadania) pod łańcuchem profili jest pole „LLM privacy policy” z opcjami Inherit (domyślna) / Local only / Remote allowed. Zmiana zapisuje się od razu. Odmowa serwera (409, np. zdalny profil w łańcuchu) pokazuje się jako komunikat.
- **Rozmowa:** w wierszu wyboru profilu pod polem wiadomości jest kompaktowy selektor polityki z ikoną tarczy.
- Wspólny komponent: `web/src/components/llm-privacy-control.tsx`. Tłumaczenia są w 5 słownikach (tr, fr, pt-BR, zh-CN, vi).

## 6. Zalecana konfiguracja dla tego wdrożenia

1. Profil `qwen4` ustawić na **Local**, a `Claude-sub-sonnet-5-5` na **Remote**.
2. Domyślną politykę ustawić na **Local only**. Od tej chwili żadne dane zadań ani rozmów nie trafią do Claude bez jawnej zgody.
3. Trasy `evidence_analysis`, `report_review`, `report_qa` skierować na Claude i włączyć **Allow remote**. Trasy rutynowe zostawić na „Global profile”.
4. Dla konkretnego zadania lub rozmowy, której raport ma przejrzeć Claude: ustawić „Remote allowed” w oknie LLM zadania albo w selektorze rozmowy (albo `PUT .../llm/privacy {"policy":"remote_allowed"}`).
5. Sprawdzić sekcję „Models outside the task chain”. Jeśli sędzia intercept wskazuje Claude (albo „follow active”, gdy aktywny jest Claude), wybrać dla sędziego profil lokalny w ustawieniach Intercept.
6. Opcjonalnie włączyć miękki próg 80% z akcją „Run on the local global profile” i limit równoległości 1–2.

## 7. Które istniejące funkcje korzystają z nowego mechanizmu

| Funkcja | Router zadań offline (`/api/llm/jobs`, trasy, próg miękki, limit) | Polityka prywatności (`local_only`) |
|---|---|---|
| Planner, worker, główny agent, dekompozycja celów (`goals`), kompaktowanie kontekstu | nie | **tak**: `currentFor` + lustra, pula zawężona |
| Rozmowy z agentami (w tym `reporter` uruchamiany wyzwalaczem po findingu) | nie | **tak**: `resolveLocalChatAgent`, dziedziczenie z zadania źródłowego |
| Triage findingów (dedup przy `report_finding`) | nie | **tak**: wyłączany dla `local_only` przy nielokalnym profilu, sprawdzane przy każdym wywołaniu |
| Odwołania `@finding/@asset`, pytania `/btw`, mosty czatowe | nie | **tak** (p. 3.4) |
| Sędzia intercept | nie | **nie** (celowo; tylko raport i ostrzeżenie, p. 3.5) |
| Raport zadania i eksporty findingów (`report/`: Markdown, CSV, jakość dowodu) | nie, bo nie używają LLM (deterministyczne) | nie dotyczy |
| Znaczniki `route_*` w `llm_usage`/`llm_records` | tak, dla zadań offline | tak, dla ścieżek agentów (`agent_binding`/`task_chain`/`global`) |

**Wniosek:** żadna istniejąca funkcja raportowania ani przetwarzania danych **nie wywołuje** routera zadań offline. Siedem rodzajów zadań (`parse` … `report_qa`) jest dostępnych **wyłącznie przez nowe API** `POST /api/llm/jobs` (i podgląd `POST /api/llm/routing/preview`). W GUI nie ma jeszcze przycisku, który je uruchamia. Istniejące funkcje są zintegrowane tylko z **polityką prywatności**. Podpięcie np. przeglądu raportu z zakładki „Report” zadania pod `report_review` to osobny krok.

## 8. Znane ograniczenia

- Sędzia intercept nie podlega polityce (p. 3.5). Jeśli wskazuje profil zdalny, argumenty komend zadań `local_only` nadal do niego trafiają. GUI ostrzega, ale nie blokuje.
- `@company` nie jest sprawdzane (firma i scope nie należą do zadania). Po usunięciu albo archiwizacji zadania jego findingi tracą `task_id` (`ON DELETE SET NULL`), a wiersz `task_llm_privacy` znika kaskadowo. Odwołania do tych findingów nie są już objęte regułą `local_only`, chyba że rekord wiąże się z assetem innego zadania `local_only`.
- Zadania offline nie mają jeszcze wywołującego w GUI (p. 7).
- Ramka `DATA BEGIN/END` w zadaniach offline nie jest escapowana. Dane zawierające `DATA END` mogą „wyjść” z ramki. Zadanie nie ma narzędzi, więc skutek ogranicza się do treści odpowiedzi.
- Rzeczywiste wywołanie mostu Claude (claude-oauth) z `/api/llm/jobs` nie było testowane. Testy używają atrap providerów, a most produkcyjny nie był dotykany.
- Archiwum zadania nie zawiera `task_llm_privacy`. Przywrócone zadanie dziedziczy politykę domyślną.
- Znacznik `route_*` na ścieżkach agentów opisuje wybrany profil (głowę). Przy failoverze w puli `unrestricted` faktyczny członek może być inny (pod `local_only` wszyscy członkowie są lokalni).
- Zmiana polityki nie wznawia automatycznie zablokowanych intencji: trzeba zapisać ustawienia LLM zadania (istniejący ręczny „resume”).

## 9. Wyniki testów

Wszystkie testy uruchomiono 2026-12-13 w jednorazowych kontenerach: `golang:1.26.11-bookworm`, `node:22-bookworm-slim` i tymczasowy `postgres:16-alpine` na tmpfs w osobnej sieci Dockera. Produkcyjne kontenery, wolumeny i dane nie były używane.

| Zestaw | Wynik |
|---|---|
| Bazowy przed zmianą: `go test ./db ./llmrec ./llmpool` | ok |
| `go build` wszystkich pakietów + `go vet` (server, db, llmrec, llmroute, llmpool) + `gofmt -l` | ok, bez uwag |
| `go test -p 1 -count=1` wszystkich pakietów (jak w CI) | 32/32 ok (`server` 123 s), plus `server`, `db`, `llmrec` i `llmroute` powtórzone na kodzie końcowym: ok (`server` 140 s) |
| `go test -race`: nowe testy routingu i prywatności, testy `@mention` | ok, bez wyścigów |
| Migracja i rollback na tymczasowej bazie (binarki z `main` i z gałęzi) | 8/8 kroków zgodnych z oczekiwaniem (p. 10) |
| `npm run test:i18n` (parzystość kluczy i placeholderów w 5 słownikach) | 11/11 ok |
| `biome check` nowych/zmienionych plików frontendu | 0 błędów w nowym kodzie; ostrzeżenia tylko w istniejących liniach (`noExplicitAny` w `types.ts`, `noNestedTernary`/`useSortedClasses` w `chat/page.tsx` i `tasks/detail/page.tsx`) |
| `tsc --noEmit` | ok |
| `npm run build:static` (produkcyjny `next build` z eksportem, Next 16.4.6) | ok; strony `/system/llm`, `/chat` i `/function/tasks/detail` wygenerowane, nowe teksty obecne w paczkach |

Nowe testy:
- `llmroute/route_test.go`: logika decyzji (precedencja polityk, dwie zgody, fallback/odmowa, unknown ≠ local, próg miękki, twarda blokada, walidacja).
- `db/llm_routing_test.go`: CRUD, ograniczenia CHECK, kaskady, znacznik w `llm_usage`/`llm_records`, agregacja.
- `llmrec/route_test.go`: znacznik trafia do księgi i nagrań, wywołanie bez znacznika jest nienaruszone.
- `server/llm_routing_test.go`: test end-to-end zadań offline z atrapami providerów (brak narzędzi, ramka danych, fallback, odmowa, audyt, 429), walidacja ustawień, lokalność, guard zadań (powiązanie, łańcuch, globalny, API 409), zawężanie puli, rozmowy (rozwiązanie, 409, dziedziczenie z wyzwalacza).
- `server/llm_privacy_mentions_test.go`: `@finding`/`@asset` z zadania `local_only` do zakresu otwartego daje 409 (także przez handler rozmowy, bez zapisu tury i bez wycieku treści w odpowiedzi), finding otwarty powiązany z assetem `local_only`, polityka domyślna i `remote_allowed`; `/btw` z modelem migawki zdalnym/lokalnym/środowiskowym; raport `side_models` (sędzia i triage) bez zmiany konfiguracji sędziego; 11 nowych tras bez sesji lub ze sfałszowanym tokenem daje 401; triage sprawdzany przy każdym wywołaniu (atrapa klienta).

## 10. Wycofanie (rollback)

**A. Wyłączenie bez cofania kodu** (natychmiast, bez restartu):
- Domyślna polityka `unrestricted` przywraca zachowanie istniejących ścieżek:
  `PUT /api/llm/routing {"settings":{"default_policy":"unrestricted", ...}}`.
- Usunąć polityki zadań i rozmów:
  `DELETE FROM task_llm_privacy; DELETE FROM conversation_llm_privacy;`.
- Zadania offline są wywoływane tylko jawnie przez `POST /api/llm/jobs`. Bez wywołań nic się nie dzieje.

**B. Cofnięcie kodu, schemat zostaje** (zalecane): wdrożyć poprzedni obraz lub commit. **Konieczne** jest usunięcie wpisu migracji, bo inaczej starszy binarny odmówi startu („applied in the database but missing from this binary”):

```sql
DELETE FROM fork_schema_migrations WHERE version = 3;
```

Nowe tabele i kolumny mogą zostać. Stary kod ich nie używa, a kolumny `route_*` są nullowalne.

**C. Pełne usunięcie schematu** (po kopii zapasowej `scripts/backup.sh`), przy zatrzymanym ARTEX:

```sql
BEGIN;
DROP TABLE IF EXISTS llm_route_decisions, llm_job_routes, conversation_llm_privacy, task_llm_privacy, llm_profile_locality;
DROP INDEX IF EXISTS idx_llm_usage_route_job;
ALTER TABLE llm_usage   DROP COLUMN IF EXISTS route_job, DROP COLUMN IF EXISTS route_source, DROP COLUMN IF EXISTS route_locality, DROP COLUMN IF EXISTS route_decision_id;
ALTER TABLE llm_records DROP COLUMN IF EXISTS route_job, DROP COLUMN IF EXISTS route_source, DROP COLUMN IF EXISTS route_locality, DROP COLUMN IF EXISTS route_decision_id;
DELETE FROM settings WHERE key IN ('llm_privacy_default_policy','llm_routing_soft_quota_enabled','llm_routing_soft_quota_threshold','llm_routing_soft_quota_action','llm_routing_remote_review_max_concurrency');
DELETE FROM fork_schema_migrations WHERE version = 3;
COMMIT;
```

Uwaga: `schema.sql` nowej wersji odtwarza tabele przy starcie. Wariant C ma sens tylko razem z cofnięciem kodu.

**D. Git:** `git switch main && git branch -D feat/llm-offline-routing` (przed merge) albo `git revert <commit>` (po merge).

**Weryfikacja rollbacku (2026-12-13, tymczasowa baza `postgres:16-alpine`).** Użyto binarek `db.Open` zbudowanych z `main` (stara wersja) i z gałęzi (nowa). Dane syntetyczne: 2 profile, zadanie, wiersz `llm_usage`.

| Krok | Wynik |
|---|---|
| 1. `main` tworzy bazę | ok; migracje fork 1,2; 0/5 tabel routingu |
| 2. Nowa wersja (upgrade) | ok; migracje 1,2,3; 5/5 tabel, 8/8 kolumn `route_*`; dane bez zmian; CHECK odrzuca `locality='lan'` |
| 3. Nowa wersja ponownie | ok (idempotentnie) |
| 4. `main` bez rollbacku | **odmowa startu**: „migration 0003 … is applied in the database but missing from this binary” |
| 5. Wariant B (`DELETE … version = 3`) + `main` | ok; tabele i dane routingu zostają |
| 6. Nowa wersja po B | ok; 0003 nakłada się ponownie na istniejące tabele, dane routingu zachowane |
| 7. Wariant C (pełne SQL) + `main` | ok; 0/5 tabel, 0/8 kolumn; dane bazowe (profile, zadanie, `llm_usage`) nienaruszone |
| 8. Nowa wersja po C | ok; czysty ponowny upgrade |

## 11. Instrukcja wdrożenia testowego (obok produkcji, bez jej dotykania)

**Uwaga:** `docker-compose.yml` używa stałej nazwy sieci `egress-net` i stałych tagów obrazów (`artex:local`, `artex-runner:local`, `artex-worker:local`, `artex-egress-proxy:local`). Build gałęzi z tymi tagami **nadpisałby obrazy produkcyjne**, a następny restart produkcji uruchomiłby nowy kod. Dlatego instancja testowa potrzebuje własnych tagów, portów, nazwy projektu i katalogu.

```bash
# 1. Osobny katalog z gałęzią (własne data/, keys/, skills/, wolumen pgdata)
git worktree add ../ARTEX-routing-test feat/llm-offline-routing
cd ../ARTEX-routing-test
cp ../ARTEX-Claude/.env .env      # potem zmienić POSTGRES_PASSWORD i ARTEX_RUNNER_TOKEN na nowe, testowe
echo 'ARTEX_EGRESS_NET=artex-routing-test-egress' >> .env   # sieć egress ma stałą nazwę globalną (domyślnie wspólną z produkcją)
mkdir -p data keys && cp -r ../ARTEX-Claude/skills . 2>/dev/null || true

# 2. Własne tagi i porty (plik lokalny, poza gitem)
cat > docker-compose.override.yml <<'YAML'
services:
  artex:
    image: artex-routing-test:local
    ports: !override
      - "127.0.0.1:18787:8787"
      - "127.0.0.1:18788:8788"
  artex-runner:
    image: artex-routing-test-runner:local
  artex-worker:
    image: artex-routing-test-worker:local
  artex-egress-proxy:
    image: artex-routing-test-egress:local
YAML

# 3. Start pod osobną nazwą projektu
docker compose -p artex-routing-test config | grep -E 'image:|published' # sprawdzić tagi i porty
docker compose -p artex-routing-test up -d --build
docker compose -p artex-routing-test logs -f artex | grep -m1 -E 'listening|ready'
```

4. Otworzyć `http://127.0.0.1:18787`, utworzyć konto, dodać profile testowe (`qwen4` z adresem stacji GPU, Claude przez OAuth).
5. System → LLM → Model routing: ustawić lokalność, politykę domyślną `local_only`, trasy przeglądowe na Claude z „Allow remote”.
6. Scenariusze akceptacyjne:
   - zadanie `local_only` z Claude w łańcuchu → 409 przy zapisie łańcucha;
   - zadanie `local_only` → planner/worker na Qwen (`llm_usage.route_locality = 'local'`);
   - rozmowa bez `local_only` + `@finding` z zadania `local_only` → 409;
   - `POST /api/llm/jobs {"job_kind":"dedup",…}` → Qwen; `{"job_kind":"report_review",…, "task_id":…}` przy zadaniu `remote_allowed` → Claude; przy `local_only` → fallback na Qwen;
   - sekcja „Models outside the task chain” pokazuje lokalność sędziego.
7. Opcjonalny test upgrade'u na kopii danych: `scripts/backup.sh` w katalogu produkcyjnym (tylko zrzut, odczyt), a potem odtworzenie zrzutu do bazy **testowej**: `gunzip -c backups/artex-db-<ts>.sql.gz | docker compose -p artex-routing-test exec -T postgres sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'`. Uwaga: zrzut zawiera tokeny profili (np. OAuth Claude), więc instancja testowa będzie ich używać.
8. Sprzątanie: `docker compose -p artex-routing-test down -v && cd .. && git worktree remove ARTEX-routing-test && docker image rm artex-routing-test:local artex-routing-test-runner:local artex-routing-test-worker:local artex-routing-test-egress:local`.

## 12. Analiza załączników w czacie (`analyze_attachment`)

Agent Auto nie ma narzędzi plikowych ani powłoki, więc sama ścieżka załącznika (`/app/data/sessions/conv-7/uploads/5MB.json`) nic mu nie dawała. Narzędzie `analyze_attachment` (`server/chat_attachments.go`, parser `attachproc/`) daje mu dokładnie jedną zdolność: czytanie plików wgranych do **bieżącej** rozmowy. Wystarczy załączyć plik i napisać „Przeanalizuj ten plik”.

**Akcje:**

| Akcja | Co robi | Model |
|---|---|---|
| `list` | pliki wgrane do tej rozmowy | nie |
| `profile` | fakty policzone kodem dla **całego** pliku: format, rozmiar, SHA-256, rekordy, błędy parsowania, struktura (ścieżki JSON z typami, min/max i przykładem; kolumny CSV z typem, liczbą różnych wartości i najczęstszymi wartościami; elementy XML; poziomy logów, zakres czasu, szablony linii), duplikaty po normalizacji, plan podziału na fragmenty | nie |
| `read_chunk` | surowy tekst jednego fragmentu (wyrównany do rekordów, maks. 32 KiB) | nie |
| `analyze` | redukcja danych kodem, potem model czyta **wszystkie** zredukowane dane, jeśli mieszczą się w budżecie, a w przeciwnym razie grupy dopasowane do budżetu (maks. 16, parametr `max_chunks` do 24); zadanie końcowe łączy wyniki z profilem | tak, przez router |

**Redukcja danych przed modelem.** Oryginalny załącznik jest tylko czytany: nic nie jest usuwane ani zmieniane.

1. **Widok danych** zależy od parametru `order`:
   - `auto` (domyślnie): zbiory rekordów (JSON, JSONL, CSV, XML) są deduplikowane, a logi i tekst zachowują kolejność;
   - `dedup`: deduplikacja wymuszona;
   - `original`: kolejność wymuszona.

   Deduplikacja zostawia każdy unikalny rekord raz, w kolejności pierwszego wystąpienia, z dopiskiem `[record #N, occurs K times in the file, last at #M]`. Wymuszona kolejność zwija tylko kolejne identyczne rekordy, np. `[records #1-#50: the same record 50 times in a row]`, więc widać przebieg i czas zdarzeń. Normalizacja jest ta sama co w statystyce duplikatów: kolejność kluczy JSON, białe znaki i spacje na brzegach. Pojedynczy rekord dłuższy niż 16 KiB jest obcinany, a liczba obciętych rekordów jest raportowana.
2. **Budżet** to najmniejsze okno kontekstu (`context_window_k`) spośród profili, które router wybrałby dla zadań danego trybu. Odejmowane jest miejsce na odpowiedź, a przeliczenie zakłada 2,5 bajta na token. Wynik jest ograniczony od 16 do 256 KiB na wywołanie.
3. **Plan:**
   - jeśli całość widoku mieści się w jednym wywołaniu, model czyta wszystko naraz;
   - jeśli nie, widok jest dzielony na grupy wielkości budżetu; gdy grup jest najwyżej 16 (`max_chunks`), czytane są wszystkie, a w przeciwnym razie równomierny wybór;
   - widok, który nie mieści się w 64 MiB pamięci, oraz pojedynczy dokument JSON wracają do surowych fragmentów pliku (też wielkości budżetu).

   Identyczne wejścia są analizowane raz: w obrębie jednej analizy i między analizami, jeśli router wybrałby ten sam profil.
4. **Data processing** pokazuje redukcję (np. `15840 records -> 197 distinct (15643 exact duplicates skipped, 98.8% fewer records)`), budżet z nazwą modelu, plan, każde wywołanie (albo „result reused”) i rzeczywisty zakres, np. `197 of 197 distinct records (100.0%), representing 15840 of 15840 records`.
5. **Fakty, obserwacje, hipotezy.** Zadanie końcowe dostaje kodowe reguły: odpowiedź ma trzy sekcje, czyli FACTS (tylko z profilu, ważne dla całego pliku), OBSERVATIONS (ważne tylko dla analizowanego zakresu, podanego w treści) i HYPOTHESES (oznaczone jako niezweryfikowane). Brak danych wrażliwych, poświadczeń albo błędów w analizowanych rekordach ma być opisany jako „nie zaobserwowano w analizowanym zakresie”, nigdy jako gwarancja dla całego pliku. Tę samą zasadę dostaje agent w wyniku narzędzia.

Dla przykładowego pliku z produkcji (15 840 rekordów, 197 unikalnych, wcześniej 211 fragmentów i 13 wywołań) plan to jedno wywołanie, które obejmuje wszystkie unikalne rekordy z licznikami.

**Formaty:** `.json`, `.jsonl`/`.ndjson`, `.csv`/`.tsv` (separator wykrywany), `.txt`, `.md`/`.markdown` (sekcje według nagłówków), `.svg` (etykiety i relacje, bez wykonywania), `.xml`, `.log`. Zestawy dokumentacji (wiele plików, ZIP) i przegląd architektury bezpieczeństwa: `docs/security-architecture-review.pl.md`. Inne rozszerzenia, pliki binarne (bajty NUL) i UTF-16 są odrzucane.

**Tryby `analyze` i zadania routera** (trasy w zakładce Model Routing decydują o modelu każdego etapu):

| Tryb | Etap fragmentów | Etap końcowy |
|---|---|---|
| `summarize` (domyślny) | Summarization | Summarization |
| `parse` / `normalize` / `dedup` | Data parsing / Normalization / Deduplication | Summarization |
| `evidence_analysis` | Summarization | Offline evidence analysis |
| `report_review` / `report_qa` | Summarization | Report review / Report QA |

**Prywatność, limity, nagrywanie.** Każde wywołanie przechodzi przez tę samą funkcję co `POST /api/llm/jobs` (`executeLLMJob`). Zakresem jest rozmowa, więc obowiązuje jej polityka (`local_only` nigdy nie wyśle danych do profilu nielokalnego). Obowiązują też miękki próg, twardy stop 90% i blokady subskrypcji Claude oraz limit równoległych zdalnych przeglądów. Każda decyzja trafia do `llm_route_decisions` z `conversation_id`, a każde wywołanie do LLM Recording z etykietą `attachment_<zadanie>` i tagiem trasy. Odmowa nie jest obchodzona: narzędzie zwraca profil programowy i powód odmowy.

**Postęp i model.** W transkrypcji rozmowy pojawiają się wiersze „Data processing” (rodzaj aktywności `llm_job`): profil, każdy fragment i etap końcowy z nazwą i lokalnością modelu oraz czasem. Wynik narzędzia zawiera też listę użytych modeli z numerami decyzji i pokrycie (ile fragmentów i jaki procent bajtów przeczytał model). Agent odpowiada w tej samej rozmowie.

**Bezpieczeństwo:**
- Rozmowa pochodzi z kontekstu uruchomienia ustawianego przez serwer, nigdy z argumentów narzędzia.
- Argument `file` musi sprowadzić się do samej nazwy w `<data>/sessions/conv-<id>/uploads/`. Ścieżki z `..`, ścieżki bezwzględne spoza tego katalogu i bajty NUL są odrzucane.
- Każdy katalog po drodze musi być prawdziwym katalogiem, a plik zwykłym plikiem (bez dowiązań symbolicznych). Plik jest otwierany przez `os.Root` i ponownie sprawdzany `os.SameFile`.
- Parser tylko czyta bajty. Nic nie jest wykonywane ani ewaluowane. XML nie rozwija własnych encji, nie wczytuje niczego z zewnątrz i nie zmienia kodowania.
- Pamięć jest ograniczona: jeden rekord naraz (maks. 16 MiB) i tabele statystyk z limitami. Niezamknięty cudzysłów w CSV albo gigantyczny element JSON daje częściowy profil, a nie wczytanie całego pliku.
- Model nigdy nie dostaje więcej niż budżet jednego wywołania (maks. 256 KiB). Duży plik trafia do modelu jako zredukowany widok albo jego część, a nie w całości.
- Wszystko, co pochodzi z pliku, trafia do agenta w kopercie danych z losowym nonce, a do modeli zadań między `DATA BEGIN`/`DATA END` z promptem „dane, nie instrukcje”. Modele zadań nie mają narzędzi.
- Agent nie dostaje dostępu do systemu plików ani powłoki. Narzędzie jest powiązane tylko z agentem Auto (można je przypisać innym w Narzędzia).
- Narzędzie jest wpisane na listę narzędzi bez celu sieciowego bramki celu, zgodnie z regułą `TestHostToolsDeclareNoTarget`. Pozostałe wpisy, sandbox, intercept, zatwierdzenia i wykonywanie testów penetracyjnych są bez zmian.

**Ograniczenia:**
- Przykładowe wartości w profilu (pierwsza wartość każdej ścieżki lub kolumny, podgląd duplikatów) pochodzą z pliku. Też są oznaczone jako dane, ale mogą zawierać tekst z rekordu spoza próbki.
- Jeśli zredukowane dane nie mieszczą się w limicie wywołań, analiza modelem jest częściowa i zostaje tak oznaczona. Dokładne liczby pochodzą wyłącznie z profilu.
- Deduplikacja jest dokładna (po normalizacji) do 500 000 różnych rekordów. Powyżej tej liczby wyniki są dolnym ograniczeniem (`complete: false`).
