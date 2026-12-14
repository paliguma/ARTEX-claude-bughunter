package server

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/attachproc"
)

// Rendering of the security review report. Everything here is code: model
// output only fills cells, after its references were validated against the
// index. Each finding shows its source references, confidence and evidence
// type; a "fact" without a valid reference is downgraded to a hypothesis.

var reportText = map[string]map[string]string{
	"pl": {
		"title":          "Przegląd architektury bezpieczeństwa i modelowanie zagrożeń",
		"h_meta":         "0. Zakres, metoda i ograniczenia",
		"h_inventory":    "1. Inwentaryzacja komponentów",
		"h_deps":         "2. Mapa zależności",
		"h_doclinks":     "2.1. Powiązania między dokumentami",
		"h_boundaries":   "3. Granice zaufania",
		"h_auth":         "3.1. Uwierzytelnianie i autoryzacja (stan udokumentowany)",
		"h_stride":       "4. Macierz zagrożeń STRIDE",
		"h_threats":      "4.1. Zagrożenia",
		"h_risk":         "5. Macierz ryzyka",
		"h_missing":      "6. Brakujące wymagania bezpieczeństwa (OWASP ASVS)",
		"h_incons":       "6.1. Niespójności i luki dokumentacji",
		"h_recs":         "7. Rekomendacje naprawcze",
		"h_questions":    "8. Pytania do właściciela systemu",
		"h_sources":      "9. Źródła",
		"h_qa":           "10. Ocena jakości raportu (model)",
		"qa_intro":       "Wynik zadania report_qa (Model Routing). To ocena modelu, nie zmiana treści raportu.",
		"qa_failed":      "Ocena jakości nie została wykonana",
		"generated":      "Wygenerowano",
		"docset":         "Zestaw dokumentacji",
		"policy":         "Ten raport powstał wyłącznie na podstawie dokumentacji. Nie wykonano żadnych testów, skanów ani połączeń z infrastrukturą. Brak zabezpieczenia w dokumentacji oznacza brak informacji, a nie dowód, że zabezpieczenie nie istnieje.",
		"legend":         "Typ dowodu: **Fakt** – stwierdzone w dokumentacji (ze wskazaniem źródła); **Hipoteza** – wniosek niezweryfikowany; **Brak informacji** – dokumentacja milczy. Pewność: wysoka / średnia / niska.",
		"files_scope":    "Pliki w zakresie",
		"sensitive":      "Pliki oznaczone lokalnie jako wrażliwe (przetwarzane wyłącznie przez modele lokalne)",
		"models":         "Modele (wybór Model Routing; każda decyzja w audycie llm_route_decisions)",
		"not_analyzed":   "Pliki nieprzeanalizowane w całości przez model",
		"notes":          "Uwagi",
		"unparsed":       "Etapy, których wynik modelu nie dał się odczytać (pominięte)",
		"bad_refs":       "Odrzucone odwołania modeli do nieistniejących źródeł",
		"vision":         "Diagramy odczytane wizualnie (model multimodalny; wynik oznaczony jako hipoteza)",
		"rendered":       "Lokalne renderingi PNG",
		"none":           "brak",
		"c_name":         "Komponent",
		"c_type":         "Typ",
		"c_tech":         "Technologia",
		"c_desc":         "Opis",
		"c_src":          "Źródła",
		"c_ev":           "Dowód",
		"c_conf":         "Pewność",
		"f_from":         "Od",
		"f_to":           "Do",
		"f_data":         "Dane",
		"f_proto":        "Protokół",
		"f_auth":         "Uwierzytelnianie",
		"f_enc":          "Szyfrowanie",
		"b_between":      "Między / obejmuje",
		"a_kind":         "Rodzaj",
		"a_mech":         "Mechanizm",
		"a_details":      "Szczegóły",
		"authn":          "Uwierzytelnianie",
		"authz":          "Autoryzacja",
		"control":        "Zabezpieczenie",
		"store":          "Magazyn danych",
		"external":       "Zależność zewnętrzna",
		"gap":            "Luka",
		"t_id":           "ID",
		"t_cat":          "STRIDE",
		"t_target":       "Cel",
		"t_title":        "Zagrożenie",
		"t_lik":          "P-stwo",
		"t_imp":          "Wpływ",
		"t_risk":         "Ryzyko",
		"t_mit":          "Mitygacja",
		"target":         "Element",
		"likelihood":     "Prawdopodobieństwo",
		"impact":         "Wpływ",
		"unscored":       "Zagrożenia bez oceny ryzyka",
		"r_level":        "Poziom",
		"lvl_critical":   "krytyczne",
		"lvl_high":       "wysokie",
		"lvl_medium":     "średnie",
		"lvl_low":        "niskie",
		"lvl_none":       "nieocenione",
		"m_asvs":         "ASVS",
		"m_status":       "Status",
		"r_prio":         "Priorytet",
		"r_title":        "Rekomendacja",
		"m_title":        "Wymaganie",
		"r_threats":      "Zagrożenia",
		"q_question":     "Pytanie",
		"q_why":          "Dlaczego",
		"s_path":         "Plik",
		"s_kind":         "Rodzaj",
		"s_cat":          "Kategoria",
		"s_rel":          "Istotność",
		"s_sha":          "SHA-256",
		"ev_fact":        "Fakt",
		"ev_hyp":         "Hipoteza",
		"ev_missing":     "Brak informacji",
		"conf_high":      "wysoka",
		"conf_medium":    "średnia",
		"conf_low":       "niska",
		"downgraded":     "(obniżono z „faktu”: brak poprawnego źródła)",
		"empty":          "Brak pozycji.",
		"mermaid_note":   "Graf przepływów (Mermaid, wygenerowany z tabeli powyżej):",
		"broken_link":    "%[1]s:%[2]d – odnośnik do nieistniejącego pliku „%[3]s”",
		"missing_anchor": "%[1]s:%[2]d – odnośnik do nieistniejącej sekcji „%[3]s”",
		"undefined_ref":  "%[1]s:%[2]d – niezdefiniowany odnośnik referencyjny %[3]s",
		"outside_link":   "%[1]s:%[2]d – odnośnik poza zestaw dokumentacji „%[3]s” (nie sprawdzono)",
		"duplicate_file": "%[1]s – identyczna treść jak %[3]s (przeanalizowano raz)",
		"diagram_only":   "%[1]s – element diagramu „%[3]s” nie występuje w żadnym dokumencie tekstowym",
		"doclinks_none":  "Brak odnośników między plikami.",
		"more_links":     "oraz %d kolejnych z %d odnośników tego rodzaju (%s); pełna lista: docset_index. Często to identyfikatory nadawane przez generator strony, nieobecne w źródłach Markdown.",
		"stride_S":       "Podszywanie (S)",
		"stride_T":       "Manipulacja (T)",
		"stride_R":       "Wypieranie się (R)",
		"stride_I":       "Ujawnienie informacji (I)",
		"stride_D":       "Odmowa usługi (D)",
		"stride_E":       "Podniesienie uprawnień (E)",
		"origin":         "Pochodzenie",
		"o_text":         "tekst",
		"o_diagram":      "diagram (jawnie)",
		"o_vision":       "odczyt wizualny",
		"o_geometry":     "diagram (wniosek z geometrii)",
		"more_calls":     "wcześniejszych wywołań (pełna lista w coverage.json)",
	},
	"en": {
		"title":          "Security architecture review and threat model",
		"h_meta":         "0. Scope, method and limitations",
		"h_inventory":    "1. Component inventory",
		"h_deps":         "2. Dependency map",
		"h_doclinks":     "2.1. Links between documents",
		"h_boundaries":   "3. Trust boundaries",
		"h_auth":         "3.1. Authentication and authorization (as documented)",
		"h_stride":       "4. STRIDE threat matrix",
		"h_threats":      "4.1. Threats",
		"h_risk":         "5. Risk matrix",
		"h_missing":      "6. Missing security requirements (OWASP ASVS)",
		"h_incons":       "6.1. Documentation inconsistencies and gaps",
		"h_recs":         "7. Remediation recommendations",
		"h_questions":    "8. Questions for the system owner",
		"h_sources":      "9. Sources",
		"h_qa":           "10. Report quality review (model)",
		"qa_intro":       "Output of the report_qa job (Model Routing). A model's assessment; the report itself is unchanged.",
		"qa_failed":      "The quality review did not run",
		"generated":      "Generated",
		"docset":         "Documentation set",
		"policy":         "This report is based on the documentation only. No tests, scans or connections to any infrastructure were made. A control missing from the documentation is missing information, not proof that the control does not exist.",
		"legend":         "Evidence type: **Fact** - stated in the documentation (with its source); **Hypothesis** - unverified inference; **Missing information** - the documentation is silent. Confidence: high / medium / low.",
		"files_scope":    "Files in scope",
		"sensitive":      "Files flagged as sensitive by the local scan (processed by local models only)",
		"models":         "Models (chosen by Model Routing; every decision audited in llm_route_decisions)",
		"not_analyzed":   "Files not fully analyzed by a model",
		"notes":          "Notes",
		"unparsed":       "Stages whose model output could not be read (skipped)",
		"bad_refs":       "Model references to non-existent sources, rejected",
		"vision":         "Diagrams read visually (multimodal model; marked as hypothesis)",
		"rendered":       "Local PNG renderings",
		"none":           "none",
		"c_name":         "Component",
		"c_type":         "Type",
		"c_tech":         "Technology",
		"c_desc":         "Description",
		"c_src":          "Sources",
		"c_ev":           "Evidence",
		"c_conf":         "Confidence",
		"f_from":         "From",
		"f_to":           "To",
		"f_data":         "Data",
		"f_proto":        "Protocol",
		"f_auth":         "Authentication",
		"f_enc":          "Encryption",
		"b_between":      "Between / contains",
		"a_kind":         "Kind",
		"a_mech":         "Mechanism",
		"a_details":      "Details",
		"authn":          "Authentication",
		"authz":          "Authorization",
		"control":        "Control",
		"store":          "Data store",
		"external":       "External dependency",
		"gap":            "Gap",
		"t_id":           "ID",
		"t_cat":          "STRIDE",
		"t_target":       "Target",
		"t_title":        "Threat",
		"t_lik":          "Likelihood",
		"t_imp":          "Impact",
		"t_risk":         "Risk",
		"t_mit":          "Mitigation",
		"target":         "Element",
		"likelihood":     "Likelihood",
		"impact":         "Impact",
		"unscored":       "Threats without a risk score",
		"r_level":        "Level",
		"lvl_critical":   "critical",
		"lvl_high":       "high",
		"lvl_medium":     "medium",
		"lvl_low":        "low",
		"lvl_none":       "not scored",
		"m_asvs":         "ASVS",
		"m_status":       "Status",
		"r_prio":         "Priority",
		"r_title":        "Recommendation",
		"m_title":        "Requirement",
		"r_threats":      "Threats",
		"q_question":     "Question",
		"q_why":          "Why",
		"s_path":         "File",
		"s_kind":         "Kind",
		"s_cat":          "Category",
		"s_rel":          "Relevance",
		"s_sha":          "SHA-256",
		"ev_fact":        "Fact",
		"ev_hyp":         "Hypothesis",
		"ev_missing":     "Missing information",
		"conf_high":      "high",
		"conf_medium":    "medium",
		"conf_low":       "low",
		"downgraded":     "(downgraded from fact: no valid source)",
		"empty":          "No items.",
		"mermaid_note":   "Flow graph (Mermaid, generated from the table above):",
		"broken_link":    "%[1]s:%[2]d - link to a missing file %[3]q",
		"missing_anchor": "%[1]s:%[2]d - link to a missing section %[3]q",
		"undefined_ref":  "%[1]s:%[2]d - undefined reference link %[3]s",
		"outside_link":   "%[1]s:%[2]d - link outside the documentation set %[3]q (not checked)",
		"duplicate_file": "%[1]s - same content as %[3]s (analyzed once)",
		"diagram_only":   "%[1]s - diagram element %[3]q is not mentioned in any text document",
		"doclinks_none":  "No links between files.",
		"more_links":     "and %d more of %d links of this kind (%s); full list: docset_index. Often ids given by the site generator that the Markdown sources do not define.",
		"stride_S":       "Spoofing (S)",
		"stride_T":       "Tampering (T)",
		"stride_R":       "Repudiation (R)",
		"stride_I":       "Information disclosure (I)",
		"stride_D":       "Denial of service (D)",
		"stride_E":       "Elevation of privilege (E)",
		"origin":         "Origin",
		"o_text":         "text",
		"o_diagram":      "diagram (explicit)",
		"o_vision":       "visual reading",
		"o_geometry":     "diagram (inferred from geometry)",
		"more_calls":     "earlier calls (full list in coverage.json)",
	},
}

// t returns a report string; keys with format verbs take (path, line, value).
func (rr *reviewRun) t(key, p string, line int, v string) string {
	s := reportText[rr.lang][key]
	if s == "" {
		s = reportText["en"][key]
	}
	if strings.Contains(s, "%[") {
		return fmt.Sprintf(s, p, line, v)
	}
	return s
}

var mdCellRE = regexp.MustCompile(`[\r\n|]+`)

// mdCell makes text safe for one table cell.
func mdCell(s string) string {
	s = mdCellRE.ReplaceAllString(strings.TrimSpace(s), " ")
	s = strings.ReplaceAll(s, "<", "&lt;")
	if s == "" {
		return "–"
	}
	return s
}

func (rr *reviewRun) refsCell(refs []string) string {
	if len(refs) == 0 {
		return "–"
	}
	var out []string
	for i, r := range refs {
		if i >= 6 {
			out = append(out, fmt.Sprintf("+%d", len(refs)-i))
			break
		}
		out = append(out, fmt.Sprintf("`%s` %s", r, rr.x.SourceRef(r)))
	}
	return mdCell(strings.Join(out, "; "))
}

func (rr *reviewRun) evidenceCell(ev string) string {
	switch ev {
	case "documented", "fact":
		return rr.t("ev_fact", "", 0, "")
	case "missing", "missing_information":
		return rr.t("ev_missing", "", 0, "")
	}
	return rr.t("ev_hyp", "", 0, "")
}

func normConf(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "wysoka", "h":
		return "high"
	case "medium", "średnia", "sredna", "m", "moderate":
		return "medium"
	}
	return "low"
}

func (rr *reviewRun) confCell(c string) string { return rr.t("conf_"+normConf(c), "", 0, "") }

// cappedConf lowers "high" to "medium" for a finding downgraded for lack of a
// valid source: an unsourced claim is never high confidence.
func cappedConf(c string, downgraded bool) string {
	if downgraded && normConf(c) == "high" {
		return "medium"
	}
	return c
}

// itemConfidence derives confidence of a merged item from its evidence.
func itemConfidence(it *mItem) string {
	switch {
	case it.Evidence == "documented" && len(it.Refs) > 0 && !strings.Contains(it.Origin, "vision"):
		return "high"
	case it.Origin == "vision" || it.Origin == "geometry":
		return "low"
	}
	return "medium"
}

func (rr *reviewRun) originCell(o string) string {
	var parts []string
	for _, p := range strings.Split(o, "+") {
		if p != "" {
			parts = append(parts, rr.t("o_"+p, "", 0, ""))
		}
	}
	return mdCell(strings.Join(parts, ", "))
}

// normEvidence validates a model evidence type against its references.
func normEvidence(ev string, refs []string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "fact", "documented", "documented_fact":
		if len(refs) == 0 {
			return "hypothesis", true
		}
		return "fact", false
	case "missing_information", "missing", "missing information":
		return "missing_information", false
	}
	return "hypothesis", false
}

func riskLevel(score int) string {
	switch {
	case score <= 0:
		return "lvl_none"
	case score >= 20:
		return "lvl_critical"
	case score >= 10:
		return "lvl_high"
	case score >= 5:
		return "lvl_medium"
	}
	return "lvl_low"
}

func strideLetter(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return "?"
	}
	for _, w := range []struct{ k, v string }{{"SPOOF", "S"}, {"TAMPER", "T"}, {"REPUD", "R"}, {"INFORMATION", "I"}, {"DISCLOS", "I"}, {"DENIAL", "D"}, {"DOS", "D"}, {"ELEVAT", "E"}, {"PRIVILEGE", "E"}} {
		if strings.Contains(s, w.k) {
			return w.v
		}
	}
	if strings.ContainsAny(s[:1], "STRIDE") {
		return s[:1]
	}
	return "?"
}

func clampScore(v flexInt) int {
	n := int(v)
	if n < 1 || n > 5 {
		return 0
	}
	return n
}

var mermaidIDRE = regexp.MustCompile(`[^A-Za-z0-9_]`)

func mermaidLabel(s string) string {
	s = strings.NewReplacer(`"`, "'", "[", "(", "]", ")", "{", "(", "}", ")", "|", "/", "<", "", ">", "", "\n", " ").Replace(s)
	return clipText(s, 60)
}

func (rr *reviewRun) renderReport() string {
	var b strings.Builder
	t := func(k string) string { return rr.t(k, "", 0, "") }
	fmt.Fprintf(&b, "# %s\n\n", t("title"))
	fmt.Fprintf(&b, "- %s: `%s`\n- %s: %s\n\n", t("docset"), rr.name, t("generated"), rr.started.Format(time.RFC3339))
	fmt.Fprintf(&b, "> %s\n>\n> %s\n\n", t("policy"), t("legend"))

	// 0. scope
	fmt.Fprintf(&b, "## %s\n\n", t("h_meta"))
	fmt.Fprintf(&b, "- %s: %d (Markdown %d, SVG %d)\n", t("files_scope"), len(rr.files), countKind(rr.files, attachproc.DocMarkdown), countKind(rr.files, attachproc.DocSVG))
	var sens []string
	for _, f := range rr.files {
		if len(f.Sensitive) > 0 {
			sens = append(sens, fmt.Sprintf("`%s` (%s)", f.Path, strings.Join(f.SensitiveKinds(), ", ")))
		}
	}
	fmt.Fprintf(&b, "- %s: %s\n", t("sensitive"), joinOr(sens, t("none")))
	if len(rr.skipped) > 0 {
		fmt.Fprintf(&b, "- %s: %s\n", t("not_analyzed"), "`"+strings.Join(dedupStrings(rr.skipped), "`, `")+"`")
	}
	if len(rr.rawFail) > 0 {
		fmt.Fprintf(&b, "- %s: %s\n", t("unparsed"), strings.Join(rr.rawFail, "; "))
	}
	if rr.m.badRefs > 0 {
		fmt.Fprintf(&b, "- %s: %d\n", t("bad_refs"), rr.m.badRefs)
	}
	if len(rr.vision) > 0 {
		fmt.Fprintf(&b, "- %s: %s\n", t("vision"), strings.Join(rr.vision, ", "))
	}
	if len(rr.render) > 0 {
		fmt.Fprintf(&b, "- %s: %s\n", t("rendered"), "`"+strings.Join(rr.render, "`, `")+"`")
	}
	for _, n := range rr.notes {
		fmt.Fprintf(&b, "- %s: %s\n", t("notes"), n)
	}
	if rr.cov != nil {
		rr.coverageSection(&b)
	}
	fmt.Fprintf(&b, "\n**%s**\n\n", t("models"))
	used := rr.runner.used
	if len(used) > 60 {
		// Per-unit calls are listed in the coverage table and coverage.json.
		fmt.Fprintf(&b, "- … %d %s\n", len(used)-60, t("more_calls"))
		used = used[len(used)-60:]
	}
	for _, u := range used {
		line := fmt.Sprintf("- %s – `%s` → %s", u.Stage, u.Job, u.Model)
		if u.DecisionID > 0 {
			line += fmt.Sprintf(" (#%d)", u.DecisionID)
		}
		if u.Reused {
			line += " (cache)"
		}
		if u.Error != "" {
			line += " – " + mdCell(clipText(u.Error, 200))
		}
		b.WriteString(line + "\n")
	}
	if len(rr.runner.used) == 0 {
		b.WriteString("- " + t("none") + "\n")
	}

	// 1. inventory
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_inventory"))
	if len(rr.m.Components) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		fmt.Fprintf(&b, "| ID | %s | %s | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|---|---|\n", t("c_name"), t("c_type"), t("c_tech"), t("c_desc"), t("origin"), t("c_ev"), t("c_conf"), t("c_src"))
		for _, c := range rr.m.Components {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", c.ID, mdCell(c.Name), mdCell(c.Type), mdCell(c.Tech), mdCell(c.Desc), rr.originCell(c.Origin), rr.evidenceCell(c.Evidence), rr.confCell(itemConfidence(c)), rr.refsCell(c.Refs))
		}
		rr.itemTable(&b, t("store"), rr.m.Stores)
		rr.itemTable(&b, t("external"), rr.m.External)
	}

	// 2. dependencies
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_deps"))
	if len(rr.m.Flows) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		fmt.Fprintf(&b, "| ID | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|---|---|---|\n", t("f_from"), t("f_to"), t("f_data"), t("f_proto"), t("f_auth"), t("f_enc"), t("c_ev"), t("c_conf"), t("c_src"))
		for _, f := range rr.m.Flows {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", f.ID, mdCell(f.From), mdCell(f.To), mdCell(f.Data), mdCell(f.Protocol), mdCell(f.Auth), mdCell(f.Enc), rr.evidenceCell(f.Evidence), rr.confCell(itemConfidence(f)), rr.refsCell(f.Refs))
		}
		b.WriteString("\n" + t("mermaid_note") + "\n\n```mermaid\nflowchart LR\n")
		ids := map[string]string{}
		node := func(name string) string {
			k := normKey(name)
			if id, ok := ids[k]; ok {
				return id
			}
			id := "n" + fmt.Sprint(len(ids)+1)
			ids[k] = id
			fmt.Fprintf(&b, "  %s[\"%s\"]\n", id, mermaidLabel(name))
			return id
		}
		for i, f := range rr.m.Flows {
			if i >= 150 {
				break
			}
			from, to := node(f.From), node(f.To)
			if lbl := mermaidLabel(firstNonEmptyStr(f.Data, f.Protocol)); lbl != "" {
				fmt.Fprintf(&b, "  %s -->|\"%s\"| %s\n", from, lbl, to)
			} else {
				fmt.Fprintf(&b, "  %s --> %s\n", from, to)
			}
		}
		b.WriteString("```\n")
	}
	fmt.Fprintf(&b, "\n### %s\n\n", t("h_doclinks"))
	pairs := map[string]int{}
	for _, l := range rr.x.Links {
		if l.Kind == "doc" && l.Resolved != l.From {
			pairs[l.From+" → "+l.Resolved]++
		}
	}
	if len(pairs) == 0 {
		b.WriteString(t("doclinks_none") + "\n")
	} else {
		keys := make([]string, 0, len(pairs))
		for k := range pairs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i >= 200 {
				fmt.Fprintf(&b, "- … +%d\n", len(keys)-i)
				break
			}
			fmt.Fprintf(&b, "- `%s` (%d)\n", strings.ReplaceAll(k, "`", "'"), pairs[k])
		}
	}

	// 3. trust boundaries
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_boundaries"))
	if len(rr.m.Boundaries) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		fmt.Fprintf(&b, "| ID | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|\n", t("c_name"), t("b_between"), t("c_desc"), t("c_ev"), t("c_conf"), t("c_src"))
		for _, x := range rr.m.Boundaries {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", x.ID, mdCell(x.Name), mdCell(strings.Join(x.Between, ", ")), mdCell(x.Desc), rr.evidenceCell(x.Evidence), rr.confCell(itemConfidence(x)), rr.refsCell(x.Refs))
		}
	}
	fmt.Fprintf(&b, "\n### %s\n\n", t("h_auth"))
	if len(rr.m.AuthN)+len(rr.m.AuthZ)+len(rr.m.Controls) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		fmt.Fprintf(&b, "| ID | %s | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|---|\n", t("a_kind"), t("c_name"), t("a_mech"), t("a_details"), t("c_ev"), t("c_conf"), t("c_src"))
		for _, grp := range []struct {
			kind string
			l    []*mItem
		}{{t("authn"), rr.m.AuthN}, {t("authz"), rr.m.AuthZ}, {t("control"), rr.m.Controls}} {
			for _, x := range grp.l {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", x.ID, grp.kind, mdCell(x.Name), mdCell(x.Type), mdCell(x.Desc), rr.evidenceCell(x.Evidence), rr.confCell(itemConfidence(x)), rr.refsCell(x.Refs))
			}
		}
	}

	// 4. STRIDE
	type thr struct {
		rvThreat
		letter     string
		refs       []string
		ev         string
		downgraded bool
		score      int
	}
	var threats []thr
	for _, x := range rr.rv.Threats {
		refs, _ := validRefs(rr.x, x.Refs)
		ev, dg := normEvidence(string(x.Evidence), refs)
		l, i := clampScore(x.Likelihood), clampScore(x.Impact)
		threats = append(threats, thr{rvThreat: x, letter: strideLetter(string(x.Stride)), refs: refs, ev: ev, downgraded: dg, score: l * i})
	}
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_stride"))
	if len(threats) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		targets := []string{}
		byTarget := map[string]map[string][]string{}
		for _, x := range threats {
			tg := strings.TrimSpace(string(x.Target))
			if tg == "" {
				tg = "?"
			}
			if byTarget[tg] == nil {
				byTarget[tg] = map[string][]string{}
				targets = append(targets, tg)
			}
			byTarget[tg][x.letter] = append(byTarget[tg][x.letter], string(x.ID))
		}
		fmt.Fprintf(&b, "| %s | S | T | R | I | D | E |\n|---|---|---|---|---|---|---|\n", t("target"))
		for _, tg := range targets {
			row := "| " + mdCell(tg)
			for _, c := range []string{"S", "T", "R", "I", "D", "E"} {
				row += " | " + mdCell(strings.Join(byTarget[tg][c], ", "))
			}
			b.WriteString(row + " |\n")
		}
		fmt.Fprintf(&b, "\n### %s\n\n", t("h_threats"))
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | ASVS | %s |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n",
			t("t_id"), t("t_cat"), t("t_target"), t("t_title"), t("c_ev"), t("c_conf"), t("t_lik"), t("t_imp"), t("t_risk"), t("c_src"), t("t_mit"))
		for _, x := range threats {
			ev := rr.evidenceCell(x.ev)
			if x.downgraded {
				ev += " " + t("downgraded")
			}
			title := string(x.Title)
			if d := strings.TrimSpace(string(x.Description)); d != "" {
				title += ": " + d
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", x.ID, rr.t("stride_"+x.letter, "", 0, ""), mdCell(string(x.Target)), mdCell(clipText(title, 600)), ev, rr.confCell(cappedConf(string(x.Confidence), x.downgraded)),
				scoreCell(clampScore(x.Likelihood)), scoreCell(clampScore(x.Impact)), mdCell(fmt.Sprintf("%d %s", x.score, rr.t(riskLevel(x.score), "", 0, ""))), rr.refsCell(x.refs), mdCell(strings.Join(x.ASVS, ", ")), mdCell(clipText(string(x.Mitigation), 400)))
		}
	}

	// 5. risk matrix
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_risk"))
	if len(threats) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		cells := map[[2]int][]string{}
		var unscored []string
		for _, x := range threats {
			l, i := clampScore(x.Likelihood), clampScore(x.Impact)
			if l == 0 || i == 0 {
				unscored = append(unscored, string(x.ID))
				continue
			}
			cells[[2]int{l, i}] = append(cells[[2]int{l, i}], string(x.ID))
		}
		fmt.Fprintf(&b, "| %s \\ %s | 1 | 2 | 3 | 4 | 5 |\n|---|---|---|---|---|---|\n", t("likelihood"), t("impact"))
		for l := 5; l >= 1; l-- {
			row := fmt.Sprintf("| **%d** ", l)
			for i := 1; i <= 5; i++ {
				ids := cells[[2]int{l, i}]
				cell := "·"
				if len(ids) > 0 {
					cell = strings.Join(ids, ", ")
				}
				row += "| " + cell + " "
			}
			b.WriteString(row + "|\n")
		}
		fmt.Fprintf(&b, "\n%s: 1–4 %s, 5–9 %s, 10–19 %s, 20–25 %s.\n", t("r_level"), t("lvl_low"), t("lvl_medium"), t("lvl_high"), t("lvl_critical"))
		sorted := append([]thr(nil), threats...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].score > sorted[j].score })
		b.WriteString("\n")
		for _, x := range sorted {
			if x.score == 0 {
				continue
			}
			fmt.Fprintf(&b, "- **%s** (%d, %s) – %s\n", x.ID, x.score, rr.t(riskLevel(x.score), "", 0, ""), mdCell(string(x.Title)))
		}
		if len(unscored) > 0 {
			fmt.Fprintf(&b, "\n%s: %s\n", t("unscored"), strings.Join(unscored, ", "))
		}
	}

	// 6. missing requirements
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_missing"))
	if len(rr.rv.Missing)+len(rr.m.Gaps) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		fmt.Fprintf(&b, "| # | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|\n", t("m_asvs"), t("m_title"), t("m_status"), t("c_ev"), t("c_conf"), t("c_src"))
		n := 0
		for _, x := range rr.rv.Missing {
			n++
			refs, _ := validRefs(rr.x, x.Refs)
			ev, dg := normEvidence(firstNonEmptyStr(string(x.Evidence), "missing_information"), refs)
			evs := rr.evidenceCell(ev)
			if dg {
				evs += " " + t("downgraded")
			}
			title := string(x.Title)
			if d := strings.TrimSpace(string(x.Detail)); d != "" {
				title += ": " + d
			}
			fmt.Fprintf(&b, "| M%d | %s | %s | %s | %s | %s | %s |\n", n, mdCell(string(x.ASVS)), mdCell(clipText(title, 600)), mdCell(string(x.Status)), evs, rr.confCell(cappedConf(string(x.Confidence), dg)), rr.refsCell(refs))
		}
		for _, g := range rr.m.Gaps {
			n++
			fmt.Fprintf(&b, "| M%d | – | %s | %s | %s | %s | %s |\n", n, mdCell(firstNonEmptyStr(g.Name, t("gap"))+": "+g.Desc), "unclear", rr.evidenceCell("missing"), rr.confCell("medium"), rr.refsCell(g.Refs))
		}
	}
	fmt.Fprintf(&b, "\n### %s\n\n", t("h_incons"))
	if len(rr.rv.Inconsistencies) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		fmt.Fprintf(&b, "| # | %s | %s | %s | %s |\n|---|---|---|---|---|\n", t("c_desc"), t("c_ev"), t("c_conf"), t("c_src"))
		for i, x := range rr.rv.Inconsistencies {
			refs, _ := validRefs(rr.x, x.Refs)
			ev, dg := normEvidence(string(x.Evidence), refs)
			if x.Code {
				ev, dg = "fact", false // detected by code over the files themselves
			}
			evs := rr.evidenceCell(ev)
			if dg {
				evs += " " + t("downgraded")
			}
			fmt.Fprintf(&b, "| I%d | %s | %s | %s | %s |\n", i+1, mdCell(clipText(string(x.Description), 600)), evs, rr.confCell(cappedConf(string(x.Confidence), dg)), rr.refsCell(refs))
		}
	}

	// 7. recommendations
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_recs"))
	if len(rr.rv.Recommendations) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		recs := append([]rvRecommendation(nil), rr.rv.Recommendations...)
		sort.SliceStable(recs, func(i, j int) bool { return prioRank(string(recs[i].Priority)) < prioRank(string(recs[j].Priority)) })
		fmt.Fprintf(&b, "| ID | %s | %s | %s | %s |\n|---|---|---|---|---|\n", t("r_prio"), t("r_title"), t("r_threats"), t("c_src"))
		for _, r := range recs {
			refs, _ := validRefs(rr.x, r.Refs)
			title := string(r.Title)
			if d := strings.TrimSpace(string(r.Detail)); d != "" {
				title += ": " + d
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.ID, mdCell(strings.ToUpper(string(r.Priority))), mdCell(clipText(title, 700)), mdCell(strings.Join(r.Threats, ", ")), rr.refsCell(refs))
		}
	}

	// 8. questions
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_questions"))
	qs := rr.rv.Questions
	if len(qs) == 0 {
		b.WriteString(t("empty") + "\n")
	} else {
		for i, q := range qs {
			refs, _ := validRefs(rr.x, q.Refs)
			fmt.Fprintf(&b, "%d. %s", i+1, mdCell(string(q.Question)))
			if w := strings.TrimSpace(string(q.Why)); w != "" {
				fmt.Fprintf(&b, " — _%s_", mdCell(w))
			}
			if len(refs) > 0 {
				fmt.Fprintf(&b, " (%s)", rr.refsCell(refs))
			}
			b.WriteString("\n")
		}
	}

	// 9. sources
	fmt.Fprintf(&b, "\n## %s\n\n", t("h_sources"))
	fmt.Fprintf(&b, "| %s | %s | Ref | %s | %s | %s |\n|---|---|---|---|---|---|\n", t("s_path"), t("s_kind"), t("s_cat"), t("s_rel"), t("s_sha"))
	for _, f := range rr.files {
		c := rr.class[f.Path]
		ref := f.DiagramID
		if f.Kind == attachproc.DocMarkdown && len(f.Sections) > 0 {
			ref = f.Sections[0].Ref + "–" + f.Sections[len(f.Sections)-1].Ref
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | `%s` |\n", strings.ReplaceAll(f.Path, "`", "'"), f.Kind, ref, mdCell(string(c.Category)), mdCell(string(c.Relevance)), f.SHA256[:16])
	}
	return b.String()
}

func (rr *reviewRun) itemTable(b *strings.Builder, kind string, items []*mItem) {
	if len(items) == 0 {
		return
	}
	t := func(k string) string { return rr.t(k, "", 0, "") }
	fmt.Fprintf(b, "\n**%s**\n\n| ID | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|\n", kind, t("c_name"), t("c_tech"), t("c_desc"), t("c_ev"), t("c_conf"), t("c_src"))
	for _, x := range items {
		desc := x.Desc
		if x.Data != "" {
			desc = strings.TrimSpace(x.Data + " " + desc)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n", x.ID, mdCell(x.Name), mdCell(firstNonEmptyStr(x.Tech, x.Type)), mdCell(desc), rr.evidenceCell(x.Evidence), rr.confCell(itemConfidence(x)), rr.refsCell(x.Refs))
	}
}

func scoreCell(n int) string {
	if n == 0 {
		return "–"
	}
	return fmt.Sprint(n)
}

func prioRank(p string) int {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "P1", "HIGH", "CRITICAL":
		return 1
	case "P2", "MEDIUM":
		return 2
	case "P3", "LOW":
		return 3
	}
	return 4
}

func countKind(files []*attachproc.DocFile, k attachproc.DocKind) int {
	n := 0
	for _, f := range files {
		if f.Kind == k {
			n++
		}
	}
	return n
}

func joinOr(l []string, empty string) string {
	if len(l) == 0 {
		return empty
	}
	return strings.Join(l, ", ")
}

func dedupStrings(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
