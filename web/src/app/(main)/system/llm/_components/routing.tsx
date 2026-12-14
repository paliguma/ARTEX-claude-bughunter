"use client";

// Model routing tab: administrator-declared profile locality, the global LLM
// privacy default, the profile used by each offline job kind, the optional
// Claude soft quota threshold and the remote review concurrency limit.
// Backend: server/llm_routing.go; design: docs/llm-routing.pl.md.
//
// Locality is never inferred from an address: a profile stays "unknown" until
// the administrator classifies it, and unknown is never treated as local.

import * as React from "react";

import { Loader2Icon, RefreshCwIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  LLMDefaultPrivacy,
  LLMJobKind,
  LLMJobRoute,
  LLMLocality,
  LLMRouteDecision,
  LLMRouteProfile,
  LLMRouteUsageRow,
  LLMRouting,
  LLMRoutingSettings,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const GLOBAL = "__global__";

const JOB_LABELS: Record<LLMJobKind, { title: string; desc: string }> = {
  parse: { title: t("Data parsing"), desc: t("Extract structured records from raw data.") },
  normalize: { title: t("Normalization"), desc: t("Unify field names, units and formats.") },
  dedup: { title: t("Deduplication"), desc: t("Group records that describe the same item.") },
  summarize: { title: t("Summarization"), desc: t("Concise factual summary of the data.") },
  evidence_analysis: {
    title: t("Offline evidence analysis"),
    desc: t("Check whether recorded evidence supports each conclusion."),
  },
  report_review: { title: t("Report review"), desc: t("Clarity, structure and consistency of a report draft.") },
  report_qa: {
    title: t("Report quality assurance"),
    desc: t("Checklist of gaps, unsupported claims and inconsistencies."),
  },
  doc_extract: {
    title: t("Documentation extraction"),
    desc: t("Components, data flows, trust boundaries and controls per document."),
  },
  doc_classify: { title: t("Documentation classification"), desc: t("Document type and security relevance from its outline.") },
  diagram_vision: {
    title: t("Diagram vision analysis"),
    desc: t("A rendered diagram read by a multimodal model (optional)."),
  },
  architecture_review: {
    title: t("Cross-document architecture review"),
    desc: t("STRIDE threats, OWASP ASVS gaps and inconsistencies across documents."),
  },
};

const LOCALITY_LABELS: Record<LLMLocality, string> = {
  local: t("Local"),
  remote: t("Remote"),
  unknown: t("Unknown"),
};

const LOCALITY_CLS: Record<LLMLocality, string> = {
  local: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
  remote: "border-amber-500/50 text-amber-600 dark:text-amber-400",
  unknown: "border-muted-foreground/40 text-muted-foreground",
};

const POLICY_OPTIONS: { value: LLMDefaultPrivacy; label: string; hint: string }[] = [
  {
    value: "unrestricted",
    label: t("Unrestricted (previous behavior)"),
    hint: t(
      "Existing agent bindings, task chains and conversations work as before. Offline jobs still never use a remote profile.",
    ),
  },
  {
    value: "local_only",
    label: t("Local only"),
    hint: t("Task and conversation data goes only to profiles declared local. Unknown counts as not local."),
  },
  {
    value: "remote_allowed",
    label: t("Remote allowed"),
    hint: t("Remote profiles may receive data where a job route also enables remote use."),
  },
];

const OUTCOME_CLS: Record<LLMRouteDecision["outcome"], string> = {
  allowed: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
  fallback: "border-amber-500/50 text-amber-600 dark:text-amber-400",
  denied: "border-destructive/50 text-destructive",
};

function LocalityBadge({ locality }: { locality: LLMLocality }) {
  return (
    <Badge variant="outline" className={LOCALITY_CLS[locality]}>
      {LOCALITY_LABELS[locality]}
    </Badge>
  );
}

function Section({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-3 rounded-lg border p-3">
      <div className="grid gap-0.5">
        <Label className="text-sm">{title}</Label>
        <p className="text-muted-foreground text-xs">{desc}</p>
      </div>
      {children}
    </div>
  );
}

export function RoutingPanel() {
  const [data, setData] = React.useState<LLMRouting | null>(null);
  const [settings, setSettings] = React.useState<LLMRoutingSettings | null>(null);
  const [jobs, setJobs] = React.useState<LLMJobRoute[]>([]);
  const [decisions, setDecisions] = React.useState<LLMRouteDecision[]>([]);
  const [usage, setUsage] = React.useState<LLMRouteUsageRow[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [localityBusy, setLocalityBusy] = React.useState<number | null>(null);

  const load = React.useCallback(async () => {
    try {
      const [routing, list, use] = await Promise.all([
        api.llmRouting(),
        api.llmRouteDecisions(20),
        api.llmRouteUsage(7),
      ]);
      setData(routing);
      setSettings(routing.settings);
      setJobs(routing.jobs);
      setDecisions(list);
      setUsage(use.rows);
    } catch (e) {
      toast.error(t("Failed to load model routing: {error}", { error: (e as Error).message }));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function setLocality(p: LLMRouteProfile, locality: LLMLocality) {
    setLocalityBusy(p.id);
    try {
      await api.setLLMProfileLocality(p.id, locality);
      toast.success(t("{name} is now {locality}", { name: p.name, locality: LOCALITY_LABELS[locality] }));
      await load();
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setLocalityBusy(null);
    }
  }

  async function save() {
    if (!settings || saving) return;
    setSaving(true);
    try {
      const saved = await api.saveLLMRouting({ settings, jobs });
      setData(saved);
      setSettings(saved.settings);
      setJobs(saved.jobs);
      toast.success(t("Model routing saved"));
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  if (!data || !settings) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-dashed p-10 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> {t("Loading model routing…")}
      </div>
    );
  }

  const byID = new Map(data.profiles.map((p) => [p.id, p]));
  const global = data.global_profile_id != null ? byID.get(data.global_profile_id) : undefined;
  const policyHint = POLICY_OPTIONS.find((o) => o.value === settings.default_policy)?.hint;
  const setJob = (kind: LLMJobKind, patch: Partial<LLMJobRoute>) =>
    setJobs((prev) => prev.map((j) => (j.job_kind === kind ? { ...j, ...patch } : j)));

  return (
    <div className="grid gap-4">
      <div className="rounded-lg border bg-muted/30 p-3 text-muted-foreground text-xs leading-relaxed">
        {t(
          "Offline jobs are single model calls without tools. A job uses a remote profile only when the privacy policy is Remote allowed and remote use is enabled for that job; otherwise it runs on the global profile when that one is declared local, or it is refused. Every decision is recorded below and in the usage ledger.",
        )}
      </div>

      <Section
        title={t("Profile locality")}
        desc={t(
          "Declared by the administrator, never inferred from an address. A new profile is Unknown, which is never treated as local.",
        )}
      >
        <div className="grid gap-2">
          {data.profiles.map((p) => (
            <div key={p.id} className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2">
              <span className="font-medium text-sm">{p.name}</span>
              <span className="text-muted-foreground text-xs">
                {p.format} · {p.model}
              </span>
              {p.id === data.global_profile_id && <Badge variant="secondary">{t("Active")}</Badge>}
              {!p.usable && <Badge variant="outline">{t("Not usable")}</Badge>}
              <div className="ml-auto flex items-center gap-2">
                <LocalityBadge locality={p.locality} />
                <Select
                  value={p.locality}
                  onValueChange={(v) => void setLocality(p, v as LLMLocality)}
                  disabled={localityBusy === p.id}
                >
                  <SelectTrigger className="h-8 w-32" aria-label={t("Locality of {name}", { name: p.name })}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(Object.keys(LOCALITY_LABELS) as LLMLocality[]).map((l) => (
                      <SelectItem key={l} value={l}>
                        {LOCALITY_LABELS[l]}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          ))}
          {data.profiles.length === 0 && <p className="text-muted-foreground text-sm">{t("No profiles yet")}</p>}
        </div>
      </Section>

      {(data.side_models ?? []).length > 0 && (
        <Section
          title={t("Models outside the task chain")}
          desc={t(
            "These models also see task data. The intercept judge is a security control: a privacy policy never reroutes or disables it. Triage is advisory and is turned off for local_only tasks when its profile is not local.",
          )}
        >
          <div className="grid gap-2">
            {(data.side_models ?? []).map((m) => {
              const prof = data.profiles.find((p) => p.id === m.profile_id);
              const leaks = m.enabled && m.locality !== "local" && m.local_only_effect === "unchanged";
              return (
                <div
                  key={m.role}
                  className={cn(
                    "flex flex-wrap items-center gap-2 rounded-md border px-3 py-2",
                    leaks && "border-amber-500/50 bg-amber-500/5",
                  )}
                >
                  <span className="font-medium text-sm">
                    {m.role === "judge" ? t("Intercept judge") : t("Finding triage")}
                  </span>
                  <span className="text-muted-foreground text-xs">
                    {prof ? prof.name : t("Config #{id}", { id: m.profile_id })}
                    {!m.enabled && ` · ${t("Off")}`}
                  </span>
                  <div className="ml-auto">
                    <LocalityBadge locality={m.locality} />
                  </div>
                  {leaks && (
                    <p className="w-full text-amber-700 text-xs dark:text-amber-400">
                      {t(
                        "Tool-call arguments of local_only tasks still reach this profile. To keep them local, choose a local judge profile under Intercept.",
                      )}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </Section>
      )}

      <Section
        title={t("Default privacy policy")}
        desc={t("Applies to every task and conversation that does not set its own policy.")}
      >
        <div className="flex flex-wrap items-center gap-3">
          <Select
            value={settings.default_policy}
            onValueChange={(v) => setSettings({ ...settings, default_policy: v as LLMDefaultPrivacy })}
          >
            <SelectTrigger className="w-64" aria-label={t("Default privacy policy")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {POLICY_OPTIONS.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {policyHint && <p className="max-w-xl text-muted-foreground text-xs">{policyHint}</p>}
        </div>
      </Section>

      <Section
        title={t("Job routes")}
        desc={t("Which profile each offline job uses. Global profile follows the active profile ({name}).", {
          name: global ? global.name : t("none"),
        })}
      >
        <div className="grid gap-2">
          {jobs.map((j) => {
            const chosen = j.profile_id != null ? byID.get(j.profile_id) : global;
            const remoteNeeded = chosen != null && chosen.locality !== "local";
            return (
              <div key={j.job_kind} className="grid gap-2 rounded-md border px-3 py-2 md:grid-cols-[1fr_auto_auto]">
                <div className="grid gap-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-sm">{JOB_LABELS[j.job_kind].title}</span>
                    {j.review && <Badge variant="outline">{t("Review")}</Badge>}
                  </div>
                  <span className="text-muted-foreground text-xs">{JOB_LABELS[j.job_kind].desc}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Select
                    value={j.profile_id != null ? String(j.profile_id) : GLOBAL}
                    onValueChange={(v) => setJob(j.job_kind, { profile_id: v === GLOBAL ? null : Number(v) })}
                  >
                    <SelectTrigger
                      className="h-8 w-56"
                      aria-label={t("Profile for {job}", { job: JOB_LABELS[j.job_kind].title })}
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={GLOBAL}>{t("Global profile")}</SelectItem>
                      {data.profiles.map((p) => (
                        <SelectItem key={p.id} value={String(p.id)}>
                          {p.name} · {LOCALITY_LABELS[p.locality]}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {chosen && <LocalityBadge locality={chosen.locality} />}
                </div>
                <div className="flex items-center gap-2">
                  <Switch
                    id={`remote-${j.job_kind}`}
                    checked={j.allow_remote}
                    onCheckedChange={(on) => setJob(j.job_kind, { allow_remote: on })}
                  />
                  <Label
                    htmlFor={`remote-${j.job_kind}`}
                    className={cn("text-xs", !remoteNeeded && "text-muted-foreground")}
                  >
                    {t("Allow remote")}
                  </Label>
                </div>
              </div>
            );
          })}
        </div>
      </Section>

      <div className="grid gap-4 md:grid-cols-2">
        <Section
          title={t("Claude soft quota threshold")}
          desc={t(
            "Optional early stop for offline jobs on a Claude subscription. The bridge's hard stop at {hard}% is unchanged.",
            { hard: Math.round(data.hard_stop * 100) },
          )}
        >
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <Switch
                id="soft-quota"
                checked={settings.soft_quota.enabled}
                onCheckedChange={(on) =>
                  setSettings({ ...settings, soft_quota: { ...settings.soft_quota, enabled: on } })
                }
              />
              <Label htmlFor="soft-quota" className="text-sm">
                {t("Enabled")}
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <Label htmlFor="soft-quota-pct" className="text-muted-foreground text-xs">
                {t("Threshold %")}
              </Label>
              <Input
                id="soft-quota-pct"
                type="number"
                min={50}
                max={Math.round(data.hard_stop * 100) - 1}
                className="h-8 w-20"
                value={Math.round(settings.soft_quota.threshold * 100)}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    soft_quota: { ...settings.soft_quota, threshold: Number(e.target.value) / 100 },
                  })
                }
              />
            </div>
            <Select
              value={settings.soft_quota.action}
              onValueChange={(v) =>
                setSettings({ ...settings, soft_quota: { ...settings.soft_quota, action: v as "local" | "deny" } })
              }
            >
              <SelectTrigger className="h-8 w-56" aria-label={t("Action above the threshold")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="local">{t("Run on the local global profile")}</SelectItem>
                <SelectItem value="deny">{t("Refuse the job")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </Section>

        <Section
          title={t("Remote review concurrency")}
          desc={t(
            "Most analysis and report review jobs running at once on a remote profile. Further jobs are refused until one ends.",
          )}
        >
          <div className="flex items-center gap-3">
            <Input
              id="remote-max"
              type="number"
              min={1}
              max={16}
              className="h-8 w-20"
              aria-label={t("Remote review concurrency")}
              value={settings.remote_review_max_concurrency}
              onChange={(e) => setSettings({ ...settings, remote_review_max_concurrency: Number(e.target.value) })}
            />
            <span className="text-muted-foreground text-xs">
              {t("{count} running now", { count: data.remote_busy })}
            </span>
          </div>
        </Section>
      </div>

      <div className="flex gap-2">
        <Button onClick={save} disabled={saving}>
          {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
          {t("Save")}
        </Button>
        <Button variant="outline" onClick={() => void load()} disabled={saving}>
          <RefreshCwIcon /> {t("Reload")}
        </Button>
      </div>

      <Section title={t("Usage by route, last 7 days")} desc={t("Tokens of calls carrying a routing tag.")}>
        {usage.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No routed calls yet")}</p>
        ) : (
          <div className="grid gap-1 text-xs">
            {usage.map((u) => (
              <div key={`${u.job_kind}-${u.source}-${u.locality}`} className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{u.job_kind || t("agent call")}</span>
                <span className="text-muted-foreground">{u.source}</span>
                {u.locality && <LocalityBadge locality={u.locality as LLMLocality} />}
                <span className="ml-auto tabular-nums">
                  {t("{calls} calls · {input} in · {output} out", {
                    calls: u.calls,
                    input: u.input_tokens,
                    output: u.output_tokens,
                  })}
                </span>
              </div>
            ))}
          </div>
        )}
      </Section>

      <Section title={t("Recent routing decisions")} desc={t("Every offline job decision, including refused ones.")}>
        {decisions.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No decisions yet")}</p>
        ) : (
          <div className="grid gap-1 text-xs">
            {decisions.map((d) => (
              <div key={d.id} className="flex flex-wrap items-center gap-2 border-b py-1 last:border-b-0">
                <span className="text-muted-foreground tabular-nums">{new Date(d.ts).toLocaleString()}</span>
                <span className="font-medium">{JOB_LABELS[d.job_kind]?.title ?? d.job_kind}</span>
                <Badge variant="outline" className={OUTCOME_CLS[d.outcome]}>
                  {d.outcome}
                </Badge>
                {d.profile_name && <span>→ {d.profile_name}</span>}
                {d.reason && <span className="text-muted-foreground">{d.reason}</span>}
                {d.task_id && <span className="text-muted-foreground">{t("task {id}", { id: d.task_id })}</span>}
              </div>
            ))}
          </div>
        )}
      </Section>
    </div>
  );
}
