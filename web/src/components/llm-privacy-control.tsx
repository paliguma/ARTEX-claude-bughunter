"use client";

import * as React from "react";

import { ShieldIcon } from "lucide-react";
import { toast } from "sonner";

import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LLMDefaultPrivacy, LLMScopePrivacy, LLMScopePrivacyState } from "@/lib/types";
import { cn } from "@/lib/utils";

function policyLabel(policy: LLMDefaultPrivacy | LLMScopePrivacy): string {
  switch (policy) {
    case "local_only":
      return t("Local only");
    case "remote_allowed":
      return t("Remote allowed");
    case "unrestricted":
      return t("Unrestricted (previous behavior)");
    default:
      return t("Inherit");
  }
}

// LLMPrivacyControl reads and sets the LLM privacy policy of one task or
// conversation (server/llm_routing.go). The server refuses (409) a policy the
// current model choice would break, e.g. local_only with a remote profile in
// the task's chain; the message is shown as is.
export function LLMPrivacyControl({
  scope,
  id,
  compact,
  disabled,
  onChanged,
}: {
  scope: "task" | "conversation";
  id: string | number;
  compact?: boolean;
  disabled?: boolean;
  onChanged?: (state: LLMScopePrivacyState) => void;
}) {
  const [state, setState] = React.useState<LLMScopePrivacyState | null>(null);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    setState(null);
    const load = scope === "task" ? api.taskLLMPrivacy(String(id)) : api.conversationLLMPrivacy(Number(id));
    load.then((value) => alive && setState(value)).catch(() => alive && setState(null));
    return () => {
      alive = false;
    };
  }, [scope, id]);

  const change = async (next: string) => {
    if (!state || next === state.policy) return;
    setSaving(true);
    try {
      const policy = next as LLMScopePrivacy;
      const saved =
        scope === "task"
          ? await api.setTaskLLMPrivacy(String(id), policy)
          : await api.setConversationLLMPrivacy(Number(id), policy);
      const value = { ...state, ...saved, policy };
      setState(value);
      onChanged?.(value);
      toast.success(t("LLM privacy policy: {policy}", { policy: policyLabel(value.effective) }));
    } catch (error) {
      toast.error(t("Failed to change the LLM privacy policy: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  if (!state) return null;
  const inheritLabel = t("Inherit ({policy})", { policy: policyLabel(state.default ?? state.effective) });
  const triggerId = `llm-privacy-${scope}-${id}`;
  let hint = t(
    "Profiles follow the agent bindings and model chain as before; offline jobs still need a route with remote enabled.",
  );
  if (state.effective === "local_only") {
    hint =
      scope === "task"
        ? t("Only profiles declared local receive this task's data.")
        : t("Only profiles declared local receive this conversation's data.");
  }

  return (
    <div className={cn("flex min-w-0 items-center gap-1.5", !compact && "flex-col items-stretch gap-1")}>
      {compact ? (
        <ShieldIcon className="size-3 shrink-0 text-muted-foreground/50" aria-hidden />
      ) : (
        <label htmlFor={triggerId} className="font-medium text-sm">
          {t("LLM privacy policy")}
        </label>
      )}
      <Select value={state.policy} onValueChange={change} disabled={Boolean(disabled) || saving}>
        <SelectTrigger
          id={triggerId}
          size="sm"
          className={cn(compact ? "h-6 border-none px-1 text-muted-foreground/80 text-xs shadow-none" : "w-full")}
          aria-label={t("LLM privacy policy")}
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectGroup>
            <SelectItem value="inherit">{inheritLabel}</SelectItem>
            <SelectItem value="local_only">{t("Local only")}</SelectItem>
            <SelectItem value="remote_allowed">{t("Remote allowed")}</SelectItem>
          </SelectGroup>
        </SelectContent>
      </Select>
      {!compact && <p className="text-muted-foreground text-xs">{hint}</p>}
    </div>
  );
}
