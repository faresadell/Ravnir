"use client";
import Link from "next/link";
import { useState } from "react";
import { Search, Sparkles } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Card, Notice, errText } from "@/components/ui";
import { api } from "@/lib/api";

type Ref = { request_id: string; record_id: string };
type Answer = {
  hits: (Ref & {
    group: string;
    title: string;
    detail: string;
    severity?: string;
    agent?: string;
  })[];
  matches: number;
  runs: number;
  older_requests: boolean;
  local_model: string;
  model_status: "off" | "suggested" | "unavailable";
  suggestion: (Ref & { title: string; goal: string }) | null;
};
const views = [
  ["all", "All records"],
  ["findings", "What was found?"],
  ["timeline", "What happened and when?"],
  ["correlations", "What is connected?"],
  ["hypotheses", "What needs verification?"],
  ["observations", "What did tools observe?"],
] as const;

export default function AssistantPage() {
  const { caseId } = useCase();
  return <SearchPanel key={caseId} caseId={caseId} />;
}
function SearchPanel({ caseId }: { caseId: string }) {
  const [query, setQuery] = useState("");
  const [view, setView] = useState("all");
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const base = "/cases/" + caseId + "/investigations";
  async function search(consent_model = "") {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setAnswer(
        await api.post<Answer>("/cases/" + caseId + "/engine/assistant", {
          view,
          query,
          consent_model,
        }),
      );
    } catch (e) {
      setAnswer(null);
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  const recommendation = answer?.suggestion;
  return (
    <div className="stack">
      <Card
        title="Case assistant"
        hint="Search recorded results from the latest 10 requests. Search works without a model."
      >
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void search();
          }}
        >
          <div className="row">
            {views.map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={view === id ? "btn btn-primary" : "btn"}
                aria-pressed={view === id}
                disabled={busy}
                onClick={() => {
                  setView(id);
                  setAnswer(null);
                }}
              >
                {label}
              </button>
            ))}
          </div>
          <label>
            Text or record ID
            <input
              className="input"
              maxLength={160}
              placeholder="Address, account, timestamp or phrase"
              disabled={busy}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setAnswer(null);
              }}
            />
          </label>
          <div className="row">
            <button className="btn btn-primary" disabled={busy}>
              <Search size={16} />
              Search case
            </button>
            {busy && <span role="status">Checking records…</span>}
          </div>
        </form>
        {error && <Notice tone="danger">{error}</Notice>}
      </Card>
      {answer && (
        <>
          <div role="status">
            {answer.matches} matches across {answer.runs} investigations ·
            showing {answer.hits.length} excerpts
            {answer.older_requests ? " · older requests excluded" : ""}
          </div>
          {!answer.hits.length && (
            <Notice tone="info">
              No supporting records in this search. Try another view or check
              investigation coverage.
            </Notice>
          )}
          {answer.local_model && answer.hits.length > 0 && (
            <Card
              title="Optional goal suggestion"
              hint="One request only. Sends record categories, severity levels and specialist IDs to a model on this server. No actions run."
            >
              <button
                className="btn"
                disabled={busy}
                onClick={() => void search(answer.local_model)}
              >
                <Sparkles size={16} />
                Allow once · {answer.local_model}
              </button>
              {answer.model_status === "unavailable" && (
                <Notice tone="warn">
                  No valid model suggestion. The recorded results remain
                  available.
                </Notice>
              )}
              {recommendation && (
                <Notice tone="info">
                  AI hypothesis · Consider {recommendation.title}. Review{" "}
                  <a
                    href={
                      "#hit-" +
                      answer.hits.findIndex(
                        (h) =>
                          h.record_id === recommendation.record_id &&
                          h.request_id === recommendation.request_id,
                      )
                    }
                  >
                    {recommendation.record_id}
                  </a>{" "}
                  before choosing a goal in{" "}
                  <Link href={base}>Investigations</Link>.
                </Notice>
              )}
            </Card>
          )}
          {answer.hits.map((hit, i) => (
            <section
              id={"hit-" + i}
              key={hit.request_id + hit.group + hit.record_id}
            >
              <Card
                title={hit.title}
                hint={[hit.group.replaceAll("_", " "), hit.severity, hit.agent]
                  .filter(Boolean)
                  .join(" · ")}
              >
                <p className="break" dir="auto">
                  {hit.detail}
                </p>
                <div className="row small">
                  <code className="break">{hit.record_id}</code>
                  <Link href={base + "/" + hit.request_id}>
                    Open investigation {hit.request_id.slice(0, 8)} →
                  </Link>
                </div>
              </Card>
            </section>
          ))}
        </>
      )}
    </div>
  );
}
