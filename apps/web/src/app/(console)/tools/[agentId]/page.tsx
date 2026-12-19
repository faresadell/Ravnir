"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Async, Card, PageHeader } from "@/components/ui";
import { useApi } from "@/lib/api";
import type { EngineAgent } from "@/lib/types";

export default function AgentReference() {
  const { agentId } = useParams<{ agentId: string }>();
  const agents = useApi<EngineAgent[]>("/engine/agents");
  return <Async q={agents}>{items => {
    const a = items.find(item => item.id === agentId);
    if (!a) return <Link href="/tools">Unknown specialist. Return to tools</Link>;
    return <div className="stack">
      <Link href="/tools">← All specialists</Link>
      <PageHeader eyebrow={a.id} title={a.name} sub={a.description} />
      <p>Version {a.version} · {a.status} · {a.max_concurrency} concurrent tasks · {a.ai_assisted ? "AI hypotheses only" : "Deterministic"}</p>
      <Card title="Capabilities">
        {a.capabilities.map((c,i) => <details key={i}>
          <summary>{c.name} · {c.description}</summary>
          <pre style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere"}}>{JSON.stringify(c,null,2)}</pre>
        </details>)}
      </Card>
      <Card title="Granted permissions" hint="Each task may use only the subset granted to it.">
        {a.permissions.map(p => <div key={p}><code>{p}</code></div>)}
      </Card>
    </div>;
  }}</Async>;
}
