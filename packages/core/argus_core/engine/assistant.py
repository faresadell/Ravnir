"""Bounded case retrieval. Evidence text stays in the authenticated case view."""
import json

from .director import GOALS

WINDOW = 10
LIMIT = 30
VIEWS = ("all", "findings", "timeline", "hypotheses", "observations", "correlations")
FIELDS = (("findings", "item_id", "title", "detail"),
          ("correlations", "correlation_id", "title", "explanation"),
          ("hypotheses", "item_id", "title", "detail"),
          ("timeline", "event_id", "description", "normalized_utc"),
          ("timeline_unplaced", "event_id", "description", "source_timestamp"),
          ("observations", "item_id", "title", "detail"))


def retrieve(requests, view, query):
    needle = query.strip().casefold()
    hits = []
    count = 0
    runs = 0
    for req in requests[:WINDOW]:
        result = req.get("result")
        if not result or req["status"] not in ("completed", "partial", "failed"):
            continue
        runs += 1
        for group, key, heading, body in FIELDS:
            if view not in ("all", group.removesuffix("_unplaced")):
                continue
            for record in result.get(group, []):
                ref = record.get(key)
                if not ref:
                    continue
                title = str(record.get(heading) or "")
                detail = str(record.get(body) or "")
                if needle and not any(needle in field.casefold() for field in (ref, title, detail)):
                    continue
                count += 1
                if len(hits) < LIMIT:
                    hits.append(dict(request_id=req["id"], record_id=ref, group=group,
                                     title=title[:240], detail=detail[:500], severity=record.get("severity"),
                                     agent=(record.get("source") or {}).get("agent")))
    return dict(matches=count, runs=runs, older_requests=len(requests) > WINDOW, hits=hits)


def suggest(hits, provider, agent_ids):
    # Project onto trusted categorical values only. Never serialize a result or the search phrase.
    rows = []
    for hit in hits:
        level = hit["severity"]
        rows.append(dict(group=hit["group"], severity=level if level in ("critical", "high", "medium", "low") else "other",
                         specialist=hit["agent"] if hit["agent"] in agent_ids else "unknown"))
    messages = [{"role": "system", "content": "Choose one follow-up investigation goal and one supporting zero-based row index. "
                 'Reply only with JSON {"goal":"goal_id","index":0}. Allowed goals: ' + ", ".join(GOALS)},
                {"role": "user", "content": json.dumps(rows)}]
    try:
        result = json.loads(provider.complete(messages, max_tokens=64, temperature=0))
        if not isinstance(result, dict) or set(result) != {"goal", "index"}:
            return None
        i, goal = result["index"], result["goal"]
        if type(i) is not int or not 0 <= i < len(hits) or goal not in GOALS:
            return None
        return dict(goal=goal, title=GOALS[goal][0], request_id=hits[i]["request_id"], record_id=hits[i]["record_id"])
    except (ValueError, TypeError, KeyError, IndexError, OSError, RecursionError):
        return None
