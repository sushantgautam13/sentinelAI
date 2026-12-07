import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, ShieldAlert } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { SecurityEventItem } from "../types/security";

const DECISION_TONE: Record<string, "green" | "amber" | "red" | "blue" | "neutral"> = {
  allow: "green",
  review: "amber",
  require_approval: "blue",
  block: "red",
};

const SEVERITY_TONE: Record<string, "red" | "amber" | "neutral"> = {
  high: "red",
  medium: "amber",
  low: "neutral",
};

export function ThreatMonitoringPage() {
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [decisionFilter, setDecisionFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await sentinelApi.getSecurityEvents("default-app", decisionFilter, 100);
      setEvents(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load security events");
    } finally {
      setLoading(false);
    }
  }, [decisionFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const categories = useMemo(
    () => Array.from(new Set(events.map((e) => e.threat_category))).sort(),
    [events]
  );

  const filtered = useMemo(() => {
    return events.filter((ev) => {
      if (severityFilter !== "all" && ev.severity !== severityFilter) return false;
      if (categoryFilter !== "all" && ev.threat_category !== categoryFilter) return false;
      return true;
    });
  }, [events, severityFilter, categoryFilter]);

  if (loading && events.length === 0) {
    return <LoadingState label="Loading threat monitoring events..." />;
  }

  if (error && events.length === 0) {
    return <ErrorState message={error} onRetry={() => void loadEvents()} />;
  }

  return (
    <Card>
      <CardHeader
        title="Threat Monitoring & Audit Stream"
        subtitle="Real-time security events recorded by SentinelAI (PII & secrets redacted)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by Decision"
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
              className="rounded-md border border-slate-800 bg-navy-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">All Decisions</option>
              <option value="block">BLOCK</option>
              <option value="review">REVIEW</option>
              <option value="require_approval">REQUIRE APPROVAL</option>
              <option value="allow">ALLOW</option>
            </select>

            <select
              aria-label="Filter by Severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-md border border-slate-800 bg-navy-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">All Severities</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <select
              aria-label="Filter by Category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded-md border border-slate-800 bg-navy-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">All Categories</option>
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => void loadEvents()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-navy-800 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Refresh</span>
            </button>
          </div>
        }
      />

      {filtered.length === 0 ? (
        <div className="p-5">
          <EmptyState
            title="No Matching Security Events"
            description="Adjust filters or run requests in the AI Playground to generate security events."
          />
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-950/60 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Decision</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5">Latency</th>
                <th className="px-4 py-2.5">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.map((ev) => (
                <tr key={ev.id} className="hover:bg-navy-800/30">
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-400">
                    {new Date(ev.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5">
                    <span className="inline-flex items-center gap-1.5 text-slate-200">
                      <ShieldAlert className="h-3.5 w-3.5 text-slate-400" />
                      {ev.threat_category}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge tone={SEVERITY_TONE[ev.severity] ?? "neutral"}>
                      {ev.severity.toUpperCase()}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge tone={DECISION_TONE[ev.decision] ?? "neutral"}>
                      {ev.decision.toUpperCase()}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-200">{ev.risk_score}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-400">{ev.latency_ms} ms</td>
                  <td className="max-w-md truncate px-4 py-2.5 text-slate-400" title={ev.summary}>
                    {ev.summary}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
