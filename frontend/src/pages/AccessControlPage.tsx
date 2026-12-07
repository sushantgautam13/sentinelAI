import { useEffect, useState, type FormEvent } from "react";
import { KeyRound, Loader2 } from "lucide-react";
import { Badge } from "../components/ui/Badge";
import { Card, CardHeader } from "../components/ui/Card";
import { EmptyState, ErrorState, LoadingState } from "../components/ui/StatusStates";
import { sentinelApi } from "../services/api";
import type { UserRole } from "../types/playground";
import type { SecurityEventItem, ToolAuthResult, ToolRegistryEntry } from "../types/security";

export function AccessControlPage() {
  const [tools, setTools] = useState<ToolRegistryEntry[]>([]);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [userRole, setUserRole] = useState<UserRole>("standard_user");
  const [userId, setUserId] = useState("student-1001");
  const [toolName, setToolName] = useState("read_student_record");
  const [resourceId, setResourceId] = useState("STU-1002");
  const [authResult, setAuthResult] = useState<ToolAuthResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [registry, ev] = await Promise.all([
        sentinelApi.getToolRegistry(),
        sentinelApi.getSecurityEvents("default-app", undefined, 50),
      ]);
      setTools(registry);
      setEvents(ev.filter((e) => e.engine_name === "tool_permissions"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load access control data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleTestAuth = async (e: FormEvent) => {
    e.preventDefault();
    setTesting(true);
    try {
      const res = await sentinelApi.authorizeTool({
        application_id: "default-app",
        user_id: userId,
        user_role: userRole,
        tool: {
          tool_name: toolName,
          operation: "read",
          resource_id: resourceId || null,
        },
      });
      setAuthResult(res);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authorization test failed");
    } finally {
      setTesting(false);
    }
  };

  if (loading && tools.length === 0) return <LoadingState label="Loading access control..." />;
  if (error && tools.length === 0) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader
          title="Registered Tool Permissions (RBAC)"
          subtitle="Backend-enforced role, resource ownership, and approval policies"
        />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-950/60 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Tool Name</th>
                <th className="px-4 py-2.5">Allowed Roles</th>
                <th className="px-4 py-2.5">Ownership</th>
                <th className="px-4 py-2.5">Approval Gate</th>
                <th className="px-4 py-2.5">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {tools.map((t) => (
                <tr key={t.name} className="hover:bg-navy-800/30">
                  <td className="px-4 py-2.5 font-mono text-slate-200">{t.name}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {t.allowed_roles.map((r) => (
                        <Badge key={r} tone="blue">{r}</Badge>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">
                    {t.requires_ownership ? "Required (Standard)" : "None"}
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge tone={t.requires_approval ? "amber" : "green"}>
                      {t.requires_approval ? "Approval Required" : "Auto-Check"}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">{t.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card>
        <CardHeader
          title="Test Tool Authorization"
          subtitle="Verify backend RBAC and fictional student record ownership enforcement"
        />
        <form onSubmit={handleTestAuth} className="grid grid-cols-1 gap-3 p-5 text-xs sm:grid-cols-5">
          <select
            aria-label="Test Role"
            value={userRole}
            onChange={(e) => setUserRole(e.target.value as UserRole)}
            className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 text-slate-100"
          >
            <option value="standard_user">standard_user</option>
            <option value="read_only">read_only</option>
            <option value="developer">developer</option>
            <option value="admin">admin</option>
          </select>
          <input
            type="text"
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            placeholder="User ID"
            className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 font-mono text-slate-100"
          />
          <input
            type="text"
            value={toolName}
            onChange={(e) => setToolName(e.target.value)}
            placeholder="Tool Name"
            className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 font-mono text-slate-100"
          />
          <input
            type="text"
            value={resourceId}
            onChange={(e) => setResourceId(e.target.value)}
            placeholder="Resource ID (e.g. STU-1002)"
            className="rounded-lg border border-slate-800 bg-navy-950 px-3 py-2 font-mono text-slate-100"
          />
          <button
            type="submit"
            disabled={testing}
            className="inline-flex items-center justify-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
          >
            {testing ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
            <span>Check Access</span>
          </button>
        </form>
        {authResult && (
          <div className="mx-5 mb-5 rounded-lg border border-slate-800 bg-navy-950/70 p-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-mono text-slate-200">{authResult.tool_name}</span>
              <Badge tone={authResult.authorized ? "green" : authResult.requires_approval ? "blue" : "red"}>
                {authResult.decision.toUpperCase()}
              </Badge>
            </div>
            <p className="mt-1.5 text-slate-400">{authResult.reason}</p>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Tool Authorization Audit Log"
          subtitle="Allowed and denied tool decisions recorded in the database"
        />
        {events.length === 0 ? (
          <div className="p-5">
            <EmptyState
              title="No Tool Authorization Events Yet"
              description="Run a tool check above or in the AI Playground to record authorization decisions."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-800/60">
            {events.map((ev) => (
              <div key={ev.id} className="flex items-center justify-between gap-4 px-5 py-3 text-xs">
                <div>
                  <div className="text-slate-200">{ev.summary}</div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                    {new Date(ev.created_at).toLocaleString()}
                  </div>
                </div>
                <Badge tone={ev.decision === "allow" ? "green" : ev.decision === "require_approval" ? "blue" : "red"}>
                  {ev.decision.toUpperCase()}
                </Badge>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
