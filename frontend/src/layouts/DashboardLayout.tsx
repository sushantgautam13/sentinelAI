import { useState, type ReactNode } from "react";
import {
  Activity,
  BarChart3,
  Cpu,
  Database,
  FileText,
  KeyRound,
  LayoutDashboard,
  Menu,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  Swords,
  Terminal,
  X,
} from "lucide-react";
import type { HealthResponse, NavSectionId } from "../types/system";
import { Badge } from "../components/ui/Badge";

export interface NavItem {
  id: NavSectionId;
  label: string;
  icon: typeof LayoutDashboard;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "playground", label: "AI Playground", icon: Terminal },
  { id: "security-engine", label: "Security Engine", icon: Cpu },
  { id: "threat-monitoring", label: "Threat Monitoring", icon: ShieldAlert },
  { id: "data-protection", label: "Data Protection", icon: Database },
  { id: "access-control", label: "Access Control", icon: KeyRound },
  { id: "benchmark", label: "Red-Team Benchmark", icon: Swords },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "settings", label: "Settings", icon: Settings },
];

interface DashboardLayoutProps {
  activeSection: NavSectionId;
  onSelectSection: (id: NavSectionId) => void;
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
  children: ReactNode;
}

export function DashboardLayout({
  activeSection,
  onSelectSection,
  health,
  loading,
  onRefresh,
  children,
}: DashboardLayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const activeLabel =
    NAV_ITEMS.find((item) => item.id === activeSection)?.label ?? "Overview";

  const statusTone =
    health?.status === "healthy" ? "green" : health ? "amber" : "red";

  const statusLabel =
    health?.status === "healthy"
      ? "Gateway Online"
      : health
      ? "Gateway Degraded"
      : "Backend Unreachable";

  const sidebarContent = (
    <div className="flex h-full flex-col border-r border-slate-800/80 bg-navy-900">
      <div className="flex h-16 items-center gap-3 border-b border-slate-800/80 px-5">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
          <Shield className="h-5 w-5" />
        </div>
        <div>
          <div className="text-sm font-bold tracking-tight text-slate-100">
            SentinelAI
          </div>
          <div className="text-[11px] font-medium text-slate-400">
            LLM Security Platform
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Primary Navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelectSection(item.id);
                setMobileOpen(false);
              }}
              className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-xs font-medium transition ${
                isActive
                  ? "border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border border-transparent text-slate-400 hover:bg-navy-800/80 hover:text-slate-200"
              }`}
            >
              <Icon className={`h-4 w-4 shrink-0 ${isActive ? "text-emerald-400" : "text-slate-500"}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="border-t border-slate-800/80 px-4 py-3 text-[11px] text-slate-500">
        <div className="flex items-center justify-between">
          <span>Platform</span>
          <span className="font-mono text-slate-400">
            v{health?.version ?? "0.1.0"}
          </span>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-navy-950 text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 lg:block">{sidebarContent}</aside>

      {/* Mobile Sidebar Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
          />
          <div className="relative z-10 w-64 max-w-[80vw]">
            <button
              type="button"
              aria-label="Close navigation"
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-4 rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            >
              <X className="h-4 w-4" />
            </button>
            {sidebarContent}
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-800/80 bg-navy-900/90 px-4 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-slate-800 p-2 text-slate-400 hover:bg-navy-800 hover:text-slate-200 lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div>
              <h1 className="text-sm font-semibold text-slate-100 sm:text-base">
                {activeLabel}
              </h1>
              <p className="hidden text-xs text-slate-400 sm:block">
                Secure Every AI Interaction. Prove Every Defence.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <Badge tone={statusTone}>
              <Activity className="h-3 w-3" />
              <span>{statusLabel}</span>
            </Badge>
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-navy-800 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-700 hover:text-white disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
