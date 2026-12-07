import { useState } from "react";
import { useSystemData } from "./hooks/useSystemData";
import { DashboardLayout } from "./layouts/DashboardLayout";
import { BenchmarkPage } from "./pages/BenchmarkPage";
import { ModulePlaceholderPage } from "./pages/ModulePlaceholderPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlaygroundPage } from "./pages/PlaygroundPage";
import { SettingsPage } from "./pages/SettingsPage";
import type { NavSectionId } from "./types/system";

const PLACEHOLDER_META: Record<
  Exclude<NavSectionId, "overview" | "settings">,
  { title: string; description: string; targetPhase: string }
> = {
  playground: {
    title: "AI Playground",
    description: "Interactive security gateway testing for prompts, context, and tool calls",
    targetPhase: "Phase 3",
  },
  "security-engine": {
    title: "Security Engine",
    description: "Inspect and configure Input, Context, DLP, Tool, and Output engines",
    targetPhase: "Phase 2",
  },
  "threat-monitoring": {
    title: "Threat Monitoring",
    description: "Real-time security event stream, risk scores, and blocked requests",
    targetPhase: "Phase 3",
  },
  "data-protection": {
    title: "Data Protection (DLP)",
    description: "PII, secret detection, and masking/blocking policy management",
    targetPhase: "Phase 2",
  },
  "access-control": {
    title: "Access Control",
    description: "Role-based tool permissions, resource ownership, and approval gates",
    targetPhase: "Phase 2",
  },
  benchmark: {
    title: "Red-Team Benchmark (SentinelBench)",
    description: "Automated 200-case baseline vs. protected security evaluation",
    targetPhase: "Phase 4",
  },
  analytics: {
    title: "Security Analytics",
    description: "Attack blocking rates, false-positive metrics, and latency overhead",
    targetPhase: "Phase 5",
  },
  reports: {
    title: "Compliance & Benchmark Reports",
    description: "Exportable experimental security reports and audit summaries",
    targetPhase: "Phase 5",
  },
};

export function App() {
  const [activeSection, setActiveSection] = useState<NavSectionId>("overview");
  const { health, status, config, loading, error, refresh } = useSystemData();

  const renderContent = () => {
    if (activeSection === "overview") {
      return (
        <OverviewPage
          health={health}
          status={status}
          loading={loading}
          error={error}
          onRetry={() => void refresh()}
        />
      );
    }

    if (activeSection === "playground") {
      return <PlaygroundPage />;
    }

    if (activeSection === "benchmark") {
      return <BenchmarkPage />;
    }

    if (activeSection === "settings") {
      return (
        <SettingsPage
          config={config}
          loading={loading}
          error={error}
          onRetry={() => void refresh()}
        />
      );
    }

    const meta = PLACEHOLDER_META[activeSection];
    return (
      <ModulePlaceholderPage
        title={meta.title}
        description={meta.description}
        targetPhase={meta.targetPhase}
      />
    );
  };

  return (
    <DashboardLayout
      activeSection={activeSection}
      onSelectSection={setActiveSection}
      health={health}
      loading={loading}
      onRefresh={() => void refresh()}
    >
      {renderContent()}
    </DashboardLayout>
  );
}

export default App;
