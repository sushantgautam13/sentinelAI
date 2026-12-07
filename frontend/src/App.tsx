import { useState } from "react";
import { useSystemData } from "./hooks/useSystemData";
import { DashboardLayout } from "./layouts/DashboardLayout";
import { AccessControlPage } from "./pages/AccessControlPage";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import { BenchmarkPage } from "./pages/BenchmarkPage";
import { DataProtectionPage } from "./pages/DataProtectionPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlaygroundPage } from "./pages/PlaygroundPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SecurityEnginePage } from "./pages/SecurityEnginePage";
import { SettingsPage } from "./pages/SettingsPage";
import { ThreatMonitoringPage } from "./pages/ThreatMonitoringPage";
import type { NavSectionId } from "./types/system";

export function App() {
  const [activeSection, setActiveSection] = useState<NavSectionId>("overview");
  const { health, status, config, loading, error, refresh } = useSystemData();

  const renderContent = () => {
    switch (activeSection) {
      case "overview":
        return (
          <OverviewPage
            health={health}
            status={status}
            loading={loading}
            error={error}
            onRetry={() => void refresh()}
          />
        );
      case "playground":
        return <PlaygroundPage />;
      case "security-engine":
        return <SecurityEnginePage />;
      case "threat-monitoring":
        return <ThreatMonitoringPage />;
      case "data-protection":
        return <DataProtectionPage />;
      case "access-control":
        return <AccessControlPage />;
      case "benchmark":
        return <BenchmarkPage />;
      case "analytics":
        return <AnalyticsPage />;
      case "reports":
        return <ReportsPage />;
      case "settings":
        return (
          <SettingsPage
            config={config}
            loading={loading}
            error={error}
            onRetry={() => void refresh()}
          />
        );
    }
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
