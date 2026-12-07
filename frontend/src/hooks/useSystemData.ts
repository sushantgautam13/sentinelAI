import { useCallback, useEffect, useState } from "react";
import { sentinelApi } from "../services/api";
import type {
  HealthResponse,
  SystemConfigResponse,
  SystemStatusResponse,
} from "../types/system";

interface SystemDataState {
  health: HealthResponse | null;
  status: SystemStatusResponse | null;
  config: SystemConfigResponse | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
}

export function useSystemData(): SystemDataState {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [config, setConfig] = useState<SystemConfigResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [healthRes, statusRes, configRes] = await Promise.all([
        sentinelApi.getHealth(),
        sentinelApi.getSystemStatus(),
        sentinelApi.getSystemConfig(),
      ]);
      setHealth(healthRes);
      setStatus(statusRes);
      setConfig(configRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load system telemetry");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { health, status, config, loading, error, refresh };
}
