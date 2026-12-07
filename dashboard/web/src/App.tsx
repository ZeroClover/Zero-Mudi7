import { useCallback, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { apiFetch } from "@/lib/api";
import { useEventStream } from "@/lib/sse";
import { AutomationLayout } from "@/components/AutomationLayout";
import { Layout } from "@/components/Layout";
import { LoginScreen } from "@/components/LoginScreen";
import { AutomationAuditPage } from "@/pages/AutomationAuditPage";
import { AutomationMonitorsPage } from "@/pages/AutomationMonitorsPage";
import { AutomationOverviewPage } from "@/pages/AutomationOverviewPage";
import { AutomationWebhooksPage } from "@/pages/AutomationWebhooksPage";
import { CellularPage, type CellularSnapshot } from "@/pages/CellularPage";
import { CredentialsPage } from "@/pages/CredentialsPage";
import type { RouterPoolStatus } from "@/pages/RouterSettingsPage";
import { RulesPage } from "@/pages/RulesPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { SmsPage } from "@/pages/SmsPage";

export default function App() {
  const [authLoading, setAuthLoading] = useState(true);
  const [authDisabled, setAuthDisabled] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [resetEnvActive, setResetEnvActive] = useState(false);

  const [poolStatus, setPoolStatus] = useState<RouterPoolStatus | null>(null);
  const [cellularSnap, setCellularSnap] = useState<CellularSnapshot | null>(null);
  const [smsNonce, setSmsNonce] = useState(0);
  const [rulesNonce, setRulesNonce] = useState(0);
  const [monitorsNonce, setMonitorsNonce] = useState(0);
  const [monitorsCrudNonce, setMonitorsCrudNonce] = useState(0);

  const checkAuth = useCallback(async () => {
    try {
      const st = await apiFetch<{
        auth_disabled: boolean;
        authenticated: boolean;
        reset_env_active?: boolean;
      }>("/api/auth/status");
      setAuthDisabled(st.auth_disabled);
      setAuthenticated(st.authenticated);
      setResetEnvActive(Boolean(st.reset_env_active));
    } finally {
      setAuthLoading(false);
    }
  }, []);

  const loadInitialState = useCallback(async () => {
    try {
      const [rSt, cSnap] = await Promise.all([
        apiFetch<RouterPoolStatus>("/api/router/status"),
        apiFetch<CellularSnapshot>("/api/cellular/snapshot"),
      ]);
      setPoolStatus(rSt);
      setCellularSnap(cSnap);
    } catch {
      // Ignore if session expired
    }
  }, []);

  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

  useEffect(() => {
    if (authenticated || authDisabled) {
      loadInitialState();
    }
  }, [authenticated, authDisabled, loadInitialState]);

  const sseStatus = useEventStream(authenticated || authDisabled, (eventType, data) => {
    switch (eventType) {
      case "router.status":
        setPoolStatus(data as RouterPoolStatus);
        break;
      case "cellular.updated":
        setCellularSnap(data as CellularSnapshot);
        break;
      case "cellular.switch":
        loadInitialState();
        break;
      case "sms.updated":
        setSmsNonce((n) => n + 1);
        break;
      case "automation.executed":
        setRulesNonce((n) => n + 1);
        break;
      case "monitor.updated": {
        setMonitorsNonce((n) => n + 1);
        const action = (data as { action?: string } | null)?.action;
        if (
          action === "created" ||
          action === "updated" ||
          action === "deleted" ||
          action === "reloaded"
        ) {
          setMonitorsCrudNonce((n) => n + 1);
        }
        break;
      }
    }
  });

  if (authLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[var(--page-bg)] text-sm text-slate-500 dark:text-slate-400">
        Loading Mudi 7 Dashboard...
      </div>
    );
  }

  if (!authDisabled && !authenticated) {
    return (
      <LoginScreen
        onLoggedIn={() => {
          setAuthenticated(true);
          loadInitialState();
        }}
      />
    );
  }

  return (
    <Layout
      sseStatus={sseStatus}
      routerConnected={!!poolStatus?.connected}
      activePathName={poolStatus?.active_credential_name}
      isFallbackPath={poolStatus?.is_fallback_path}
      authDisabled={authDisabled}
      onLoggedOut={() => setAuthenticated(false)}
    >
      <Routes>
        <Route
          path="/"
          element={
            <CellularPage
              snapshot={cellularSnap}
              poolStatus={poolStatus}
              onRefresh={loadInitialState}
            />
          }
        />
        <Route
          path="/sms"
          element={<SmsPage cellularSnapshot={cellularSnap} refreshNonce={smsNonce} />}
        />
        <Route path="/automation" element={<AutomationLayout />}>
          <Route index element={<AutomationOverviewPage refreshNonce={rulesNonce + monitorsNonce} />} />
          <Route
            path="rules"
            element={
              <RulesPage
                cellularSnapshot={cellularSnap}
                refreshNonce={rulesNonce}
                monitorsRefreshNonce={monitorsCrudNonce}
              />
            }
          />
          <Route
            path="monitors"
            element={<AutomationMonitorsPage cellularSnapshot={cellularSnap} refreshNonce={monitorsNonce} />}
          />
          <Route path="webhooks" element={<AutomationWebhooksPage />} />
          <Route path="audit" element={<AutomationAuditPage refreshNonce={rulesNonce} />} />
        </Route>
        <Route path="/credentials" element={<CredentialsPage />} />
        <Route
          path="/settings"
          element={
            <SettingsPage
              poolStatus={poolStatus}
              onRefreshStatus={loadInitialState}
              authDisabled={authDisabled}
              resetEnvActive={resetEnvActive}
            />
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}
