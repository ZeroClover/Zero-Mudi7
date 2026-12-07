import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { apiFetch } from "@/lib/api";
import { handleLiveEvent, refreshLiveInitialState, setLiveSseStatus } from "@/lib/liveStore";
import { useEventStream } from "@/lib/sse";
import { Layout } from "@/components/Layout";
import { LoginScreen } from "@/components/LoginScreen";

const AutomationLayout = lazy(() =>
  import("@/components/AutomationLayout").then((m) => ({ default: m.AutomationLayout })),
);
const CellularPage = lazy(() =>
  import("@/pages/CellularPage").then((m) => ({ default: m.CellularPage })),
);
const SmsPage = lazy(() =>
  import("@/pages/SmsPage").then((m) => ({ default: m.SmsPage })),
);
const AutomationOverviewPage = lazy(() =>
  import("@/pages/AutomationOverviewPage").then((m) => ({ default: m.AutomationOverviewPage })),
);
const RulesPage = lazy(() =>
  import("@/pages/RulesPage").then((m) => ({ default: m.RulesPage })),
);
const AutomationMonitorsPage = lazy(() =>
  import("@/pages/AutomationMonitorsPage").then((m) => ({ default: m.AutomationMonitorsPage })),
);
const AutomationWebhooksPage = lazy(() =>
  import("@/pages/AutomationWebhooksPage").then((m) => ({ default: m.AutomationWebhooksPage })),
);
const AutomationAuditPage = lazy(() =>
  import("@/pages/AutomationAuditPage").then((m) => ({ default: m.AutomationAuditPage })),
);
const CredentialsPage = lazy(() =>
  import("@/pages/CredentialsPage").then((m) => ({ default: m.CredentialsPage })),
);
const SettingsPage = lazy(() =>
  import("@/pages/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);

const routeFallback = (
  <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">Loading view...</div>
);

export default function App() {
  const [authLoading, setAuthLoading] = useState(true);
  const [authDisabled, setAuthDisabled] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [resetEnvActive, setResetEnvActive] = useState(false);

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

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  const activeSession = authenticated || authDisabled;

  useEffect(() => {
    if (activeSession) {
      void refreshLiveInitialState();
    }
  }, [activeSession]);

  useEventStream(activeSession, handleLiveEvent, setLiveSseStatus);

  const handleLoggedOut = useCallback(() => setAuthenticated(false), []);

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
          void refreshLiveInitialState();
        }}
      />
    );
  }

  return (
    <Layout authDisabled={authDisabled} onLoggedOut={handleLoggedOut}>
      <Suspense fallback={routeFallback}>
        <Routes>
          <Route path="/" element={<CellularPage />} />
          <Route path="/sms" element={<SmsPage />} />
          <Route path="/automation" element={<AutomationLayout />}>
            <Route index element={<AutomationOverviewPage />} />
            <Route path="rules" element={<RulesPage />} />
            <Route path="monitors" element={<AutomationMonitorsPage />} />
            <Route path="webhooks" element={<AutomationWebhooksPage />} />
            <Route path="audit" element={<AutomationAuditPage />} />
          </Route>
          <Route path="/credentials" element={<CredentialsPage />} />
          <Route
            path="/settings"
            element={<SettingsPage authDisabled={authDisabled} resetEnvActive={resetEnvActive} />}
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </Layout>
  );
}
