import { memo } from "react";
import { NavLink } from "react-router-dom";
import {
  Activity,
  KeyRound,
  LogOut,
  MessageSquare,
  Radio,
  Settings,
  Workflow,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { formatSSEStatus } from "@/lib/format";
import { useLiveSelector } from "@/lib/liveStore";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { apiFetch } from "@/lib/api";

interface LayoutProps {
  children: React.ReactNode;
  authDisabled: boolean;
  onLoggedOut: () => void;
}

const navItems = [
  { to: "/", label: "Cellular", icon: Radio },
  { to: "/sms", label: "SMS Center", icon: MessageSquare },
  { to: "/automation", label: "Automation", icon: Workflow },
  { to: "/credentials", label: "Credentials", icon: KeyRound },
  { to: "/settings", label: "Settings", icon: Settings },
];

const HeaderStatusBadges = memo(function HeaderStatusBadges() {
  const sseStatus = useLiveSelector((s) => s.sseStatus);
  const poolStatus = useLiveSelector((s) => s.poolStatus);
  const routerConnected = !!poolStatus?.connected;
  const activePathName = poolStatus?.active_credential_name;
  const isFallbackPath = poolStatus?.is_fallback_path;

  return (
    <>
      <Badge variant={routerConnected ? (isFallbackPath ? "warning" : "success") : "destructive"}>
        {routerConnected
          ? `Router: ${activePathName || "Connected"}${isFallbackPath ? " (Fallback)" : ""}`
          : "Router: Disconnected"}
      </Badge>
      <Badge variant={sseStatus === "connected" ? "default" : "secondary"}>
        SSE: {formatSSEStatus(sseStatus)}
      </Badge>
    </>
  );
});

export function Layout({ children, authDisabled, onLoggedOut }: LayoutProps) {
  const handleLogout = async () => {
    await apiFetch("/api/auth/logout", { method: "POST" });
    onLoggedOut();
  };

  return (
    <div className="min-h-screen bg-[var(--page-bg)] text-slate-900 dark:text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-200/90 bg-white/85 backdrop-blur dark:border-slate-800 dark:bg-slate-950/90">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2">
              <Activity className="h-5 w-5 text-blue-600 dark:text-blue-400" />
              <span className="text-sm font-bold tracking-wide text-slate-900 dark:text-slate-100">Mudi 7 Home Lab</span>
            </div>
            <nav className="flex flex-wrap items-center gap-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === "/"}
                    className={({ isActive }) =>
                      cn(
                        "inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors",
                        isActive
                          ? "border-blue-200/90 bg-blue-50 text-blue-700 dark:border-blue-500/30 dark:bg-blue-600/20 dark:text-blue-300"
                          : "border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-900 dark:hover:text-slate-100",
                      )
                    }
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {item.label}
                  </NavLink>
                );
              })}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <HeaderStatusBadges />
            <ThemeSwitcher />
            {!authDisabled && (
              <Button variant="ghost" size="sm" onClick={handleLogout}>
                <LogOut className="h-3.5 w-3.5" />
                Logout
              </Button>
            )}
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl p-4 sm:p-6">{children}</main>
    </div>
  );
}
