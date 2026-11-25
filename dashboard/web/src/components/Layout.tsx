import { NavLink } from "react-router-dom";
import {
  Activity,
  KeyRound,
  LogOut,
  MessageSquare,
  Network,
  Radio,
  Workflow,
} from "lucide-react";
import { cn } from "@/lib/utils";
import type { SSEStatus } from "@/lib/sse";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { apiFetch } from "@/lib/api";

interface LayoutProps {
  children: React.ReactNode;
  sseStatus: SSEStatus;
  routerConnected: boolean;
  activePathName?: string;
  isFallbackPath?: boolean;
  authDisabled: boolean;
  onLoggedOut: () => void;
}

const navItems = [
  { to: "/", label: "Cellular", icon: Radio },
  { to: "/sms", label: "SMS Center", icon: MessageSquare },
  { to: "/rules", label: "Automation", icon: Workflow },
  { to: "/credentials", label: "Credentials", icon: KeyRound },
  { to: "/router", label: "Router Pool", icon: Network },
];

export function Layout({
  children,
  sseStatus,
  routerConnected,
  activePathName,
  isFallbackPath,
  authDisabled,
  onLoggedOut,
}: LayoutProps) {
  const handleLogout = async () => {
    await apiFetch("/api/auth/logout", { method: "POST" });
    onLoggedOut();
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2">
              <Activity className="h-5 w-5 text-blue-400" />
              <span className="text-sm font-bold tracking-wide text-slate-100">Mudi 7 Home Lab</span>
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
                        "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
                        isActive
                          ? "bg-blue-600/20 text-blue-300 border border-blue-500/30"
                          : "text-slate-400 hover:bg-slate-900 hover:text-slate-100",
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

          <div className="flex items-center gap-2">
            <Badge variant={routerConnected ? (isFallbackPath ? "warning" : "success") : "destructive"}>
              {routerConnected
                ? `Router: ${activePathName || "Connected"}${isFallbackPath ? " (Fallback)" : ""}`
                : "Router Disconnected"}
            </Badge>
            <Badge variant={sseStatus === "connected" ? "default" : "secondary"}>
              SSE: {sseStatus}
            </Badge>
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
