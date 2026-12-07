import { NavLink, Outlet } from "react-router-dom";
import { Activity, LayoutDashboard, ScrollText, Webhook, Workflow } from "lucide-react";
import { cn } from "@/lib/utils";

const subNavItems = [
  { to: "/automation", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/automation/rules", label: "Rules", icon: Workflow, end: false },
  { to: "/automation/monitors", label: "Monitors", icon: Activity, end: false },
  { to: "/automation/webhooks", label: "Webhooks", icon: Webhook, end: false },
  { to: "/automation/audit", label: "Audit Log", icon: ScrollText, end: false },
];

export function AutomationLayout() {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 pb-3 dark:border-slate-800">
        <div>
          <h1 className="text-xl font-semibold">Automation Hub</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Triggered &amp; scheduled automation rules, dedicated outbound/inbound webhooks, and execution audit trails.
          </p>
        </div>

        <nav
          aria-label="Automation Hub navigation"
          className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-slate-200/90 bg-white/90 p-1 shadow-2xs dark:border-slate-800 dark:bg-slate-900/80"
        >
          {subNavItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  cn(
                    "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
                    isActive
                      ? "bg-blue-50 text-blue-700 dark:bg-blue-600/20 dark:text-blue-300"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100",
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

      <Outlet />
    </div>
  );
}
