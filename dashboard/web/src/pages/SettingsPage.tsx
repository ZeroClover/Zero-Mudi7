import { useState } from "react";
import { AlertTriangle, CheckCircle2, Lock, Network, Shield } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { RouterSettingsPage, type RouterPoolStatus } from "./RouterSettingsPage";

type SettingsTab = "router" | "security";

const encoder = new TextEncoder();

export function SettingsPage({
  poolStatus,
  onRefreshStatus,
  authDisabled,
  resetEnvActive,
}: {
  poolStatus: RouterPoolStatus | null;
  onRefreshStatus: () => void;
  authDisabled: boolean;
  resetEnvActive: boolean;
}) {
  const [activeTab, setActiveTab] = useState<SettingsTab>("router");

  // Security tab state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);
  const [passwordError, setPasswordError] = useState("");
  const [passwordSuccess, setPasswordSuccess] = useState("");

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordError("");
    setPasswordSuccess("");

    if (authDisabled) {
      setPasswordError("Password management is disabled while AUTH_DISABLED=true.");
      return;
    }
    const runeCount = Array.from(newPassword).length;
    if (runeCount < 8) {
      setPasswordError("New password must be at least 8 characters.");
      return;
    }
    if (encoder.encode(newPassword).length > 1024) {
      setPasswordError("New password must not exceed 1024 bytes.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setPasswordError("New password and confirmation do not match.");
      return;
    }

    setSavingPassword(true);
    try {
      await apiFetch<{ ok: boolean }>("/api/auth/password", {
        method: "PUT",
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPasswordSuccess(
        "Administrator password updated. Other active sessions have been signed out and event streams rotated.",
      );
    } catch (err) {
      setPasswordError(err instanceof Error ? err.message : "Failed to update password");
    } finally {
      setSavingPassword(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <div>
          <h1 className="text-xl font-semibold">Settings</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Configure router multi-path connectivity, SMS wakeup hooks, and administrator authentication.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Settings sections"
          className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-slate-200/90 bg-white/90 p-1 shadow-2xs dark:border-slate-800 dark:bg-slate-900/80"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "router"}
            onClick={() => setActiveTab("router")}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
              activeTab === "router"
                ? "bg-blue-50 text-blue-700 dark:bg-blue-600/20 dark:text-blue-300"
                : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100",
            )}
          >
            <Network className="h-3.5 w-3.5" />
            Router Pool
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "security"}
            onClick={() => setActiveTab("security")}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
              activeTab === "security"
                ? "bg-blue-50 text-blue-700 dark:bg-blue-600/20 dark:text-blue-300"
                : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100",
            )}
          >
            <Shield className="h-3.5 w-3.5" />
            Security
          </button>
        </div>
      </div>

      {activeTab === "router" ? (
        <RouterSettingsPage
          poolStatus={poolStatus}
          onRefreshStatus={onRefreshStatus}
          embedded
        />
      ) : (
        <div className="max-w-2xl space-y-4">
          {resetEnvActive && (
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-950/35 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <div className="space-y-1">
                <div className="font-semibold">Password reset override is active</div>
                <p>
                  <code className="font-mono">RESET_DASHBOARD_PASSWORD=true</code> is currently set in the server
                  environment. Any password saved here will be overwritten with{" "}
                  <code className="font-mono">DASHBOARD_PASSWORD</code> on the next container restart until you remove{" "}
                  <code className="font-mono">RESET_DASHBOARD_PASSWORD</code>.
                </p>
              </div>
            </div>
          )}

          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <CardTitle>Administrator Password</CardTitle>
              </div>
              <CardDescription>
                Stored persistently in SQLite as an Argon2id hash. Updating your password invalidates all other browser
                sessions and disconnects open SSE streams while keeping your current session signed in.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {authDisabled ? (
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                  Authentication is currently disabled via <code className="font-mono">AUTH_DISABLED=true</code>.
                  Disable <code className="font-mono">AUTH_DISABLED</code> and restart the dashboard to enable
                  administrator sign-in and password management.
                </div>
              ) : (
                <form onSubmit={handleChangePassword} className="space-y-4">
                  <div>
                    <label
                      htmlFor="current-password"
                      className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Current Password
                    </label>
                    <Input
                      id="current-password"
                      type="password"
                      autoComplete="current-password"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      required
                      placeholder="Enter current administrator password"
                    />
                  </div>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="new-password"
                        className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        New Password
                      </label>
                      <Input
                        id="new-password"
                        type="password"
                        autoComplete="new-password"
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        required
                        minLength={8}
                        placeholder="At least 8 characters"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="confirm-password"
                        className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        Confirm New Password
                      </label>
                      <Input
                        id="confirm-password"
                        type="password"
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        required
                        minLength={8}
                        placeholder="Re-enter new password"
                      />
                    </div>
                  </div>

                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Must be at least 8 Unicode characters (up to 1024 bytes). If you ever lose access, restart with{" "}
                    <code className="font-mono">RESET_DASHBOARD_PASSWORD=true</code> and{" "}
                    <code className="font-mono">DASHBOARD_PASSWORD</code> set to recover.
                  </p>

                  {passwordError && (
                    <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-950/35 dark:text-red-300">
                      {passwordError}
                    </div>
                  )}

                  {passwordSuccess && (
                    <div className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-950/35 dark:text-emerald-300">
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>{passwordSuccess}</span>
                    </div>
                  )}

                  <div className="flex justify-end">
                    <Button type="submit" size="sm" disabled={savingPassword}>
                      {savingPassword ? "Updating Password..." : "Update Password"}
                    </Button>
                  </div>
                </form>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
