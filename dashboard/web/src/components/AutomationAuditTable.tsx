import { memo } from "react";
import {
  formatActionType,
  formatAuditRuleName,
  formatAuditStatus,
  formatErrorCode,
  formatLocalDateTime,
  formatTriggerType,
} from "@/lib/format";
import type { AuditEntry } from "@/lib/rules";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export const AutomationAuditTable = memo(function AutomationAuditTable({
  logs,
  loading = false,
  detailed = false,
  emptyText = "No execution audit records yet.",
}: {
  logs: AuditEntry[];
  loading?: boolean;
  detailed?: boolean;
  emptyText?: string;
}) {
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Time</TableHead>
          <TableHead>Trigger</TableHead>
          <TableHead>Rule</TableHead>
          <TableHead>Action</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Duration</TableHead>
          <TableHead>Code / Bytes</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {loading && logs.length === 0 ? (
          <TableRow>
            <TableCell colSpan={7} className="text-slate-500">
              Loading audit log...
            </TableCell>
          </TableRow>
        ) : logs.length === 0 ? (
          <TableRow>
            <TableCell colSpan={7} className="text-slate-500">
              {emptyText}
            </TableCell>
          </TableRow>
        ) : (
          logs.map((l) => {
            const metricParts: string[] = [];
            if (l.exit_code !== undefined) metricParts.push(`Exit ${l.exit_code}`);
            if (l.http_status !== undefined) metricParts.push(`HTTP ${l.http_status}`);
            if (l.stdout_bytes > 0 || l.stderr_bytes > 0) {
              metricParts.push(`Out ${l.stdout_bytes} B / Err ${l.stderr_bytes} B`);
            }
            const errLabel = l.error_code && l.error_code !== l.status ? formatErrorCode(l.error_code) : "";
            const badgeVariant =
              l.status === "success"
                ? "success"
                : l.status === "failed" || l.status === "blocked"
                  ? "destructive"
                  : "warning";

            return (
              <TableRow key={l.id}>
                <TableCell className="whitespace-nowrap font-mono text-xs text-slate-500 dark:text-slate-400">
                  {formatLocalDateTime(l.created_at)}
                </TableCell>
                <TableCell>
                  {detailed ? (
                    <div className="flex flex-col gap-0.5">
                      <Badge variant="outline" className="w-fit">
                        {formatTriggerType(l.trigger_type)}
                      </Badge>
                      {l.trigger_ref && (
                        <span className="max-w-[140px] truncate font-mono text-[10px] text-slate-400 dark:text-slate-500">
                          {l.trigger_ref}
                        </span>
                      )}
                    </div>
                  ) : (
                    <Badge variant="outline">{formatTriggerType(l.trigger_type)}</Badge>
                  )}
                </TableCell>
                <TableCell className="text-xs font-medium">{formatAuditRuleName(l.rule_name)}</TableCell>
                <TableCell className="text-xs">
                  {formatActionType(l.action_type)}
                  {detailed && l.action_index >= 0 && (
                    <span className="ml-1 font-mono text-[10px] text-slate-400">#{l.action_index + 1}</span>
                  )}
                </TableCell>
                <TableCell>
                  {detailed ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant={badgeVariant}>{formatAuditStatus(l.status)}</Badge>
                      {errLabel && (
                        <Badge variant="secondary" className="font-mono text-[10px]">
                          {errLabel}
                        </Badge>
                      )}
                    </div>
                  ) : (
                    <Badge variant={badgeVariant}>
                      {formatAuditStatus(l.status)}
                      {errLabel ? ` (${errLabel})` : ""}
                    </Badge>
                  )}
                </TableCell>
                <TableCell className="whitespace-nowrap font-mono text-xs">{l.duration_ms} ms</TableCell>
                <TableCell className="font-mono text-xs">
                  {metricParts.length > 0 ? metricParts.join(" • ") : "—"}
                </TableCell>
              </TableRow>
            );
          })
        )}
      </TableBody>
    </Table>
  );
});
