export function maskIdentifier(val: string | undefined | null, keepStart = 4, keepEnd = 4): string {
  if (!val) return "—";
  if (val.length <= keepStart + keepEnd) {
    return "•".repeat(Math.max(4, val.length));
  }
  return `${val.slice(0, keepStart)}${"•".repeat(Math.min(8, val.length - keepStart - keepEnd))}${val.slice(-keepEnd)}`;
}

export function maskPhoneNumber(val: string | undefined | null): string {
  if (!val) return "Unset";
  if (val.length <= 4) return "••••";
  return `${val.slice(0, 3)}${"•".repeat(Math.max(4, val.length - 5))}${val.slice(-2)}`;
}
