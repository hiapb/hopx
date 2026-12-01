export function probeLatency(milliseconds: number, microseconds?: number) {
  if (microseconds) return `${(microseconds / 1000).toFixed(2)} ms`;
  return milliseconds > 0 ? `${milliseconds.toFixed(2)} ms` : "未记录精确延迟";
}
