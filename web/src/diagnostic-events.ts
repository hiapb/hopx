export async function* diagnosticEvents<T>(path: string, signal: AbortSignal): AsyncGenerator<T> {
  const response = await fetch("/api" + path, { method: "POST", signal });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(error?.error || `HTTP ${response.status}`);
  }
  if (!response.headers.get("Content-Type")?.startsWith("application/x-ndjson")) {
    yield await response.json();
    return;
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("无法读取探测进度");
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      for (let newline = buffer.indexOf("\n"); newline !== -1; newline = buffer.indexOf("\n")) {
        const event = JSON.parse(buffer.slice(0, newline)) as T;
        buffer = buffer.slice(newline + 1);
        yield event;
      }
    }
  } finally {
    void reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}
