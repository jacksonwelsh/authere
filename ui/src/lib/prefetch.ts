// A single destination can have several reads (e.g. Applications also needs roles).
// Keep only that destination, share overlapping reads, and hand each result off once.
interface Read {
  path: string;
  load: (signal: AbortSignal) => Promise<unknown>;
}

interface Entry {
  controller: AbortController;
  result: Promise<unknown>;
  expires: number;
  timer: ReturnType<typeof setTimeout>;
}

const pending = new Map<string, Entry>();
const lifetimeMs = 3000;
let writes = 0;

function discard(path: string) {
  const entry = pending.get(path);
  if (!entry) return;
  pending.delete(path);
  clearTimeout(entry.timer);
  entry.controller.abort();
}

export function clearPrefetch() {
  pending.forEach((_, path) => discard(path));
}

export async function duringWrite<T>(write: () => Promise<T>): Promise<T> {
  clearPrefetch();
  writes++;
  try {
    return await write();
  } finally {
    writes--;
  }
}

export function prefetch(...reads: Read[]) {
  const connection = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection;
  if (writes || document.hidden || navigator.onLine === false || connection?.saveData) return;

  for (const [path, entry] of pending) {
    if (entry.expires <= Date.now() || !reads.some(read => read.path === path)) discard(path);
  }
  for (const { path, load } of reads) {
    if (pending.has(path)) continue;
    const controller = new AbortController();
    const result = load(controller.signal);
    pending.set(path, {
      controller, result, expires: Date.now() + lifetimeMs,
      timer: setTimeout(() => discard(path), lifetimeMs),
    });
    // Speculation never surfaces an error or evicts a newer attempt at the same URL.
    result.catch(() => {
      if (pending.get(path)?.result === result) discard(path);
    });
  }
}

export function prefetchable<T>(path: string, load: (signal?: AbortSignal) => Promise<T>) {
  function read(): Promise<T> {
    const entry = pending.get(path);
    if (!entry) return load();
    if (entry.expires <= Date.now()) {
      discard(path);
      return load();
    }
    // Once claimed, even an in-flight read belongs to the page. A failed
    // speculative request gets a normal foreground attempt with session refresh.
    pending.delete(path);
    clearTimeout(entry.timer);
    return (entry.result as Promise<T>).catch(() => load());
  }
  return Object.assign(read, { path, load });
}
