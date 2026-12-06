import { AuthStorage } from "./types.js";

/** In-memory storage backend (default; safe for SSR and avoids persistent XSS token theft). */
export class MemoryAuthStorage implements AuthStorage {
  private readonly store = new Map<string, string>();

  getItem(key: string): string | null {
    return this.store.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.store.set(key, value);
  }

  removeItem(key: string): void {
    this.store.delete(key);
  }
}

/** Browser Web Storage wrapper (sessionStorage recommended) with SSR-safe fallback. */
export class WebAuthStorage implements AuthStorage {
  private readonly prefix: string;
  private readonly fallback = new MemoryAuthStorage();
  private readonly useLocalStorage: boolean;

  constructor(options?: { prefix?: string; useLocalStorage?: boolean }) {
    this.prefix = options?.prefix ?? "lokoon_auth:";
    this.useLocalStorage = options?.useLocalStorage ?? false;
  }

  private getWebStorage(): Storage | null {
    if (typeof window === "undefined") {
      return null;
    }
    try {
      return this.useLocalStorage ? window.localStorage : window.sessionStorage;
    } catch {
      return null;
    }
  }

  getItem(key: string): string | null {
    const storage = this.getWebStorage();
    return storage ? storage.getItem(this.prefix + key) : this.fallback.getItem(key);
  }

  setItem(key: string, value: string): void {
    const storage = this.getWebStorage();
    if (storage) {
      storage.setItem(this.prefix + key, value);
    } else {
      this.fallback.setItem(key, value);
    }
  }

  removeItem(key: string): void {
    const storage = this.getWebStorage();
    if (storage) {
      storage.removeItem(this.prefix + key);
    } else {
      this.fallback.removeItem(key);
    }
  }
}
