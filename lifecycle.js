// Single-process state. Challenges and sessions have fixed lifetimes.
export class ExpiringStore {
  #items = new Map();
  constructor(ttl, capacity, now = Date.now) {
    this.ttl = ttl;
    this.capacity = capacity;
    this.now = now;
  }
  set(key, value) {
    for (const id of this.#items.keys()) this.get(id);
    if (!this.#items.has(key) && this.#items.size >= this.capacity) return false;
    this.#items.set(key, { value, until: this.now() + this.ttl });
    return true;
  }
  get(key) {
    const item = this.#items.get(key);
    if (item && item.until > this.now()) return item.value;
    this.#items.delete(key);
  }
  take(key) {
    const value = this.get(key);
    this.#items.delete(key);
    if (!value) throw new Error('Missing or expired challenge');
    return value;
  }
  rotate(key, replacement) {
    if (!this.get(key)) return false;
    this.#items.set(replacement, this.#items.get(key));
    this.#items.delete(key);
    return true;
  }
}

export async function acceptOnce(seen, nonce, timestamp, verify, now = Date.now) {
  const fresh = () => Math.abs(now() - timestamp) < 30000;
  if (!nonce || nonce.length > 128 || !fresh() || seen.has(nonce)) return false;
  if (!await verify()) return false;
  // Recheck synchronously after the await. Keep future-dated signatures
  // until the end of their full acceptance window.
  for (const [id, until] of seen) if (until <= now()) seen.delete(id);
  if (!fresh() || seen.has(nonce) || seen.size >= 4096) return false;
  seen.set(nonce, Number(timestamp) + 30000);
  return true;
}
