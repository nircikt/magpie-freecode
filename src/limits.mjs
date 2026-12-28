// 按账号计数的推理并发闸门：单账号上限对齐上游 4 路，多账号互不占位。
// 超限直接 429 + Retry-After，避免把上游打成 concurrency_exhausted。

export function createConcurrencyGate({ perAccount = 4, maxAccounts = 16 } = {}) {
  const limit = Math.max(1, Math.floor(Number(perAccount) || 4))
  const accountsCap = Math.max(1, Math.floor(Number(maxAccounts) || 16))
  const active = new Map()
  let total = 0
  const globalCap = limit * accountsCap

  return {
    limit,
    globalCap,
    stats() {
      return { total, limit, globalCap, accounts: active.size }
    },
    // 返回幂等 release 函数；拿不到槽位返回 null。
    tryAcquire(uid) {
      const key = String(uid || "anon")
      const n = active.get(key) || 0
      if (n >= limit || total >= globalCap) return null
      active.set(key, n + 1)
      total += 1
      let released = false
      return () => {
        if (released) return
        released = true
        total -= 1
        const cur = (active.get(key) || 1) - 1
        if (cur <= 0) active.delete(key)
        else active.set(key, cur)
      }
    },
  }
}
