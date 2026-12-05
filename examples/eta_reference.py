"""Reference for doc 04; no network or production crypto. Seconds and bytes."""
import math

MAX_BYTES = 20 * 2**30


def valid_time(value):
    return type(value) in (int, float) and 0 <= value <= 1e15 and math.isfinite(value)


def valid_bytes(value):
    return type(value) is int and 0 <= value <= MAX_BYTES


class Estimator:
    def __init__(self, now=0.0, confirmed=0, total=None):
        self.reset(now, confirmed, total)

    def reset(self, now=0.0, confirmed=0, total=None):
        if not valid_time(now) or not valid_bytes(confirmed) or (
            total is not None and (not valid_bytes(total) or confirmed > total)
        ):
            raise ValueError("invalid baseline")
        self.t, self.b, self.last = now, confirmed, now
        self.seen = (now, confirmed)  # latest accepted observation, even inside a sampling window
        self.total = total
        self.fast = self.slow = self.var = 0.0
        self.n = 0
        self.paused = False

    def observe(self, now, confirmed, total, paused=False):
        if not (valid_time(now) and valid_bytes(confirmed)
                and valid_bytes(total) and confirmed <= total):
            return {"state": "invalid"}
        if self.total is not None and total != self.total:
            return {"state": "invalid"}  # caller must explicitly reset
        self.total = total
        if now < self.seen[0] or confirmed < self.seen[1]:
            was_paused = self.paused or paused
            self.reset(now, confirmed, total)
            self.paused = was_paused
            return {"state": "invalid"}
        self.seen = (now, confirmed)
        if paused:
            self.reset(now, confirmed, total)
            self.paused = True
            return {"state": "paused"}
        if self.paused:
            self.reset(now, confirmed, total)
            if confirmed != total:
                return {"state": "estimating", "rate": 0.0, "eta": None}
        if confirmed == total:
            return {"state": "verifying", "eta": None}
        dt = now - self.t
        if dt < .5:
            return {"state": "sampling", "eta": None}
        delta = confirmed - self.b
        x = delta / dt
        self.t, self.b = now, confirmed
        if delta:
            self.last = now
        if self.n == 0 and x > 0:
            self.fast = self.slow = x
            self.n = 1
        elif self.n:
            af = -math.expm1(-dt / 2)
            a = -math.expm1(-dt / 8)
            residual = x - self.slow
            self.var += a * (residual**2 - self.var)
            self.fast += af * (x - self.fast)
            self.slow += a * (x - self.slow)
            self.n += 1
        r = max(0, .65 * self.fast + .35 * self.slow)
        if now - self.last >= 5:
            return {"state": "stalled", "rate": r, "eta": None}
        if self.n < 4 or r <= 0:
            return {"state": "estimating", "rate": r, "eta": None}
        sd = math.sqrt(max(0, self.var))
        cv = sd / max(r, 1)
        return {"state": "active", "rate": r,
                "eta": (total-confirmed) / max(1, r-.5*sd) + .5,
                "confidence": "high" if cv < .20 else "medium" if cv < .55 else "low"}
