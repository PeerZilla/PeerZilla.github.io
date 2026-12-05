"""Invitation input and elapsed-age reference for doc 03, not cryptography.
Times are seconds. Invalidate all invitations on any reported discontinuity.
Broker lease/expiry and atomic registration are separate responsibilities.
"""
import math

def finite_time(value):
    return type(value) in (int, float) and 0 <= value <= 1e15 and math.isfinite(value)

def normalize_code(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid code")
    digits = []
    for char in value:
        if char in " \u3000-\uff0d":
            continue
        if "0" <= char <= "9":
            digits.append(char)
        elif "\uff10" <= char <= "\uff19":
            digits.append(chr(ord("0")+ord(char)-ord("\uff10")))
        else:
            raise ValueError("invalid code")
    if len(digits) != 12:
        raise ValueError("invalid code")
    return "".join(digits)

class InviteAge:
    def __init__(self, monotonic, wall):
        if not (finite_time(monotonic) and finite_time(wall)):
            raise ValueError("invalid initial clock")
        self.start = self.last = (monotonic, wall)
        self.age = 0.0
        self.revoked = False

    def valid(self, monotonic, wall, uncertain_resume=False):
        if self.revoked:
            return False
        if uncertain_resume or not (finite_time(monotonic) and finite_time(wall)):
            self.revoked = True
            return False
        dm, dw = monotonic-self.last[0], wall-self.last[1]
        age_m, age_w = monotonic-self.start[0], wall-self.start[1]
        if min(dm,dw) < 0 or abs(dm-dw)>2 or abs(age_m-age_w)>2:
            self.revoked = True
            return False
        self.age = max(self.age, age_m, age_w, 0)
        self.last = (monotonic,wall)
        if self.age >= 120:
            self.revoked = True
        return not self.revoked

class AdmissionClock:
    """Conservative elapsed-time oracle; no real clock, storage, or networking.

    Call before admission and resolution. False/uncertain samples contribute
    no elapsed time. Caller retains existing debits across all such samples.
    """
    def __init__(self):
        self.elapsed = 0.0
        self.last = self.anchor = None

    def observe(self, monotonic, wall, uncertain_resume=False):
        if not (finite_time(monotonic) and finite_time(wall)):
            self.last = self.anchor = None
            return self.elapsed
        pair = (monotonic, wall)
        if self.last is None or uncertain_resume:
            self.last = self.anchor = pair
            return self.elapsed
        dm, dw = monotonic-self.last[0], wall-self.last[1]
        am, aw = monotonic-self.anchor[0], wall-self.anchor[1]
        self.last = pair
        if min(dm, dw) < 0 or abs(dm-dw) > 2 or abs(am-aw) > 2:
            self.anchor = pair
            return self.elapsed
        self.elapsed += min(dm, dw)
        return self.elapsed


class ReceiverAdmission:
    """One in-flight explicit receiver PAKE and 3 starts per 60 credible seconds.

    All admitted starts count, regardless of outcome. Not a crypto component.
    """
    def __init__(self):
        self.clock = AdmissionClock()
        self.starts = []
        self.in_flight = False

    def start(self, monotonic, wall, explicit, uncertain_resume=False):
        now = self.clock.observe(monotonic, wall, uncertain_resume)
        self.starts = [t for t in self.starts if now-t < 60]
        if (not explicit or uncertain_resume or
                not (finite_time(monotonic) and finite_time(wall)) or
                self.in_flight or len(self.starts) >= 3):
            return False
        self.starts.append(now)
        self.in_flight = True
        return True

    def finish(self):
        self.in_flight = False
