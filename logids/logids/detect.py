"""Flag unusual SSH login activity. Usage: python detect.py auth.log"""
import re, sys
from sklearn.ensemble import IsolationForest

# Matches both "Dec 28 10:00:01" and "2026-12-28T10:00:01.123+05:30" timestamps
LINE = re.compile(r"^(?P<hour>\w{3}\s+\d+ \d\d|\d{4}-\d\d-\d\dT\d\d).*?sshd(?:-session)?\[\d+\]: "
                  r"(?P<result>Failed|Accepted) \w+ for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+)")

def features(lines):
    """One row per (ip, hour): [failures, successes, different usernames]."""
    groups = {}
    for line in lines:
        m = LINE.match(line)
        if m:
            g = groups.setdefault((m["ip"], m["hour"]), {"Failed": 0, "Accepted": 0, "users": set()})
            g[m["result"]] += 1
            g["users"].add(m["user"])
    return {k: [g["Failed"], g["Accepted"], len(g["users"])] for k, g in groups.items()}

def reasons(row):
    """Plain rules: easy to explain, and they work even with very little data."""
    fails, successes, users = row
    out = []
    if fails >= 10: out.append("brute force")
    if users >= 5: out.append("many usernames")
    if fails >= 5 and successes: out.append("success after failures")
    return out

def detect(lines):
    data = features(lines)
    if not data:
        return []
    X = list(data.values())
    model = IsolationForest(contamination="auto", random_state=42).fit(X)
    unusual = model.predict(X) == -1 if len(X) >= 20 else [False] * len(X)
    alerts = []
    for (key, row), odd in zip(data.items(), unusual):
        why = reasons(row)
        if why or (odd and row[0] >= 3):  # one mistyped password is not an alert
            alerts.append((*key, *row, ", ".join(why) or "unusual pattern (ML only)"))
    return sorted(alerts, key=lambda a: -a[2])

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python detect.py LOGFILE")
    with open(sys.argv[1], errors="replace") as f:
        alerts = detect(f)
    print(f"{'IP':<16}{'HOUR':<16}{'FAIL':>5}{'OK':>4}{'USERS':>6}  REASON")
    for ip, hour, fails, ok, users, why in alerts:
        print(f"{ip:<16}{hour:<16}{fails:>5}{ok:>4}{users:>6}  {why}")
    print(f"{len(alerts)} suspicious (ip, hour) windows")
