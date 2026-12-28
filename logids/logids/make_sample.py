"""Write a made-up auth log: normal users plus two attackers."""
import random
random.seed(1)

def line(hour, ip, user, result):
    return f"Dec 28 {hour:02d}:{random.randrange(60):02d}:00 host sshd[100]: {result} password for {user} from {ip} port 5000 ssh2\n"

out = []
for hour in range(9, 18):
    for n, user in enumerate(["asha", "ravi", "meena", "john"]):
        if random.random() < 0.2:
            out.append(line(hour, f"10.0.0.{n+2}", user, "Failed"))
        out.append(line(hour, f"10.0.0.{n+2}", user, "Accepted"))
out += [line(2, "203.0.113.7", "root", "Failed") for _ in range(60)]
out += [line(3, "198.51.100.9", u, "Failed") for u in ["admin", "test", "oracle", "git", "pi", "ubuntu"]]
open("sample_auth.log", "w").writelines(out)
