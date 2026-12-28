import unittest
from detect import detect

def line(result, user="root", stamp="Dec 28 02:00:00"):
    return f"{stamp} host sshd[1]: {result} password for {user} from 1.2.3.4 port 22 ssh2"

class Tests(unittest.TestCase):
    def test_brute_force(self):
        self.assertIn("brute force", detect([line("Failed")] * 12)[0][-1])

    def test_normal_login(self):
        self.assertEqual(detect([line("Accepted")]), [])

    def test_iso_timestamp(self):
        rows = [line("Failed", stamp="2026-12-28T02:00:00.1+05:30")] * 6 + [line("Accepted", stamp="2026-12-28T02:01:00+05:30")]
        self.assertIn("success after failures", detect(rows)[0][-1])

if __name__ == "__main__":
    unittest.main()
