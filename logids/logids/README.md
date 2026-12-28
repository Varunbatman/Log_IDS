# SSH Log Intrusion Detector

Finds suspicious SSH login activity using simple rules plus an Isolation Forest (unsupervised ML).

    pip install -r requirements.txt
    python make_sample.py               # regenerate the made-up demo log
    python detect.py sample_auth.log
    python -m unittest

How it works: parse lines, group by IP and hour, count failures, successes and usernames, then flag by rule or by the model.

Limits: the thresholds are untuned; the model learns from the same file it scores and only runs with 20+ windows; "message repeated" lines are not counted; accuracy on real logs has not been measured.
