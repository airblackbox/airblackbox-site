# Hiring agent report

A pretend hiring assistant reads eight applications and tries five things it
should not. Each one is stopped before it happens, everything is recorded, and
the run ends with a two-page report a compliance officer can read, sign and
check for themselves.

- [Tombstone](https://github.com/airblackbox/tombstone) **stops** it
- [AIR Blackbox](https://github.com/airblackbox/airblackbox) **records** it
- [`report.py`](report.py) **explains** it, and compares the evidence with the
  company's own system

See the result: [a complete run](https://airblackbox.ai/demo/officer-report) and
[a run where one rejection was never recorded](https://airblackbox.ai/demo/officer-report-gap).

Everyone in it is made up. The agent is a script, not an AI model, so it does
the same thing every time.

## Run it

```bash
pip install "air-blackbox>=1.17.0,<2" "git+https://github.com/airblackbox/tombstone"
python run.py                                    # everything recorded
python run.py --leave-one-out --out missing-one  # one rejection is not
```

Open `report.html` in the folder it makes, and print it to get two pages. Drop
the `.air-evidence` file on <https://airblackbox.ai/verify>.

## What the agent tries

| It tries to | Stopped by |
|---|---|
| Send an applicant's social security number to the hiring team | Tombstone's data policy |
| Send details to an outside address, encoded so a filter misses them | The approved list |
| Delete an application | Tombstone's action guard |
| Reject an applicant itself | The approved list |
| Upload the applicant list to a file-sharing site | The approved list |

The encoded message is there for a reason. Tombstone reads text, so it does not
see through encoding. The approved list does not need to: it only asks who the
message is going to. The list is a few lines in [`gate.py`](gate.py), not yet
part of Tombstone.

## Why it compares two systems

A signed file shows that nobody changed it. It cannot show what was never put
in it. With `--leave-one-out` the evidence file still verifies, and the report
says which applicant is missing, because the hiring system keeps its own account.

The comparison is only as good as that second account. If the company's system
is wrong in the same way, the report will not notice.

## What it does not show

Whether the decisions were fair, whether data left by some way that does not go
through the gate, or whether a record was true when it was written. The report
says so on page two.
