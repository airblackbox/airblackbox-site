# Hiring evidence pack

A sample of what a company selling an AI hiring tool could hand to a customer's
lawyers. Four pages:

1. **Who holds the keys?** Which agent has each key, who owns it, who approved it
   and what it was used for.
2. **What did the AI do, and who decided?** What was stopped, and every decision
   beside what the AI suggested.
3. **The questions customers ask**, answered from the evidence. Two of them can't
   be, and the pack says so.
4. **Records to keep** under California's four-year rule, and how to check them.

[See the sample](https://airblackbox.ai/demo/hiring-evidence-pack). Everyone in it
is made up, and the agent is a script, not an AI model.

## Run it

```bash
pip install "air-blackbox>=1.19.0,<2" "tombstone-ai>=0.8.0,<0.9"
python run.py                                    # everything recorded
python run.py --leave-one-out --out missing-one  # one rejection is not
```

## How the keys work

An agent has to present its key before every tool call ([`keyring.py`](keyring.py)).
The call is refused if the key is unknown, shut off, belongs to another agent or
does not open that tool. Only the key's name is recorded, never the key.

This part is an example, not yet a feature of AIR Blackbox or Tombstone. It keeps
keys in memory for one run. A real product would use its own key store and record
the names.

## What it does not show

Whether the decisions were fair, what an agent did without going through the gate,
or whether the owners and dates the company typed in are true.
