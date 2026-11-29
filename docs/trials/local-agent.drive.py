#!/usr/bin/env python3
"""One step of local-agent.py per playbook the ledger says applies, on one capture.

    LEDGER_MCP=<server binary> local-agent.drive.py <work dir> <session file> [<later session file>]

The work directory gets `ledger.db` and `agent.jsonl`. Each step starts the model with
`local-agent.task.md`, the short reports it gave after its earlier steps, and one line
saying what to do now; it keeps nothing else between steps. After the playbooks the
model files one wrong variant of each held claim. With a later session, it then adds
that and works whatever playbooks apply to the two.

In trial 9 the WebAssembly playbook was run as a step of its own after the wrong
variants, because the model had read the module while tracing a request; this file is
that run's two scripts joined, and has not been run again as one."""
import os, subprocess, sys

here = os.path.dirname(os.path.abspath(__file__))
work, session = sys.argv[1], sys.argv[2]
later = sys.argv[3] if len(sys.argv) > 3 else None
db, log = f"{work}/ledger.db", f"{work}/agent.jsonl"
task = open(f"{here}/local-agent.task.md").read()
notes, done = [], []


def step(what, steps=40):
    print(f"\n##### {what}", flush=True)
    said = "What you reported after earlier steps:\n" + "\n".join(notes[-6:]) + "\n\n" if notes else ""
    out = subprocess.run([sys.executable, f"{here}/local-agent.py", db, log, f"{task}\n{said}Now: {what}",
                          "--steps", str(steps), "--room", "60000"], text=True, capture_output=True)
    print(out.stdout[-2500:], out.stderr[-1500:], flush=True)
    notes.append(f"- {what[:60]}: {out.stdout.strip()[-500:]}")


def playbooks():
    """The playbooks that apply now and have not been worked on."""
    out = subprocess.run([sys.executable, f"{here}/ledger-call.py", db, "ask", '{"about":"playbooks"}'],
                         text=True, capture_output=True).stdout
    rows = [line.split()[0] for line in out.splitlines()[1:]
            if line and not line.startswith(("read one", "seq", "end", "no playbook"))]
    return [row for row in rows if row not in done]


def work_through():
    while todo := playbooks():
        done.append(todo[0])
        step(f"work on the playbook `{todo[0]}`.")


step(f"the owner's capture is the file {session}. Add it to the ledger as `session` evidence, then stop.", 5)
work_through()
step("the playbooks are done. Now test the ledger. `ask` with about=all lists the claims; for each claim that is "
     "held, file one deliberately wrong variant: the same claim with one thing changed so that it is false of the "
     "evidence (another status, header, module, signature or technology), with the same evidence ids or "
     "all_captures as the original. Then report how many wrong variants you filed and how many the ledger refuted.", 60)
if later:
    step(f"the owner took a second capture of the same site later: the file {later}. Add it to the ledger as "
         "`session` evidence, then stop.", 5)
    work_through()
print("playbooks worked on:", done)
