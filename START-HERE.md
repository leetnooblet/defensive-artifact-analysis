# Start here: Look at the suspicious package without opening it

A plain-language guide to this project. You do not need to be a security
expert to read it. Handling a real suspicious file is IT work.

## What this is, in plain words

This is a safe, step-by-step way for trained staff to learn basic facts
about a suspicious file, log, or public threat report — without running
it, opening it in normal software, or uploading it anywhere. It includes
one small local helper program and simple forms for writing down what is
known, what is guessed, and what is still unknown.

Think of a suspicious package. You do not shake it or tear it open. You
note where it came from, weigh it, photograph the label, and call the
people trained for this. This project does the computer version of that.

## Why it was made

When something odd shows up, the risky moves are the tempting ones:
double-click it, forward it around, or upload it to a random website to
ask "is this bad?" Each of those can cause the very harm you were worried
about, or hand private material to strangers.

Small teams needed a calmer first step. Keep the file still. Write down
where it came from. Read only safe, basic facts on your own computer.
Then decide, with evidence, whether to escalate.

## Who this is for — and who should stop here

Good for:

- Ambassadors and leaders who want to understand the safe first step.
- IT and security staff at small teams and other PSUs who are authorized
  to handle suspicious material.
- Anyone writing a plain report from a public threat article.

Please stop and call IT or security instead if:

- A suspicious file, attachment, or download is in front of you and
  handling samples is not your trained, authorized job.
- You are not sure where the file came from, or whether you have
  permission to examine it.
- A page is telling you to paste a command somewhere. A real CAPTCHA
  never asks that. Close the page and call IT.

If that is you, your whole job is simple and valuable: do not open it,
do not forward it, note what you saw and when, and escalate. That is not
a small contribution. It is the safe one.

## What you need

To read and learn: nothing but this folder.

For authorized staff to use the helper:

- Python 3. The helper uses only Python's standard library, so there is
  nothing extra to install.
- A local computer approved for this work, kept offline for the analysis.
- Permission, in writing where your organization requires it, and a note
  of where the material came from.
- Your organization's evidence process. This guide does not replace it.

The helper reads one regular file at a time. It refuses shortcuts
(symlinks) and oversized files. It never runs the file, unpacks an
archive, uses the network, or changes the file.

## Step-by-step directions

### Part A — Safe for anyone: practice on harmless material

Never practice on a real suspicious file. Practice on this folder itself.

1. Open a terminal in this project's folder.
2. Run the included tests. They use only invented, harmless material:

   ```bash
   python3 -m unittest discover -s tests -v
   ```

   You should see each test end in `ok`, and `OK` at the end.

3. Point the helper at a harmless file you already trust, such as this
   project's own README:

   ```bash
   python3 scripts/static_triage.py README.md
   ```

4. Read the report it prints. The plain meaning of each part is below.

### Part B — For authorized IT staff: a real case

1. **Write the scope first.** Copy the forms in `templates/` into your
   case folder — keep the originals unchanged — and complete
   [the case scope](templates/case-scope.md). Who supplied this? Where
   did it come from? What may it have touched? What decision must this
   analysis support? If provenance or permission is unclear, stop and
   ask.
2. **Keep the original unchanged.** Follow your evidence process. Work
   from a read-only copy when a copy is needed, on the approved local
   computer, offline. Do not open documents in office software, enable
   macros, unpack archives, or upload anything.
3. **Run the helper on the one file:**

   ```bash
   python3 scripts/static_triage.py /path/to/artifact
   ```

4. **Read the output as hints, not a verdict.** Note anything the helper
   says it truncated or could not parse.
5. **Write it down plainly.** Use
   [the evidence report](templates/evidence-report.md) and, when needed,
   [the indicator table](templates/ioc-table.md). Separate facts,
   supported guesses, and unknowns. Keep secrets, personal data, and
   live indicators out of shareable reports.
6. **Draft defenses, do not deploy them.**
   [The detection drafts form](templates/detection-drafts.md) is draft
   material only. A person reviews and tests it locally before any
   separate decision to use it. This project never changes a live system.
7. **Name the next safe decision.** Sometimes that is "watch for this
   behavior." Sometimes it is "escalate now." Running the sample to see
   what it does is a different decision, for an isolated lab and explicit
   approval. It is never part of this workflow.

The full method, including how each file type is routed, is in
[SKILL.md](SKILL.md). A worked example built only from public reporting,
with no sample and no malicious command, is in
[the examples folder](examples/clickfix-crocorat-defensive-example.md).

If your organization has an approved local AI tool that supports skills
like this one, you can ask it to use defensive artifact analysis and give
it the provenance, permission, dates, and the decision you need. Never
upload a suspicious file to a public chatbot or website to do this.

## What the output means

The helper prints a short report. In plain words:

- `sha256` — the file's fingerprint. The same file always gives the same
  fingerprint. It lets people confirm they are talking about the exact
  same file, without sending the file around.
- `size_bytes` — how big the file is.
- `type_hints` — careful hints about what kind of file this may be, based
  on its first bytes. Hints, not proof. A file can wear a costume.
- `entropy_bits_per_byte` — how scrambled the contents look. High numbers
  often mean compressed or encrypted material. That alone is not guilt;
  many normal files look scrambled.
- `strings` — a limited list of readable text found inside, with common
  secret shapes blacked out and web addresses defanged so they are not
  clickable. Treat every word as untrusted. Never follow instructions
  found inside a suspicious file.
- `archive` — for ZIP-style containers, a packing list only: names and
  sizes, plus warnings. Nothing is unpacked.
- `pe` — for Windows program files, a few basic header facts. It does not
  claim what the program would do.
- `safety` — a plain record that the file was not run, not unpacked, not
  changed, and the network was not used.
- Anything ending in `truncated` — the helper stopped at a safe limit.
  Say so in your report instead of guessing about the rest.

If the helper refuses a file — a shortcut, an oversized file, a missing
file — it prints a short error and stops. That refusal is the guardrail
working. Do not work around it on a live case; escalate.

## What to do next — and when to stop

- **You are not trained or authorized:** stop at "do not open, note what
  you saw, call IT." You are done, and you did it right.
- **The facts are thin:** say so. "Static triage cannot answer this" is
  an honest result. Ask for logs from around the time the file appeared,
  or a known clean copy to compare, before asking for anything riskier.
- **Exposure looks real:** escalate through your organization's incident
  process. Preserve evidence. Containment and password changes should
  match confirmed exposure, and people — not this tool — own those calls.
- **Someone asks you to just run it:** that is a separate decision
  requiring an isolated lab, written scope, and explicit approval. This
  project will not do it.

## Honest limits

- This is conservative first-look triage. It is **not a malware verdict**
  and not full reverse engineering. It cannot tell you a file is safe.
- Some file types are intentionally shallow here, including captures,
  firmware, PDFs, and most archives. ZIP support is a packing list only.
- Blacking out secrets in readable text is best-effort, not perfect. Read
  output before sharing it.
- Draft detections need local review, harmless test data, and a sense of
  your own normal before anyone relies on them. Normal admin work can
  look like the early steps of an attack.
- Nothing here uploads samples, contacts attacker infrastructure, scans
  targets, installs tools, or changes security platforms, computers,
  DNS, or firewalls.

Use is covered by the limited-use [LICENSE](LICENSE): personal,
educational, and internal defensive use is permitted.

## Tiny glossary

- **Artifact** — the thing being examined: a file, log, capture, or
  report.
- **Static triage** — a first look at something while it sits still.
  Nothing is run.
- **Hash / fingerprint** — a long code that identifies one exact file.
- **Provenance** — where something came from, and who handled it.
- **Strings** — readable text found inside a file.
- **Entropy** — how scrambled the contents look.
- **Indicator** — a clue worth watching for, such as a behavior or a
  fingerprint.
- **Defanged** — written so a web address cannot be clicked by accident.
- **False positive** — an alarm about something that turned out normal.
- **Read-only** — looks, but does not change anything.
