# namespace_folder

An IDA plugin (IDA 9.5+, Python 3.12+, ida-domain, ida-settings) that keeps
functions in Functions-window folders named after their C++ scope. The repo is
public: github.com/n0pcc/namespace_folder.

[README.md](README.md) holds the layout and every command: set up, format, lint,
test, rebuild the sample. [plugin/README.md](plugin/README.md) is the user
documentation.

## Code

- **Style:** Google Python Style Guide, with ruff in place of Black: single
  quotes, 80 columns, one import per line, Google docstrings. The config is in
  `pyproject.toml`. Type hints everywhere. The C++ sample uses Google style
  through clang-format.
- **Don't drift.** Change only what the task needs. Do not reformat, rename or
  edit comments elsewhere.
- **Unjustified complexity is a defect:** generality without a current
  consumer, unused configurability, guards without a real trigger. The fix is
  deletion. Code that a real IDA spelling cannot reach goes too: "if it cannot
  be there, it can go".
- **Internal APIs trust their callers.** Enforce an invariant with an assert or
  a plain error, never with defensive machinery.

## Comments and docstrings

- Comments state only a non-obvious constraint the code can't express, in a
  short sentence or a few bullets. Delete a comment that restates the code,
  narrates the algorithm or argues a design. Do not shorten it.
- A module docstring opens with one summary line: what the module holds. A
  short paragraph may follow, for what no single function shows: how the parts
  work together, or when to use the module.
- A class docstring says what an instance is. Many private helpers need none.
- Describe the current code, never its history: no earlier behaviour, review
  findings or branch names.
- Write in the style of ASD-STE100 Simplified Technical English, without its
  dictionary:
  - One idea per sentence, at most 25 words.
  - Active voice. Use the passive only when the actor is unknown.
  - Simple present, past or future. No "has been" or "is being".
  - Subject and verb first.
  - Keep articles and verbs ("Returns None if…", not "None unset").
  - At most three nouns in a row.
  - No "-ing" forms except in technical names.
  - No semicolons. Use two sentences or a list.
  - One term for one thing. A pronoun needs one clear referent.

## Documentation

- READMEs are usage references with runnable examples, wrapped at 80 columns.
- READMEs list no rare edge cases. A limitation that users meet in normal use
  gets one sentence. Name rarer ones in the PR or an issue.
- A change that alters behaviour, a setting or a workflow updates the READMEs
  and `ida-plugin.json` in the same change.

## Design rules

- **Name input:** the splitter (`names.py`) reads only names as IDA's own
  demangler and its `goodname.cfg` rules print them. Spellings from `c++filt`,
  or typed by a user, are out of scope: no code, fixture or finding rests on
  them.
- **The tests guard `names.py`.** A test row pins every piece of the splitter.
  There are no corpus runs per change.
- **Report IDA defects to Hex-Rays** instead of working around them. An
  example is the goodname rules that switch off process-wide after one hard
  input. A constraint of IDA's API that the plugin must respect gets a comment
  that names it.
- **A database the plugin never acts on stays unmodified.** The plugin writes
  the folder hooks status only when it changes.
- **Nothing IDA holds may reference the plugmod:** action handlers, UI hooks or
  processor hooks. Its release at database close unhooks everything and
  unregisters the actions. Bound plugmod methods once leaked hooks into the
  next database.

## Testing and probing

- Probe IDA only with a private `IDAUSR` that holds a licence copy, never with
  `~/.idapro`. Also give it a private `TMPDIR`: a crash dump in `$TMPDIR/ida`
  blocks the next GUI start.
- idalib has no menus or UI timers. Check menu actions and other UI behaviour
  with a GUI probe (`ida -A -S<script>`).
