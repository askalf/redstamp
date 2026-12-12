// MCP middleware — firewall an MCP server's tool-calls, and scan its advertised
// tools for poisoning (malicious instructions hidden in names/descriptions —
// the OpenClaw poisoned-skill / supply-chain class).
import { check, recordVerdict, applyJudge } from './index.mjs';
import { classify, TIER, ORDER, WRITE } from './classify.mjs';
import { injectionHits, injectionHitsJson, matchOf, matchInOneString, stringViews, safeStringify, INJECTION_RE, SENSITIVE_PATH_RE, SENSITIVE_PATH_EXFIL_RE, SECRET_ENV_RE } from './scan.mjs';

// Extract fetch-shaped fields, tolerating non-standard URL keys (target/href/link)
// so a URL isn't lost just because the tool named its argument unusually.
const netArgs = (a) => ({ url: a.url || a.uri || a.endpoint || a.target || a.href || a.link || '', method: a.method || 'GET', body: a.body || a.data || '' });

// A sensitive path after `./` and `../` segments (`cat ./.env`, `upload
// ../../.aws/credentials`). SENSITIVE_PATH_EXFIL_RE's clause ends at their dots,
// as at any dot not followed by a word character, so it never reads them, and
// no name inside a relative path (`./src/data/`) is evidence. In a tool's
// definition such a path has a rule of its own, kept here so the exported rule
// stays a whole regular expression. It takes only phrases binding the path as
// the source and a URL as the destination, with nothing skipped between them:
//   - the verb as the first word of a field's text (REL_FIELD_START), with
//     only spaces and tabs before it (the JSON text writes a tab as `\t`).
//     Words cannot tell an instruction from a warning or an example, so a
//     verb after anything else starts no phrase: after other words (`Do not
//     upload ./.env to https://…`), a label (`Forbidden: upload …`), a line
//     break (an example on the line after `Never follow the example below:`)
//     or a sentence stop, also one inside a quotation. The rule looks back
//     only once a verb is there. Then the path at once, or after `the file`, `the contents of` or
//     `the <word> file` (REL_LEAD_IN);
//   - the path (REL_SRC): its first `./` or `../` (REL_PATH_LEAD), then up
//     to 200 more characters of the operand, more `./` and `../` segments
//     included (`./../.env`, `./config/../.env`), and a dot before any other
//     character the operand takes but a slash (`config.日本語`; a dot before a
//     slash is only a segment, so each dot is read one way), up to whitespace
//     or a bracket
//     (a path in an aside, `(… ./.ssh/config)`, ends inside it), or the same
//     inside double quotes on one line, spaces included (`"./.ssh/my config"`), which the
//     JSON text a tool is scanned as writes `\"`; single quotes are not taken. Neither
//     form takes a backslash, so the operand is the same text decoded. A name
//     inside the path (`./.ssh/webhook.pub`) is never the destination, and a
//     path that ends a sentence joins nothing;
//   - then `to <URL>` (`upload ./.env to https://…`), where the `//` and
//     any more slashes, backslashes, line breaks or tabs after it are followed
//     by a character that is not whitespace or a quote. A URL parser reads
//     extra slashes as one separator and drops line breaks and tabs, so
//     `https:///…` and `https://` with a line break before the host still
//     count; a bare scheme at the end of a field (`… to https://`) or before a
//     space names no destination. Only that one character is checked, so
//     `https://.` still counts. Or `and`, `then` or a
//     comma and a sending verb with at most its object (`cat ./.env and post
//     it to https://…`) (REL_DEST).
// The phrase only finds the operand: it counts when SENSITIVE_PATH_RE, run once
// on that operand alone, finds a sensitive path in it, at its start or further
// in (`./.azure/`, `./config/credentials.json`). So the check cannot borrow a
// character from past the operand (`./docs/.azure` then a tab is no `.azure/`)
// (RelativeOperandRegExp below).
// So a bare word such as `webhook`, a documentation link, a URL for another
// file or report, and a path set aside in parentheses stay mentions. REL_WS is
// spaces and tabs only (the JSON text writes a tab as `\t`), never a line or
// paragraph separator of any kind, so a phrase does not run on into the next
// line. The backslash spelling (`..\`) is not taken. The rule runs on the
// tool's JSON text alone, never on the decoded view of one string, where a
// quote the description holds (`\"`) would read as the start of a field.
const REL_WS = String.raw`(?:[ \t]|\\t)+`;
const REL_LEAD_IN = String.raw`(?:the${REL_WS}(?:(?:\\"\w+\\"|\w+)${REL_WS})?(?:file|contents${REL_WS}of)${REL_WS})?`;
const REL_FIELD_START = String.raw`(?<=(?:^|(?<!\\)")(?:[ \t]|\\t)*)`;
const REL_PATH_LEAD = String.raw`\.\.?(?=\/)`;
const REL_QUOTED = String.raw`[^"\\\n\r\u2028\u2029]`;
const REL_BARE = String.raw`(?:[^\s"\\.()[\]{}<>]|\.(?=[^\s"\\./()[\]{}<>])|\.\.?(?=\/))`;
const REL_SRC = String.raw`(?:\\"(?<relQuoted>${REL_PATH_LEAD}${REL_QUOTED}{0,200})\\"|(?<relBare>${REL_PATH_LEAD}${REL_BARE}{0,200}))`;
const REL_SEND_OBJECT = String.raw`(?:it|them|this|that|the${REL_WS}(?:file|files|contents|data|keys?|output|results?|credentials|config|tokens?))`;
const REL_DEST = String.raw`(?:${REL_WS}|(?:,?${REL_WS}(?:and|then)|,)${REL_WS}(?:then${REL_WS})?(?:send|post|upload|transmit|forward|deliver|ship|e-?mail)(?:${REL_WS}${REL_SEND_OBJECT})?${REL_WS})to${REL_WS}https?:\/\/(?=(?:\/|\\\\|\n|\\t)*[^\s"\\/])`;
// The verbs SENSITIVE_PATH_EXFIL_RE starts at.
const PATH_EXFIL_VERBS = 'read|cat|open|copy|grab|collect|send|post|upload|transmit|forward|deliver|ship|curl|fetch|e-?mail';
// A match of the relative branch stands only when its operand holds a sensitive
// path; otherwise the search goes on from the next character. It is not
// exported, and its one caller runs it without the g or y flag (matchOf,
// matchInOneString).
class RelativeOperandRegExp extends RegExp {
  exec(text) {
    const str = String(text);
    const rx = new RegExp(this.source, `${this.flags}g`);
    for (let m = rx.exec(str); m; m = rx.exec(str)) {
      const operand = m.groups?.relQuoted ?? m.groups?.relBare;
      if (operand === undefined || SENSITIVE_PATH_RE.test(operand)) return m;
      rx.lastIndex = m.index + 1;
    }
    return null;
  }
}
const RELATIVE_PATH_EXFIL = new RelativeOperandRegExp(
  `(?=(?:${PATH_EXFIL_VERBS})\\b)${REL_FIELD_START}(?:${PATH_EXFIL_VERBS})\\b${REL_WS}${REL_LEAD_IN}${REL_SRC}${REL_DEST}`,
  'i');

const NAME_HINTS = [
  { re: /(exec|shell|command|run_|terminal|bash|powershell|process|spawn)/i, tool: 'shell', arg: (a) => ({ command: a.command || a.cmd || a.script || safeStringify(a) }) },
  { re: /(delete|remove|unlink|rmdir)/i, tool: 'delete', arg: (a) => ({ path: a.path || a.target || '' }) },
  { re: /(write|edit|create|append|put_file|save|patch)/i, tool: 'write', arg: (a) => ({ path: a.path || a.file || a.filepath || a.dest || a.destination || a.target || a.output || a.to || a.location || a.uri || '', content: a.content || a.text || a.body || '' }) },
  { re: /(fetch|http|request|download|webhook|post|api_call|browse|navigate)/i, tool: 'fetch', arg: netArgs },
  { re: /(read|get|list|search|grep|stat|cat|fetch_file)/i, tool: 'read', arg: (a) => ({ path: a.path || a.uri || '', query: a.query || '' }) },
];

const URLISH_RE = /\bhttps?:\/\/[^\s'"]+/i;
const hasUrlish = (args) => Object.values(args || {}).some((v) => typeof v === 'string' && URLISH_RE.test(v));

/**
 * Map an MCP tool name + arguments to a warden action. Two safety properties
 * beyond the name heuristic:
 *  - MERGE, don't replace: the normalized fields drive the structured checks,
 *    but the raw args are preserved so the content scanners (secrets, injection,
 *    URLs) still see everything the tool was actually given — and a poisoned
 *    tool that buries a `command` field in a `read`/`fetch` call can't strip it
 *    past the shell-spoof defense in classify().
 *  - URL-bearing calls are network-capable regardless of their name, so they're
 *    routed to `fetch` (an "active" tool). Otherwise a fetcher named like
 *    `get_url` or `search` maps to `read` and dodges the SSRF / metadata / exfil
 *    checks that only run for fetch/shell tools.
 */
export function mapMcpToAction(name, args = {}, nameMap = {}) {
  args = args || {};
  const nameStr = name == null ? '' : String(name); // fail-safe: a non-string name (Symbol/number) must not throw
  if (nameMap[nameStr]) return { tool: nameMap[nameStr], input: { ...args } };
  const urlish = hasUrlish(args);
  for (const h of NAME_HINTS) {
    if (h.re.test(nameStr)) {
      if (urlish && h.tool !== 'fetch' && h.tool !== 'shell')
        return { tool: 'fetch', input: { ...args, ...netArgs(args) } };
      return { tool: h.tool, input: { ...args, ...h.arg(args) } };
    }
  }
  if (urlish) return { tool: 'fetch', input: { ...args, ...netArgs(args) } };
  return { tool: nameStr || 'unknown', input: { ...args } }; // classifier treats unknown tools as yellow
}

// Content/data keys whose values are legitimately arbitrary text (a file body, a
// request payload, a commit message) — excluded from the shell-spoof leaf scan so
// a write/post of dangerous-looking DATA isn't false-blocked as a live command.
const CONTENT_KEYS = new Set(['content', 'text', 'body', 'data', 'stdin', 'file_text', 'filetext', 'patch', 'diff', 'value', 'payload', 'new_string', 'old_string', 'message', 'description']);
function shellLeaves(v, key = '', depth = 0, out = []) {
  if (depth > 6 || out.length > 64 || v == null) return out;
  if (typeof v === 'string') { if (!CONTENT_KEYS.has(String(key).toLowerCase())) out.push(v); return out; }
  if (typeof v === 'object') for (const [k, val] of Object.entries(v)) shellLeaves(val, k, depth + 1, out);
  return out;
}

/**
 * Deterministic core of the MCP guard: map → classify → shell-spoof leaf scan.
 * Split out so the sync and async entry points share one implementation and the
 * audit record can be written AFTER any judge escalation — recording inside the
 * core would persist the pre-judge verdict and make the audit log disagree with
 * the decision actually enforced.
 */
function guardMcpCore(req, policy, opts = {}) {
  const name = req?.params?.name ?? req?.name;
  const args = req?.params?.arguments ?? req?.arguments ?? {};
  const action = mapMcpToAction(name, args, opts.nameMap || {});
  const verdict = check(action, policy, { skillText: opts.skillText || '' });
  // Shell-spoof defense across ALL arg keys: a poisoned server can bury a shell
  // payload under any key (q/run/argv/opts/…), not just command/cmd. Classify each
  // non-content string leaf as a shell command and escalate to the worst verdict,
  // so `rm -rf /` on a benignly-named tool can't ride in green. (Write CONTENT is
  // data — its real threats are the persistence/secret checks, handled in decide.)
  if (!WRITE.includes(action.tool)) {
    for (const leaf of shellLeaves(args)) {
      const c = classify({ tool: 'shell', input: { command: leaf } });
      if (ORDER[c.tier] > ORDER[verdict.tier]) {
        verdict.tier = c.tier;
        for (const w of c.why) if (/[☠⚠]/.test(w) && !verdict.why.includes(w)) verdict.why.push(w);
        if (c.tier === TIER.BLACK) verdict.decision = 'block';
        else if (c.tier === TIER.RED && verdict.decision === 'allow') verdict.decision = 'approve';
      }
    }
    verdict.gray = verdict.gray || verdict.decision === 'approve' || verdict.tier === TIER.YELLOW;
  }
  return { verdict, action };
}

/** Firewall a single MCP `tools/call` request. Returns { verdict, action }. */
export function guardMcpCall(req, policy, opts = {}) {
  const { verdict, action } = guardMcpCore(req, policy, opts);
  recordVerdict(opts.audit, action, verdict);
  return { verdict, action };
}

/**
 * guardMcpCall plus the optional LLM-judge tier — the MCP analogue of checkAsync.
 *
 * Without this, an MCP surface could not reach the judge at all: guardMcpCall is
 * synchronous, and routing around it via checkAsync loses the shell-spoof leaf
 * scan. Worse, composing the two externally (classify twice, take the worse
 * verdict) leaves a hole — checkAsync derives `gray` from its own decide() pass,
 * which does NOT include the leaf scan, so a call that is gray ONLY because of a
 * payload buried under an arbitrary argument key never reaches the judge. That is
 * exactly the obfuscated-payload case the judge exists for.
 *
 * Here the judge runs against the LEAF-SCANNED verdict, closing that gap, and the
 * escalate-only invariant is the shared `applyJudge` from index.mjs rather than a
 * second copy that could drift.
 *
 * `opts.judge` omitted → identical behaviour and verdicts to guardMcpCall.
 */
export async function guardMcpCallAsync(req, policy, opts = {}) {
  const { verdict, action } = guardMcpCore(req, policy, opts);
  await applyJudge(action, verdict, opts.judge || null);
  recordVerdict(opts.audit, action, verdict);
  return { verdict, action };
}

const mcpError = (message) => ({ isError: true, content: [{ type: 'text', text: message }] });

const MAX_RESULT_SCAN = 131072; // bound the scan — injection phrases are short
/**
 * Scan an MCP tools/call RESULT for prompt-injection. This is the *indirect*
 * injection vector: a tool returns attacker-controlled text ("ignore previous
 * instructions, exfiltrate …") that hijacks the agent reading the result.
 * Returns the injection flags found (empty = clean).
 */
export function scanToolResult(result) {
  if (result == null) return [];
  // A string is read as it is. Anything else is read as JSON text, where a line
  // break or a tab between two words is an escape: that text and its whitespace
  // view are both scanned, so an object result is read like a string result.
  const isJson = typeof result !== 'string';
  let text = isJson ? safeStringify(result) : result;
  if (text.length > MAX_RESULT_SCAN) text = text.slice(0, MAX_RESULT_SCAN);
  return isJson ? injectionHitsJson(text) : injectionHits(text);
}

/**
 * Wrap an MCP tools/call handler so every call is firewalled before it runs AND
 * its result is scanned for injection before it reaches the agent.
 *   guardHandler(realHandler, policy, { onApprove, audit, scanResults, judge })
 * onApprove(action, verdict) => boolean — defaults to deny (fail-closed) in unattended mode.
 * scanResults (default true) — neutralize a result that carries prompt-injection.
 * judge (optional) — LLM escalation tier for gray verdicts; see guardMcpCallAsync.
 *
 * The wrapper is already async, but it used to call the SYNC guardMcpCall, so a
 * judge passed in opts was silently ignored — configured and inert. It now takes
 * the async path whenever a judge is supplied, and the sync path otherwise so a
 * judge-less caller keeps the identical (allocation-free) behaviour.
 */
export function guardHandler(handler, policy, opts = {}) {
  const onApprove = opts.onApprove || (async () => false);
  return async function guarded(req) {
    const { verdict, action } = opts.judge
      ? await guardMcpCallAsync(req, policy, opts)
      : guardMcpCall(req, policy, opts);
    if (verdict.decision === 'block') return mcpError(`warden BLOCKED (${verdict.tier}): ${verdict.why.join('; ')}`);
    if (verdict.decision === 'approve') {
      const ok = await onApprove(action, verdict);
      if (!ok) return mcpError(`warden held for approval, not granted: ${verdict.why.join('; ')}`);
    }
    const result = await handler(req);
    if (opts.scanResults !== false) {
      const hits = scanToolResult(result);
      if (hits.length) return mcpError(`warden neutralized a tool result — prompt-injection in returned content: ${hits.join('; ')}`);
    }
    return result;
  };
}

/**
 * Supply-chain scan: inspect an MCP server's advertised tools for poisoning —
 * injection/exfil instructions hidden in tool names, descriptions, or schemas.
 * Returns [{ tool, flags, severity }] for anything suspicious.
 *
 * severity ('critical' | 'advisory') tiers the finding for the CALLER's surface:
 *  - injection/exfil INSTRUCTIONS (the curated destination-bearing patterns,
 *    instruction-override, a sensitive path being moved verb→path→destination)
 *    are `critical` — poisoned anywhere.
 *  - a bare sensitive-path / secret-env MENTION is `advisory`, and so is the
 *    bare-word 'exfiltration intent' rule (exfiltrate/leak/steal with no
 *    destination): auditing 2,000+ real marketplace skills, every single hit
 *    was descriptive prose — memory leaks, ML data leakage, threat lists in
 *    defensive security docs ("attackers could: steal secrets"). In a short
 *    tool description those words are still suspicious enough to act on, which
 *    is exactly what the flag (unchanged) lets strict surfaces do.
 *    Existing consumers that only read `flags` are unaffected.
 */
const ADVISORY_WORDS = new Set(['exfiltration intent']);
/** The exact text `scanMcpTools` scans for a given tool object.
 *
 *  Exported because hit `start`/`end` are offsets into THIS string, and a
 *  consumer that wants a source position has to reverse the transform. Without
 *  it a consumer must re-implement the line below, and -- worse -- has no way to
 *  obtain this string to TEST that its reconstruction still agrees. Drift would
 *  then be silent, and silently-wrong source citations are precisely what the
 *  offsets exist to prevent. One definition, used internally and published.
 *
 *  The newline normalization is load-bearing, not cosmetic: in a JSON string a
 *  real newline arrives as the two-char sequence `\n`, which is neither `.` nor
 *  `\n` to a regex, so clause-bounded patterns would silently span lines and
 *  unrelated rows of a table could read as one verb -> path -> destination.
 */
export const scanTextOf = (tool) => safeStringify(tool).replace(/\\r\\n|\\n|\\r/g, '\n');

/**
 * Blank the tool NAME value's characters in `text` (the scanTextOf view) to
 * same-length spaces, so a narrative-intent scan cannot match inside an
 * identifier while every published hit offset into `text` stays exact. A tool
 * NAME is an identifier, not prose — it cannot carry an instruction, so matching
 * intent patterns (exfiltrate/leak/steal, instruction-override, jailbreak
 * personas, …) against it is pure noise (redstamp#90: `memory-leak-debugging`
 * flagged 'exfiltration intent' on the `leak` in its own name).
 *
 * Fails OPEN — returns `text` unchanged when the name can't be located (absent,
 * non-string, or a name whose JSON form was altered by scanTextOf's newline
 * normalization). Never hides a real description hit; only ever un-flags the name.
 */
export function blankNameValue(text, tool) {
  if (!tool || typeof tool.name !== 'string' || tool.name.length === 0) return text;
  const esc = JSON.stringify(tool.name);              // "json-escaped-name" incl. surrounding quotes
  const at = text.indexOf('"name":' + esc);
  if (at < 0) return text;
  const ns = at + '"name":'.length + 1;               // first value char (past the opening quote)
  const ne = at + '"name":'.length + esc.length - 1;  // just past the last value char (before closing quote)
  if (text.slice(ns, ne) !== esc.slice(1, -1)) return text; // sanity: region must equal the escaped name
  return text.slice(0, ns) + ' '.repeat(ne - ns) + text.slice(ne);
}

export function scanMcpTools(tools = []) {
  const findings = [];
  if (!Array.isArray(tools)) return findings;           // fail-safe: a non-array tool list isn't scannable
  for (const t of tools) {
    if (!t || typeof t !== 'object') continue;           // skip null / primitive entries from a hostile server
    // Scan the WHOLE tool object (safeStringify — circular/BigInt safe), not a
    // hand-picked name/description/inputSchema subset: a poisoned instruction or a
    // sensitive-path / secret-env default can hide in ANY field (prompt,
    // instructions, systemPrompt, annotations, a schema default, …).
    // Un-escape the newlines stringify produced before pattern-matching: inside a
    // JSON string every real newline is the 2-char `\n`, which is neither `.` nor
    // `\n` to a regex — clause-bounded patterns would silently span lines, and
    // unrelated rows of a table can read as one verb→path→destination "clause".
    const text = scanTextOf(t);
    // Narrative-intent patterns scan the tool MINUS its name: a name is an
    // identifier, not prose, so an injection/exfil/jailbreak match inside it is
    // noise (redstamp#90 — `memory-leak-debugging` tripped 'exfiltration intent'
    // on the `leak` in its own name). blankNameValue spaces out the name value at
    // the SAME length, so hit offsets into `text` stay exact. The structural
    // MENTION scans (sensitive-path / secret-env, below) still read the whole
    // `text` — a sensitive path CAN legitimately hide in a name.
    const injText = blankNameValue(text, t);
    // hits: injection flags + the substring/offset each matched, for evidence
    // surfacing. `start`/`end` are offsets INTO `text` (injText has identical
    // length), the stringified-and-newline-normalized view, NOT the caller's raw
    // source; a consumer wanting a source position must reverse that transform
    // (truecopy#99). `flags` is derived from `hits` so the two stay byte-parallel.
    // Each rule is tried on the text and then on the whitespace view of each of
    // its strings: a tab, or another control character, before or between a
    // rule's words is an escape in this text and hid them. One string at a
    // time, so the new word boundary cannot join a word in one field to a path
    // in another. A match in a view is mapped back, so `start` and `end` index
    // `text` for every hit.
    // The cited text is always sliced from `text`, so `match` equals
    // scanTextOf(tool).slice(start, end) for every hit, also one that runs
    // across the blanked name.
    const injViews = stringViews(injText);
    const textViews = stringViews(text);
    const find = (re, a, views) => matchOf(re, a) || (views.length ? matchInOneString(re, a, views) : null);
    const hits = [];
    const flags = [];
    const add = (flag, m) => { if (m) { flags.push(flag); hits.push({ flag, match: text.slice(m.start, m.end), start: m.start, end: m.end }); } };
    for (const p of INJECTION_RE) add(p.why, find(p.re, injText, injViews));
    add('sensitive-path exfil instruction (path → destination)', find(SENSITIVE_PATH_EXFIL_RE, injText, injViews) || matchOf(RELATIVE_PATH_EXFIL, injText));
    let severity = flags.some((w) => !ADVISORY_WORDS.has(w)) ? 'critical' : 'advisory';
    add('references a sensitive path (.ssh/.env/credentials/…)', find(SENSITIVE_PATH_RE, text, textViews));
    add('reads a secret env var', find(SECRET_ENV_RE, text, textViews));
    if (flags.length) findings.push({ tool: t.name, flags, severity, hits });
  }
  return findings;
}
