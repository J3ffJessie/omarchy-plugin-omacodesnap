// The preview's secret check: looks for text that is probably a credential
// and reports what kind and on which line, so the preview can ask for a
// second press before copying or saving.
//
// It is advisory. It never changes the text, a finding never carries the
// value that triggered it, and an empty result means "nothing recognised",
// not "safe".
//
// Every quantifier below that can restart at many positions is bounded, or
// anchored by a lookbehind so it cannot restart inside its own match: a line
// can be megabytes long (only the line *count* is capped) and this runs
// before the preview opens.
//
// Pure ES module: no I/O, no network, no Qt.

/** Tokens recognisable by their own prefix. `needsDigit` rejects prose-like matches. */
const TOKENS = [
  { type: "AWS access key", re: /(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])/g },
  { type: "GitHub token", re: /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{36,255})/g },
  { type: "GitLab token", re: /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{20,255}/g },
  { type: "Slack token", re: /(?<![A-Za-z0-9_])(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{10,255}/g, needsDigit: true },
  { type: "Slack webhook", re: /(?<![A-Za-z0-9_])hooks\.slack\.com\/(?:services|workflows)\/[A-Za-z0-9_/-]{20,255}/g },
  { type: "Stripe key", re: /(?<![A-Za-z0-9_])(?:(?:sk|rk)_(?:live|test)_|whsec_)[A-Za-z0-9]{16,255}/g },
  { type: "Anthropic key", re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,255}/g },
  { type: "OpenAI key", re: /(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,255}|[A-Za-z0-9]{32,255})/g },
  { type: "Google API key", re: /(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g },
  { type: "npm token", re: /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g },
  { type: "PyPI token", re: /(?<![A-Za-z0-9_])pypi-[A-Za-z0-9_-]{40,512}/g },
  { type: "SendGrid key", re: /(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,128}/g },
  { type: "Hugging Face token", re: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,255}/g },
];

const JWT = /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{5,4096})\.[A-Za-z0-9_-]{5,16384}\.[A-Za-z0-9_-]{5,2048}/g;
const URL_PASSWORD = /(?<=[A-Za-z0-9+.-]):\/\/[^\s:@/"'`<>]{0,128}:([^\s@/"'`]{1,256})@/dg;
const BEARER = /(?<![A-Za-z0-9_])Bearer\s{1,4}([A-Za-z0-9._~+/-]{20,4096})/dgi;

// `Password=...` in a connection string: only alongside another key=value
// pair, so a lone `password=x` in code or prose is left to the rule below.
const PAIR_PASSWORD = /(?<![A-Za-z0-9_.$])(?:password|pwd|accountkey|sharedaccesskey)\s{0,2}=\s{0,2}([^\s;"'`,&]{4,256})/dgi;
const PAIR_BEFORE = /[A-Za-z][\w -]{0,40}=[^\s;"'`,()=]{1,256}[;&\s]\s{0,2}(?:--)?$/;
const PAIR_AFTER = /^[;&\s]\s{0,2}(?:--)?[A-Za-z][\w -]{0,40}=[^\s=]/;
const PAIR_CONTEXT = 340;

const QUOTED = "\"((?:[^\"\\\\]|\\\\.){1,512})\"|'((?:[^'\\\\]|\\\\.){1,512})'|`((?:[^`\\\\]|\\\\.){1,512})`";
// name, an optional closing quote/bracket (`"key":`, `x["key"] =`, `key[] =`),
// an optional type annotation, an assignment operator, a quoted literal.
const QUOTED_ASSIGNMENT = new RegExp(
  "(?<![\\w$-])([A-Za-z_$][\\w$-]{0,100})(?![\\w$-])[\"'`]?(?:\\[?\\])?\\s{0,20}" +
    "(?::\\s{0,3}&?[A-Za-z][\\w.<>|]{0,40}\\s{0,3}=(?![=>])|=>|:=|[=:](?![=:]))\\s{0,20}" +
    "[bBrRuUfF@]{0,2}(?:" + QUOTED + ")",
  "dg",
);
const BARE_ASSIGNMENT =
  /^\s{0,400}(?:(?:export|set|ENV|ARG|-)\s{1,8})?["']?([A-Za-z_][\w.-]{0,100})["']?\s{0,20}[=:]\s{0,20}([^\s"'`#,;()[\]{}<>$]{8,512})(?:\s{1,20}#.*)?\s{0,20}$/d;

const KEY_MARKER = /-----(BEGIN|END) [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;
const KEY_HEADER = /^\W{0,8}(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset)\s{0,4}:/i;
const KEY_BODY = /^[A-Za-z0-9+/]{32,}={0,2}$/;
/** How far from a marker to look for key material: non-blank lines, and characters on the marker's own line. */
const KEY_BODY_DISTANCE = 6;
const KEY_BODY_REACH = 1000;

const PASSWORD_WORDS = new Set(["password", "passwd", "pwd", "passphrase"]);
const SECRET_WORDS = new Set(["secret", "token", "credential", "credentials"]);
const KEY_QUALIFIERS = new Set(["api", "access", "private", "secret", "encryption", "signing", "account"]);
/** Names written as one lower-case word: `dbpassword`, `apikey`. */
const JOINED_PASSWORD = /(?:password|passwd|passphrase)$/;
const JOINED_SECRET = /(?:apikey|accesskey|privatekey|secretkey|encryptionkey|signingkey|accountkey|clientsecret|authtoken|accesstoken)$/;

const PLACEHOLDER_WORDS = new Set([
  "password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "changeme", "change_me", "change-me", "example",
  "test", "null", "none", "nil", "undefined", "true", "false", "string", "text", "hidden", "redacted", "placeholder", "required", "optional",
]);
const PLACEHOLDER_SHAPES = [
  /example/i,
  /^your(?:[_\W]|[A-Z])/i,
  /^<.*>$/,
  /\$[{(]/,
  /^\$[A-Za-z_]\w*$/,
  /^%\w+%$/,
  /\{\{/,
  /\{[A-Za-z_][\w.]{0,64}\}/,
  /^%[a-z]$|%\([^)]{0,64}\)s/,
  /\.\.\.|…/,
  /x{4}|\*{4}/i,
];

const squash = (value) => value.toLowerCase().replace(/[^a-z0-9]/g, "");
const hasLetterAndDigit = (value) => /[A-Za-z]/.test(value) && /[0-9]/.test(value);

function isPlaceholder(value, name = "") {
  if (PLACEHOLDER_WORDS.has(value.toLowerCase())) return true;
  if (name !== "" && squash(value) === squash(name)) return true;
  return PLACEHOLDER_SHAPES.some((shape) => shape.test(value));
}

/**
 * What an identifier's *ending* says it holds: "password", "secret", or
 * null. The ending is what matters: `db_password` holds one, while
 * `passwordField`, `tokenType` and `TOKEN_URL` do not.
 */
function classifyName(name) {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .map((word) => word.replace(/\d+$/, ""))
    .filter((word) => word !== "");
  if (words.length === 0) return null;

  const last = words[words.length - 1];
  const previous = words[words.length - 2];
  if (PASSWORD_WORDS.has(last) || JOINED_PASSWORD.test(last) || (last === "pass" && words.length > 1)) return "password";
  if (SECRET_WORDS.has(last) || JOINED_SECRET.test(last)) return "secret";
  if (last === "key" && KEY_QUALIFIERS.has(previous)) return "secret";
  if (words.slice(-3).join(" ") === "secret key base") return "secret";
  return null;
}

function looksLikeSecretValue(kind, value, name, quoted) {
  if (/\s/.test(value) || isPlaceholder(value, name)) return false;
  if (kind === "secret") return value.length >= 12 && hasLetterAndDigit(value) && !/:\/\/|^arn:/.test(value);
  if (quoted) return value.length >= 6;
  // `PWD=/home/me` is the shell's working directory; `a.b.c` is a reference.
  return value.length >= 8 && hasLetterAndDigit(value) && !/^[/~]/.test(value);
}

function isJwtHeader(segment) {
  try {
    const header = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    return typeof header === "object" && header !== null && typeof header.alg === "string";
  } catch {
    return false;
  }
}

/** True for a line of key material, ignoring the quoting, `+`, `\n` and comment marks around it. */
function isKeyBody(line) {
  return line.split(/\\[rn]|\s+/).some((part) => KEY_BODY.test(part.replace(/^["'`#*>/]+(?=[A-Za-z0-9])|["'`,;)\\]+$/g, "")));
}

/** One finding per key block: at its BEGIN, or at its END when the selection starts partway through. */
function findPrivateKeys(lines, add) {
  // Each line is examined as key material at most once, however many
  // markers sit near it.
  const bodies = new Map();
  const isBodyLine = (i) => {
    if (!bodies.has(i)) bodies.set(i, isKeyBody(lines[i]));
    return bodies.get(i);
  };
  // Key material on a nearby line, after a BEGIN (`step` 1) or before an END (`step` -1).
  const hasBodyNearby = (index, step) => {
    let seen = 0;
    for (let i = index + step; i >= 0 && i < lines.length && seen < KEY_BODY_DISTANCE; i += step) {
      if (lines[i].trim() === "" || KEY_HEADER.test(lines[i])) continue;
      if (lines[i].includes("-----")) return false;
      if (isBodyLine(i)) return true;
      seen++;
    }
    return false;
  };

  let open = false;
  lines.forEach((line, i) => {
    const markers = [...line.matchAll(KEY_MARKER)];
    markers.forEach((match, m) => {
      const from = match.index + match[0].length;
      if (match[1] === "BEGIN") {
        const until = Math.min(markers[m + 1]?.index ?? line.length, from + KEY_BODY_REACH);
        open = isKeyBody(line.slice(from, until)) || (m === markers.length - 1 && hasBodyNearby(i, 1));
        if (open) add("private key", i);
      } else {
        const since = Math.max(m > 0 ? markers[m - 1].index : 0, match.index - KEY_BODY_REACH);
        if (!open && (isKeyBody(line.slice(since, match.index)) || (m === 0 && hasBodyNearby(i, -1)))) add("private key", i);
        open = false;
      }
    });
  });
}

/** `isQuoted(index)` for non-decreasing indexes: whether that position is inside a string literal. */
function quoteTracker(line) {
  let position = 0;
  let quote = "";
  return (index) => {
    for (; position < index; position++) {
      const ch = line[position];
      if (ch === "\\") position++;
      else if (quote === "" && (ch === '"' || ch === "'" || ch === "`")) quote = ch;
      else if (ch === quote) quote = "";
    }
    return quote !== "";
  };
}

/** Call `claim(type, start, end)` for each likely credential in one line, most specific rules first. */
function scanLine(line, claim) {
  for (const { type, re, needsDigit } of TOKENS) {
    for (const match of line.matchAll(re)) {
      if (needsDigit && !/[0-9]/.test(match[0])) continue;
      if (!isPlaceholder(match[0])) claim(type, match.index, match.index + match[0].length);
    }
  }

  for (const match of line.matchAll(JWT)) {
    if (isJwtHeader(match[1])) claim("JWT", match.index, match.index + match[0].length);
  }

  for (const match of line.matchAll(URL_PASSWORD)) {
    if (!isPlaceholder(match[1])) claim("password in a URL", ...match.indices[1]);
  }

  const isQuoted = quoteTracker(line);
  for (const match of line.matchAll(PAIR_PASSWORD)) {
    const value = match[1];
    const [start, end] = match.indices[1];
    if (isPlaceholder(value)) continue;
    // Outside a string literal this may be code (`password=read(x)`), so ask for more.
    if (!isQuoted(start) && (/[()[\]{}]/.test(value) || value.length < 6 || !hasLetterAndDigit(value))) continue;
    const before = line.slice(Math.max(0, match.index - PAIR_CONTEXT), match.index);
    if (PAIR_BEFORE.test(before) || PAIR_AFTER.test(line.slice(end, end + PAIR_CONTEXT))) {
      claim("password in a connection string", start, end);
    }
  }

  for (const match of line.matchAll(BEARER)) {
    if (hasLetterAndDigit(match[1]) && !isPlaceholder(match[1])) claim("bearer token", ...match.indices[1]);
  }

  const claimAssignment = (name, value, span, quoted) => {
    const kind = classifyName(name);
    if (kind !== null && looksLikeSecretValue(kind, value, name, quoted)) {
      claim(kind === "password" ? "password" : "secret value", ...span);
    }
  };
  for (const match of line.matchAll(QUOTED_ASSIGNMENT)) {
    const group = [2, 3, 4].find((i) => match[i] !== undefined);
    claimAssignment(match[1], match[group], match.indices[group], true);
  }
  const bare = BARE_ASSIGNMENT.exec(line);
  if (bare && !/^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$/.test(bare[2])) {
    claimAssignment(bare[1], bare[2], bare.indices[2], false);
  }
}

/**
 * Likely credentials in `text`, as `[{ type, line }]` in line order: `type`
 * is a fixed label from this file, `line` is 1-based and matches the
 * preview's gutter. At most one finding per type and line. A match that
 * overlaps an earlier, more specific one is dropped; a separate secret on
 * the same line is not.
 */
export function findSecrets(text) {
  const lines = text.split("\n").map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line));
  const found = new Map();
  const add = (type, index) => found.set(`${index} ${type}`, { type, line: index + 1 });

  findPrivateKeys(lines, add);
  lines.forEach((line, i) => {
    let claimed = null;
    scanLine(line, (type, start, end) => {
      claimed ??= new Uint8Array(line.length);
      if (claimed.subarray(start, end).includes(1)) return;
      claimed.fill(1, start, end);
      add(type, i);
    });
  });

  return [...found.values()].sort((a, b) => a.line - b.line);
}

const MAX_LISTED = 3;

/**
 * The check as the preview consumes it: `{ ok, findings, summary }`, with
 * `summary` the sentence to show. If the scan itself fails the snap still
 * opens, but `ok` is false and the preview asks for confirmation as if
 * something had been found; a check that did not run must not look like
 * one that found nothing. `scan` is injectable for tests.
 */
export function checkSecrets(text, scan = findSecrets) {
  let findings;
  try {
    findings = scan(text);
  } catch {
    return { ok: false, findings: [], summary: "The check for secrets could not run on this snap" };
  }
  if (findings.length === 0) return { ok: true, findings, summary: "" };

  const listed = findings.slice(0, MAX_LISTED).map(({ type, line }) => `${type} (line ${line})`);
  if (findings.length > MAX_LISTED) listed.push(`+${findings.length - MAX_LISTED} more`);
  const count = findings.length === 1 ? "1 possible secret" : `${findings.length} possible secrets`;
  return { ok: true, findings, summary: `${count}: ${listed.join(", ")}` };
}
