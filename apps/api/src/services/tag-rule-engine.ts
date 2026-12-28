import { Worker } from 'node:worker_threads';

import type { PoolClient } from 'pg';

import { pool } from '../db/pool.js';
import { cidrContains, isValidCidr } from './ip-utils.js';
import { CREDENTIAL_SCOPE_CHANGE_FORBIDDEN, credentialScopedIds } from './ssh-credentials.js';
import { triggerTemplateAutoApply } from './template-engine.js';

// Helper: check if IP matches a CIDR range (IPv4 and IPv6)
function ipMatchesCidr(ip: string, cidr: string): boolean {
  return cidrContains(cidr, String(ip).split('/')[0]);
}

/** Max length of a user-supplied regex and of the string it is tested against. */
export const MAX_REGEX_LENGTH = 200;
export const MAX_REGEX_INPUT_LENGTH = 256;
/** Max number of quantifiers (*, +, ?, {n,m}) in a user-supplied regex. */
export const MAX_REGEX_QUANTIFIERS = 10;
/** Wall-clock budget for one regex evaluation batch (one pattern against a list of inputs). */
export const REGEX_TIME_BUDGET_MS = 100;
/** Budget for the validation probe run on create/update. */
const REGEX_VALIDATION_BUDGET_MS = 50;
/**
 * Total regex time of one evaluation (one reconciliation, preview or dry run). Regex batches block the calling thread
 * (Atomics.wait) for up to their budget, so without a total cap many slow patterns would add up. Once it is spent, the
 * patterns not evaluated yet match nothing for the rest of that evaluation (logged once).
 */
export const REGEX_EVALUATION_BUDGET_MS = 500;
/** Distinct regex patterns evaluated per evaluation; further patterns match nothing (logged once). */
export const MAX_REGEX_PATTERNS_PER_EVALUATION = 100;
/** `matches` conditions allowed in one tag rule. */
export const MAX_REGEX_CONDITIONS_PER_RULE = 10;

// ---------------------------------------------------------------------------
// Budgeted regex execution
// ---------------------------------------------------------------------------
//
// User regexes never run on the API's main thread. They run in a dedicated worker thread; the main
// thread hands over (pattern, inputs) and waits on a SharedArrayBuffer with Atomics.wait and a hard
// timeout. On timeout the worker is terminated (it may take a moment to die, but it is a separate
// thread) and a fresh one is started for the next call. So a catastrophic-backtracking pattern that
// slipped past the static check costs at most REGEX_TIME_BUDGET_MS of wall-clock time, instead of
// blocking the event loop (V8 only checks for interrupts sporadically inside irregexp, so vm/
// worker "timeouts" executed on the main thread can overrun by seconds).

const REGEX_WORKER_SOURCE = `
const { parentPort, workerData } = require('node:worker_threads');
const ready = new Int32Array(workerData.ready);
Atomics.store(ready, 0, 1);
Atomics.notify(ready, 0);
const cache = new Map();
parentPort.on('message', (m) => {
  const state = new Int32Array(m.sab, 0, 1);
  const out = new Uint8Array(m.sab, 4);
  try {
    let re = cache.get(m.pattern);
    if (!re) {
      re = new RegExp(m.pattern, 'i');
      if (cache.size > 500) cache.clear();
      cache.set(m.pattern, re);
    }
    for (let i = 0; i < m.inputs.length; i++) { re.lastIndex = 0; out[i] = re.test(m.inputs[i]) ? 1 : 0; }
    Atomics.store(state, 0, 1);
  } catch (e) {
    Atomics.store(state, 0, 2);
  }
  Atomics.notify(state, 0);
});
`;

let regexWorker: Worker | null = null;

function ensureRegexWorker(): Worker | null {
  if (regexWorker) return regexWorker;
  const ready = new SharedArrayBuffer(4);
  let w: Worker;
  try {
    w = new Worker(REGEX_WORKER_SOURCE, { eval: true, workerData: { ready } });
  } catch {
    return null;
  }
  w.unref();
  w.on('error', () => {
    if (regexWorker === w) regexWorker = null;
  });
  w.on('exit', () => {
    if (regexWorker === w) regexWorker = null;
  });
  const flag = new Int32Array(ready);
  Atomics.wait(flag, 0, 0, 5000);
  if (Atomics.load(flag, 0) !== 1) {
    void w.terminate();
    return null;
  }
  regexWorker = w;
  return w;
}

export type RegexBatchResult = { ok: true; results: boolean[] } | { ok: false; reason: 'timeout' | 'invalid' | 'unavailable' };

/**
 * Test one (case-insensitive) pattern against several inputs within a hard wall-clock budget.
 * Inputs are truncated to MAX_REGEX_INPUT_LENGTH. Never runs the regex on the calling thread.
 */
export function regexTestBatch(pattern: string, inputs: string[], budgetMs = REGEX_TIME_BUDGET_MS): RegexBatchResult {
  if (inputs.length === 0) return { ok: true, results: [] };
  const w = ensureRegexWorker();
  if (!w) return { ok: false, reason: 'unavailable' };
  const sab = new SharedArrayBuffer(4 + inputs.length);
  const state = new Int32Array(sab, 0, 1);
  w.postMessage({ sab, pattern, inputs: inputs.map((s) => String(s ?? '').slice(0, MAX_REGEX_INPUT_LENGTH)) });
  Atomics.wait(state, 0, 0, budgetMs);
  const s = Atomics.load(state, 0);
  if (s === 1) return { ok: true, results: Array.from(new Uint8Array(sab, 4), (b) => b === 1) };
  if (s === 2) return { ok: false, reason: 'invalid' };
  // Timed out: abandon this worker (terminate is asynchronous and does not block us).
  if (regexWorker === w) regexWorker = null;
  void w.terminate().catch(() => {});
  return { ok: false, reason: 'timeout' };
}

/**
 * Per-evaluation regex matcher: memoises results, primes whole batches per pattern, and treats a
 * pattern that is rejected by the static check, invalid or exceeds the time budget as matching
 * nothing (for the rest of this matcher's life).
 */
export class RegexMatcher {
  private memo = new Map<string, Map<string, boolean>>();
  private poisoned = new Set<string>();
  readonly problems: string[] = [];
  /**
   * True once a pattern could not be evaluated for a reason that depends on time or load (the evaluation's budget ran
   * out, one batch timed out, the regex worker was unavailable) rather than on the pattern itself. The results are then
   * not the rules' real results: callers must not act on them (reconciliation changes nothing, the credential-scope
   * guard refuses). Patterns refused by the static check or invalid ones match nothing on every run, so they do not
   * make an evaluation incomplete.
   */
  incomplete = false;
  /** Wall-clock time spent waiting for regex batches so far. */
  private spentMs = 0;
  private budgetReported = false;

  constructor(
    private readonly totalBudgetMs = REGEX_EVALUATION_BUDGET_MS,
    private readonly maxPatterns = MAX_REGEX_PATTERNS_PER_EVALUATION
  ) {}

  /** True once the evaluation's total regex budget (time or pattern count) is used up. */
  get exhausted(): boolean {
    return this.spentMs >= this.totalBudgetMs;
  }

  private budgetExhausted(pattern: string, why: string) {
    this.incomplete = true;
    this.poisoned.add(pattern);
    this.memo.delete(pattern);
    if (this.budgetReported) return;
    this.budgetReported = true;
    this.problems.push(`${why}; regex conditions not evaluated yet match nothing in this run`);
  }

  prime(pattern: string, inputs: Iterable<string>): void {
    if (this.poisoned.has(pattern)) return;
    const danger = cachedDangerReason(pattern);
    if (danger) {
      this.poison(pattern, danger);
      return;
    }
    let m = this.memo.get(pattern);
    if (!m) {
      if (this.memo.size >= this.maxPatterns) {
        this.budgetExhausted(pattern, `more than ${this.maxPatterns} distinct regex patterns in one evaluation`);
        return;
      }
      this.memo.set(pattern, (m = new Map()));
    }
    const todo = Array.from(new Set(Array.from(inputs, (s) => String(s ?? '').slice(0, MAX_REGEX_INPUT_LENGTH)))).filter((s) => !m!.has(s));
    if (todo.length === 0) return;
    const remaining = this.totalBudgetMs - this.spentMs;
    if (remaining <= 0) {
      this.budgetExhausted(pattern, `regex time budget of ${this.totalBudgetMs} ms for this evaluation used up`);
      return;
    }
    const started = Date.now();
    const r = regexTestBatch(pattern, todo, Math.min(REGEX_TIME_BUDGET_MS + todo.length, remaining));
    this.spentMs += Date.now() - started;
    if (!r.ok) {
      if (r.reason !== 'invalid') this.incomplete = true;
      this.poison(pattern, r.reason === 'timeout' ? 'regex exceeded its time budget' : r.reason === 'invalid' ? 'invalid regex' : 'regex engine unavailable');
      return;
    }
    todo.forEach((s, i) => m!.set(s, r.results[i]));
  }

  test(pattern: string, input: string): boolean {
    const value = String(input ?? '').slice(0, MAX_REGEX_INPUT_LENGTH);
    if (this.poisoned.has(pattern)) return false;
    const hit = this.memo.get(pattern)?.get(value);
    if (hit !== undefined) return hit;
    this.prime(pattern, [value]);
    return this.memo.get(pattern)?.get(value) ?? false;
  }

  private poison(pattern: string, reason: string) {
    this.poisoned.add(pattern);
    this.memo.delete(pattern);
    this.problems.push(`pattern ${JSON.stringify(pattern.slice(0, 60))}: ${reason}; it matches nothing`);
  }
}

const dangerCache = new Map<string, string | null>();
function cachedDangerReason(pattern: string): string | null {
  if (dangerCache.has(pattern)) return dangerCache.get(pattern)!;
  const r = regexDangerReason(pattern);
  if (dangerCache.size > 1000) dangerCache.clear();
  dangerCache.set(pattern, r);
  return r;
}

// ---------------------------------------------------------------------------
// Static ReDoS check
// ---------------------------------------------------------------------------

/** Representative characters used to decide whether two atoms can match the same character. */
const PROBE_CHARS: string[] = (() => {
  const out: string[] = [];
  for (let c = 0x20; c <= 0x7e; c++) out.push(String.fromCharCode(c));
  out.push('\t', '\n', ' ', 'é', 'Ω', '中', '\u{1F600}');
  return out;
})();

type CharSet = Set<number>; // indexes into PROBE_CHARS
type Quant = { min: number; max: number }; // max = Infinity for unbounded
type SeqItem =
  | { kind: 'atom'; chars: CharSet; quant: Quant | null; containsVariable: boolean; group?: boolean }
  | { kind: 'zero' }; // anchors / lookarounds: zero-width, transparent for the chain analysis

class RegexShapeError extends Error {}

function charsOfToken(token: string): CharSet {
  const set: CharSet = new Set();
  let re: RegExp;
  try {
    re = new RegExp(`^(?:${token})$`, 'iu');
  } catch {
    try {
      re = new RegExp(`^(?:${token})$`, 'i');
    } catch {
      // Unknown token: assume it can match anything (conservative).
      PROBE_CHARS.forEach((_, i) => set.add(i));
      return set;
    }
  }
  PROBE_CHARS.forEach((c, i) => {
    if (re.test(c)) set.add(i);
  });
  return set;
}

function overlaps(a: CharSet, b: CharSet): boolean {
  for (const x of a) if (b.has(x)) return true;
  return false;
}

function isVariable(q: Quant | null): boolean {
  return !!q && q.max !== q.min;
}

/**
 * Small recursive-descent parser producing, per alternative, the sequence of atoms with their
 * quantifiers and character sets. Groups are flattened when they are a single unquantified
 * alternative; otherwise they become one atom whose character set is the union of their content.
 */
class RegexShape {
  quantifierCount = 0;
  /** Every alternative of every group (and of the whole pattern), for the chain analysis. */
  readonly sequences: SeqItem[][] = [];
  private i = 0;
  constructor(private p: string) {}

  parse(): SeqItem[][] {
    const branches = this.parseAlternation();
    if (this.i < this.p.length) throw new RegexShapeError('unbalanced parenthesis');
    return branches;
  }

  private parseAlternation(): SeqItem[][] {
    const branches: SeqItem[][] = [this.parseSequence()];
    while (this.p[this.i] === '|') {
      this.i++;
      branches.push(this.parseSequence());
    }
    this.sequences.push(...branches);
    return branches;
  }

  private parseSequence(): SeqItem[] {
    const seq: SeqItem[] = [];
    while (this.i < this.p.length && this.p[this.i] !== '|' && this.p[this.i] !== ')') {
      const before = this.p[this.i];
      if (before === '^' || before === '$') {
        this.i++;
        seq.push({ kind: 'zero' });
        continue;
      }
      if (before === '\\' && /[bB]/.test(this.p[this.i + 1] ?? '')) {
        this.i += 2;
        seq.push({ kind: 'zero' });
        continue;
      }
      const atom = this.parseAtom();
      const quant = this.parseQuantifier();
      if (atom.kind === 'zero') {
        seq.push(atom);
        continue;
      }
      if (atom.kind === 'inline') {
        if (quant) {
          // Quantified group: one atom (nested quantifier checks happen in regexDangerReason).
          seq.push({ kind: 'atom', chars: atom.chars, quant, containsVariable: atom.containsVariable, group: true });
        } else {
          seq.push(...atom.items);
        }
        continue;
      }
      seq.push({ kind: 'atom', chars: atom.chars, quant, containsVariable: atom.containsVariable });
    }
    return seq;
  }

  private parseQuantifier(): Quant | null {
    const rest = this.p.slice(this.i);
    let q: Quant | null = null;
    let len = 0;
    const brace = /^\{(\d+)(,(\d*))?\}/.exec(rest);
    if (rest[0] === '*') (q = { min: 0, max: Infinity }), (len = 1);
    else if (rest[0] === '+') (q = { min: 1, max: Infinity }), (len = 1);
    else if (rest[0] === '?') (q = { min: 0, max: 1 }), (len = 1);
    else if (brace) {
      const min = Number(brace[1]);
      const max = brace[2] === undefined ? min : brace[3] === '' ? Infinity : Number(brace[3]);
      q = { min, max };
      len = brace[0].length;
    }
    if (!q) return null;
    this.i += len;
    if (this.p[this.i] === '?') this.i++; // lazy modifier
    this.quantifierCount++;
    return q;
  }

  private parseAtom():
    | { kind: 'zero' }
    | { kind: 'char'; chars: CharSet; containsVariable: false }
    | { kind: 'inline'; items: SeqItem[]; chars: CharSet; containsVariable: boolean } {
    const p = this.p;
    const c = p[this.i];
    if (c === '(') {
      this.i++;
      let lookaround = false;
      if (p[this.i] === '?') {
        const mod = /^\?(?::|=|!|<=|<!|<[A-Za-z_$][\w$]*>)/.exec(p.slice(this.i));
        if (!mod) throw new RegexShapeError('unsupported group syntax');
        lookaround = /^\?(=|!|<=|<!)/.test(mod[0]);
        this.i += mod[0].length;
      }
      const branches = this.parseAlternation();
      if (p[this.i] !== ')') throw new RegexShapeError('unbalanced parenthesis');
      this.i++;
      if (lookaround) return { kind: 'zero' };
      const chars: CharSet = new Set();
      let containsVariable = false;
      for (const b of branches) {
        for (const it of b) {
          if (it.kind !== 'atom') continue;
          it.chars.forEach((x) => chars.add(x));
          if (isVariable(it.quant) || it.containsVariable) containsVariable = true;
        }
      }
      // Several alternatives that differ in length behave like a variable-length atom.
      if (branches.length > 1) containsVariable = true;
      if (branches.length === 1) return { kind: 'inline', items: branches[0], chars, containsVariable };
      return { kind: 'inline', items: [{ kind: 'atom', chars, quant: containsVariable ? { min: 0, max: Infinity } : null, containsVariable, group: true }], chars, containsVariable };
    }
    if (c === '[') {
      let j = this.i + 1;
      if (p[j] === '^') j++;
      if (p[j] === ']') j++;
      while (j < p.length && p[j] !== ']') j += p[j] === '\\' ? 2 : 1;
      if (j >= p.length) throw new RegexShapeError('unterminated character class');
      const token = p.slice(this.i, j + 1);
      this.i = j + 1;
      return { kind: 'char', chars: charsOfToken(token), containsVariable: false };
    }
    if (c === '\\') {
      const m = /^\\(?:u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|c[A-Za-z]|[pP]\{[^}]*\}|0|.)/s.exec(p.slice(this.i));
      const token = m ? m[0] : '\\';
      this.i += token.length;
      return { kind: 'char', chars: charsOfToken(token), containsVariable: false };
    }
    if (c === '*' || c === '+' || c === '?' || c === '{') {
      // A quantifier with nothing to repeat ("{" not forming a quantifier is a literal).
      if (c === '{' && !/^\{\d+(,\d*)?\}/.test(p.slice(this.i))) {
        this.i++;
        return { kind: 'char', chars: charsOfToken('\\{'), containsVariable: false };
      }
      throw new RegexShapeError('nothing to repeat');
    }
    this.i += 1;
    const token = c === '.' ? '.' : c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    return { kind: 'char', chars: charsOfToken(token), containsVariable: false };
  }
}

/**
 * Within one alternative, find variable-length atoms that can match the same characters without a
 * disjoint mandatory atom between them (e.g. \w*\w*, a?a?a?, .*x.*y.*). Each such pair multiplies the
 * backtracking work by the input length, so three or more of them are rejected.
 */
function ambiguousChainReason(seq: SeqItem[]): string | null {
  let open: CharSet[] = [];
  let prev: SeqItem | null = null;
  for (const it of seq) {
    if (it.kind === 'zero') continue;
    const variable = isVariable(it.quant) || it.containsVariable;
    if (variable) {
      const overlapping = open.filter((o) => overlaps(o, it.chars)).length;
      if (overlapping >= 2) {
        return 'three or more repeated parts can match the same characters (e.g. \\w*\\w*\\w* or .*a.*b.*); ' +
          'simplify the pattern (matching is unanchored, so leading/trailing .* are not needed)';
      }
      // Two directly adjacent single-character repeats that overlap (\w*\w*, a?a?) never add meaning.
      if (
        prev && prev.kind === 'atom' && isVariable(prev.quant) && !prev.group && !it.group && overlaps(prev.chars, it.chars)
      ) {
        return 'adjacent repeated parts that can match the same characters (e.g. \\w*\\w* or a?a?) are not allowed';
      }
      open.push(it.chars);
    } else {
      // A mandatory atom ends the ambiguity for every open repeat it cannot overlap with.
      open = open.filter((o) => overlaps(o, it.chars));
    }
    prev = it;
  }
  return null;
}

/**
 * Static ReDoS guard for user-supplied regexes (a first line of defence; evaluation additionally
 * runs off-thread with a hard time budget, see regexTestBatch). Rejects:
 *  - backreferences (\1, \k<name>)
 *  - nested quantifiers: a quantified group that itself contains a quantifier, e.g. (a+)+, (.*)*, (\w+\d*){2,}
 *  - quantified groups with alternation, e.g. (a|aa)+ (overlapping alternatives backtrack exponentially)
 *  - more than MAX_REGEX_QUANTIFIERS quantifiers
 *  - adjacent repeats that can match the same characters (\w*\w*, a?a?), and chains of three or more
 *    such repeats not separated by a disjoint mandatory character (\w*a\w*a\w*, .*x.*y.*)
 * Returns a reason string when the pattern is rejected, otherwise null.
 */
export function regexDangerReason(pattern: string): string | null {
  if (pattern.length > MAX_REGEX_LENGTH) return `regex longer than ${MAX_REGEX_LENGTH} characters`;
  if (/\\[1-9]|\\k<[^>]+>/.test(pattern)) return 'backreferences are not allowed';
  try {
    new RegExp(pattern, 'i');
  } catch (e: any) {
    return `invalid regex: ${e?.message ?? 'syntax error'}`;
  }

  // Strip escaped characters and character classes so only structural tokens remain.
  const stripped = pattern.replace(/\\./g, 'x').replace(/\[(?:\\.|[^\]])*\]/g, 'x');
  // Repeats that can match many times (*, +, {n,}, {n,m}); "?" and {n} only add bounded work.
  const multiAfter = /^(?:[+*]|\{\d+,\d*\})/;
  const anyQuantAfter = /^(?:[+*?]|\{\d+(?:,\d*)?\})/;
  const stack: Array<{ hasQuant: boolean; hasAlt: boolean }> = [];
  for (let i = 0; i < stripped.length; i++) {
    const c = stripped[i];
    if (c === '(') {
      stack.push({ hasQuant: false, hasAlt: false });
      if (stripped[i + 1] === '?') i++; // group modifier, not a quantifier
    } else if (c === ')') {
      const group = stack.pop();
      if (!group) continue;
      const rest = stripped.slice(i + 1);
      const multi = multiAfter.test(rest);
      const quantified = anyQuantAfter.test(rest);
      if (multi && group.hasQuant) return 'nested quantifiers (e.g. (a+)+) are not allowed';
      if (multi && group.hasAlt) return 'quantified alternation (e.g. (a|aa)+) is not allowed';
      // Propagate to the parent: a quantified group (or one containing quantifiers) counts as a quantifier.
      if (stack.length > 0 && (group.hasQuant || quantified)) stack[stack.length - 1].hasQuant = true;
    } else if (c === '|') {
      if (stack.length > 0) stack[stack.length - 1].hasAlt = true;
    } else if (c === '+' || c === '*' || c === '?' || c === '{') {
      if (c === '{' && !/^\{\d+(?:,\d*)?\}/.test(stripped.slice(i))) continue;
      if (stack.length > 0) stack[stack.length - 1].hasQuant = true;
    }
  }

  const shape = new RegexShape(pattern);
  try {
    shape.parse();
  } catch (e: any) {
    return `unsupported regex: ${e?.message ?? 'syntax error'}`;
  }
  if (shape.quantifierCount > MAX_REGEX_QUANTIFIERS) return `more than ${MAX_REGEX_QUANTIFIERS} quantifiers are not allowed`;
  for (const b of shape.sequences) {
    const reason = ambiguousChainReason(b);
    if (reason) return reason;
  }
  return null;
}

const FIXED_PROBE_CHARS = ['a', '0', '-', '.', ' ', '_', 'A', 'z', '9', ':'];
const MAX_PATTERN_PROBE_CHARS = 12;
/** Inputs per character of the pattern's own repeats in the per-input cost probe (see validateRegexPattern). */
export const REGEX_COST_PROBE_INPUTS = 40;

/**
 * Characters the pattern's own repeated parts match (one per repeated part, at most MAX_PATTERN_PROBE_CHARS).
 * A slow pattern is slow on long runs of the characters ITS repeats accept: `b+c?b+c?d` backtracks on "bbbb...",
 * not on "aaaa...", so probing with a fixed alphabet alone lets it through. Exported for tests.
 */
export function patternProbeChars(pattern: string): string[] {
  const shape = new RegexShape(pattern);
  try {
    shape.parse();
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const seq of shape.sequences) {
    for (const it of seq) {
      if (it.kind !== 'atom' || !(isVariable(it.quant) || it.containsVariable)) continue;
      // One character this repeat accepts that no earlier repeat already contributed.
      for (const idx of it.chars) {
        const c = PROBE_CHARS[idx];
        if (out.includes(c)) continue;
        out.push(c);
        break;
      }
      if (out.length >= MAX_PATTERN_PROBE_CHARS) return out;
    }
  }
  return out;
}

/** Inputs used to probe a new pattern within the time budget before it is stored. */
function probeInputs(): string[] {
  const n = MAX_REGEX_INPUT_LENGTH - 1;
  return FIXED_PROBE_CHARS.flatMap((c) => [c.repeat(n) + '!', c.repeat(n)]).concat(['web-01.prod.example.com', '10.0.0.1', 'fe80::1']);
}

const tooSlow = 'regex is too slow (catastrophic backtracking) on test inputs';

/**
 * Validate a regex for storage: the static check plus budgeted trial runs against adversarial sample inputs.
 * Returns a reason string when rejected.
 *
 * Two kinds of trial run:
 *  1. the fixed inputs (long runs of common characters and a few realistic names), one batch;
 *  2. per character of the pattern's own repeats (patternProbeChars), REGEX_COST_PROBE_INPUTS long runs of that
 *     character, one batch each. An evaluation gives a pattern REGEX_TIME_BUDGET_MS plus about a millisecond per
 *     distinct input, so a pattern that needs several milliseconds for ONE hostname (polynomial backtracking such
 *     as `b+c?b+c?d` on "bbbb...") passes a single trial but exhausts the budget of every evaluation as soon as a
 *     handful of such hostnames exist, which freezes tag rules for the whole fleet. Many inputs in one budget
 *     measure the cost per input instead.
 */
export function validateRegexPattern(pattern: string): string | null {
  const reason = regexDangerReason(pattern);
  if (reason) return reason;
  const n = MAX_REGEX_INPUT_LENGTH - 1;
  const batches: string[][] = [
    probeInputs(),
    ...patternProbeChars(pattern).map((c) => Array.from({ length: REGEX_COST_PROBE_INPUTS }, (_, j) => c.repeat(n - j) + '!')),
  ];
  for (const inputs of batches) {
    const r = regexTestBatch(pattern, inputs, REGEX_VALIDATION_BUDGET_MS);
    if (!r.ok) {
      if (r.reason === 'timeout') return tooSlow;
      if (r.reason === 'invalid') return 'invalid regex';
      return 'regex engine unavailable; try again';
    }
  }
  return null;
}

/** Validate tag-rule criteria before storing it. Returns a list of problems (empty = valid). */
export function validateCriteria(criteria: TagRuleCriteria): string[] {
  const problems: string[] = [];
  const regexCount = (criteria?.conditions ?? []).filter((c) => c?.operator === 'matches').length;
  if (regexCount > MAX_REGEX_CONDITIONS_PER_RULE) {
    problems.push(`at most ${MAX_REGEX_CONDITIONS_PER_RULE} "matches" (regex) conditions per rule (this one has ${regexCount})`);
    // Stop here: every pattern below is a synchronous trial run, and a request may carry far more than the limit.
    return problems;
  }
  (criteria?.conditions ?? []).forEach((c, idx) => {
    if (c.operator === 'matches') {
      const reason = validateRegexPattern(String(c.value ?? ''));
      if (reason) problems.push(`condition ${idx + 1}: ${reason}`);
    }
    if (c.operator === 'in_cidr' && !isValidCidr(String(c.value ?? ''))) {
      problems.push(`condition ${idx + 1}: "${c.value}" is not a valid CIDR`);
    }
  });
  return problems;
}

/** Fields and operators a tag-rule condition may use (the API route and backup import validate against these). */
export const TAG_RULE_FIELDS = ['hostname', 'mgmt_ip', 'vlan_id', 'vlan_tag', 'os_family', 'environment', 'firewall_backend', 'tag'] as const;
export const TAG_RULE_OPERATORS = ['equals', 'not_equals', 'matches', 'contains', 'in_cidr', 'has_tag'] as const;

export interface TagRuleCondition {
  field: string;      // hostname, mgmt_ip, vlan_id, vlan_tag, os_family, environment, firewall_backend, tag
  operator: string;   // equals, not_equals, matches, contains, in_cidr, has_tag
  value: string;
}

export interface TagRuleCriteria {
  conditions: TagRuleCondition[];
  logic: 'AND' | 'OR';
}

export interface HostTagInfo {
  id: string;
  name: string;
  /** 'manual' or 'rule' */
  source: string;
  ruleId: string | null;
}

export interface HostData {
  id: string;
  hostname: string;
  mgmt_ip: string;
  vlan_id: string | null;
  vlan_tag: number | null;
  os_family: string | null;
  environment: string | null;
  firewall_backend: string | null;
  tag_ids: string[];
  /** Tag names the conditions are evaluated against (see reconcileRuleTags for which tags are included). */
  tag_names: string[];
  /** Stored tags with their origin (only filled by getHostData). */
  tags?: HostTagInfo[];
}

/**
 * Hosts tag rules are evaluated for: ENABLED hosts only (all of them, or the given ids). A disabled host (e.g. one
 * just added by inventory discovery) keeps its stored tags untouched until it is enabled.
 */
async function getHostData(hostIds?: string[], db: Pick<PoolClient, 'query'> = pool): Promise<HostData[]> {
  const { rows } = await db.query(
    `SELECT h.id, h.hostname, host(h.mgmt_ip) AS mgmt_ip, h.vlan_id, v.vlan_tag, h.os_family, h.environment,
            h.firewall_backend,
            COALESCE(array_agg(t.id ORDER BY t.name, t.id) FILTER (WHERE t.id IS NOT NULL), '{}') AS tag_ids,
            COALESCE(array_agg(t.name ORDER BY t.name, t.id) FILTER (WHERE t.id IS NOT NULL), '{}') AS tag_names,
            COALESCE(json_agg(json_build_object('id', t.id, 'name', t.name, 'source', ht.source, 'ruleId', ht.source_rule_id)
                              ORDER BY t.name, t.id) FILTER (WHERE t.id IS NOT NULL), '[]') AS tags
       FROM hosts h
       LEFT JOIN vlans v ON h.vlan_id = v.id
       LEFT JOIN host_tags ht ON ht.host_id = h.id
       LEFT JOIN tags t ON t.id = ht.tag_id
      WHERE h.enabled = true${hostIds ? ' AND h.id = ANY($1::uuid[])' : ''}
      GROUP BY h.id, v.vlan_tag
      ORDER BY h.hostname ASC, h.id ASC`,
    hostIds ? [hostIds] : []
  );
  return rows.map((host: any) => ({
    id: host.id,
    hostname: host.hostname,
    mgmt_ip: host.mgmt_ip,
    vlan_id: host.vlan_id,
    vlan_tag: host.vlan_tag,
    os_family: host.os_family,
    environment: host.environment,
    firewall_backend: host.firewall_backend,
    tag_ids: host.tag_ids ?? [],
    tag_names: host.tag_names ?? [],
    tags: (typeof host.tags === 'string' ? JSON.parse(host.tags) : host.tags) ?? [],
  }));
}

function scalarField(field: string, host: HostData): string | null | undefined {
  switch (field) {
    case 'hostname': return host.hostname;
    case 'mgmt_ip': return host.mgmt_ip;
    case 'vlan_id': return host.vlan_id;
    case 'vlan_tag': return host.vlan_tag?.toString() ?? null;
    case 'os_family': return host.os_family;
    case 'environment': return host.environment;
    case 'firewall_backend': return host.firewall_backend;
    default: return undefined;
  }
}

function evaluateCondition(condition: TagRuleCondition, host: HostData, matcher: RegexMatcher): boolean {
  const { field, operator } = condition;
  const value = String(condition.value ?? '');
  const lower = value.toLowerCase();

  if (field === 'tag') {
    // Tags are a set: each operator applies per tag name.
    //  equals / has_tag → some tag equals; not_equals → no tag equals; contains → some tag contains;
    //  matches → some tag matches. in_cidr never matches a tag.
    const names = host.tag_names.map((t) => String(t));
    switch (operator) {
      case 'has_tag':
      case 'equals':
        return names.some((t) => t.toLowerCase() === lower);
      case 'not_equals':
        return !names.some((t) => t.toLowerCase() === lower);
      case 'contains':
        return names.some((t) => t.toLowerCase().includes(lower));
      case 'matches':
        return names.some((t) => matcher.test(value, t));
      default:
        return false;
    }
  }

  const fieldValue = scalarField(field, host);
  if (fieldValue === undefined) return false; // unknown field

  if (operator === 'has_tag') {
    return host.tag_names.some((t) => t.toLowerCase() === lower);
  }

  if (fieldValue === null) {
    return operator === 'not_equals';
  }

  switch (operator) {
    case 'equals':
      return fieldValue.toLowerCase() === lower;
    case 'not_equals':
      return fieldValue.toLowerCase() !== lower;
    case 'matches':
      return matcher.test(value, fieldValue);
    case 'contains':
      return fieldValue.toLowerCase().includes(lower);
    case 'in_cidr':
      if (!isValidCidr(value)) {
        // A stored value that cannot be parsed (e.g. an IPv6 zone id saved before validation refused it) matches
        // nothing; it must never fail the whole reconciliation.
        warnInvalidCidrOnce(value);
        return false;
      }
      return ipMatchesCidr(fieldValue, value);
    default:
      return false;
  }
}

const reportedInvalidCidrs = new Set<string>();
function warnInvalidCidrOnce(value: string) {
  if (reportedInvalidCidrs.has(value) || reportedInvalidCidrs.size > 1000) return;
  reportedInvalidCidrs.add(value);
  // eslint-disable-next-line no-console
  console.warn(`[tag-rules] in_cidr value ${JSON.stringify(value.slice(0, 80))} is not a valid CIDR; the condition matches nothing`);
}

/** Pure matcher: does a host satisfy the criteria? (regexes run off-thread with a time budget) */
export function evaluateCriteria(criteria: TagRuleCriteria, host: HostData, matcher: RegexMatcher = new RegexMatcher()): boolean {
  if (!criteria?.conditions || criteria.conditions.length === 0) return false;

  if (criteria.logic === 'OR') {
    return criteria.conditions.some(c => evaluateCondition(c, host, matcher));
  }
  // Default AND
  return criteria.conditions.every(c => evaluateCondition(c, host, matcher));
}

/** Run every regex of the criteria once, in one batch per pattern, against all values it can see. */
function primeMatcher(matcher: RegexMatcher, criteriaList: TagRuleCriteria[], hosts: HostData[], tagNames: string[]) {
  const byPattern = new Map<string, Set<string>>();
  for (const criteria of criteriaList) {
    for (const c of criteria?.conditions ?? []) {
      if (c.operator !== 'matches') continue;
      const pattern = String(c.value ?? '');
      let inputs = byPattern.get(pattern);
      if (!inputs) byPattern.set(pattern, (inputs = new Set()));
      if (c.field === 'tag') {
        tagNames.forEach((t) => inputs!.add(t));
      } else {
        for (const h of hosts) {
          const v = scalarField(c.field, h);
          if (typeof v === 'string') inputs.add(v);
        }
      }
    }
  }
  for (const [pattern, inputs] of byPattern) matcher.prime(pattern, inputs);
}

/**
 * Hosts that would match the criteria right now (against the hosts' stored tags). Performs no
 * writes (used by POST /api/tag-rules/preview).
 */
export async function previewCriteria(criteria: TagRuleCriteria): Promise<Array<{ id: string; hostname: string }>> {
  const hosts = await getHostData();
  const matcher = new RegexMatcher();
  const tagNames = Array.from(new Set(hosts.flatMap((h) => h.tag_names)));
  primeMatcher(matcher, [criteria], hosts, tagNames);
  return hosts.filter((h) => evaluateCriteria(criteria, h, matcher)).map((h) => ({ id: h.id, hostname: h.hostname }));
}

/**
 * Remove every host_tags row a rule assigned (used when a rule is disabled, retargeted or deleted), or only those of
 * disabled hosts, which a re-evaluation does not look at (used when its criteria change).
 */
export async function removeRuleAssignedTags(ruleId: string, db: Pick<PoolClient, 'query'> = pool, opts: { disabledHostsOnly?: boolean } = {}): Promise<number> {
  const only = opts.disabledHostsOnly ? ` AND host_id IN (SELECT id FROM hosts WHERE enabled = false)` : '';
  const { rowCount } = await db.query(`DELETE FROM host_tags WHERE source = 'rule' AND source_rule_id = $1${only}`, [ruleId]);
  await db.query(`UPDATE tag_rule_results SET matched = false, evaluated_at = now() WHERE tag_rule_id = $1${only}`, [ruleId]);
  return rowCount ?? 0;
}

type ReconcileResult = {
  perRule: Map<string, number>;
  hostsEvaluated: number;
  rulesEvaluated: number;
  assigned: Array<{ hostId: string; tagId: string; ruleId: string }>;
  /** The regex budget ran out: nothing was changed, the existing rule-assigned tags were kept. */
  incomplete?: boolean;
  problems?: string[];
};

/** Regex budget of one CSV import's credential-scope checks, shared by all its rows (see createSharedRuleMatcher). */
export const IMPORT_REGEX_BUDGET_MS = 5000;

/**
 * One matcher for many guard evaluations of the same request (a CSV import checks every row): results are memoised
 * across rows and the total regex time of the request is bounded, instead of up to REGEX_EVALUATION_BUDGET_MS per
 * evaluation (the regex batches block the event loop while they run).
 */
export function createSharedRuleMatcher(totalBudgetMs = IMPORT_REGEX_BUDGET_MS): RegexMatcher {
  return new RegexMatcher(totalBudgetMs);
}

export const TAG_RULE_EVALUATION_INCOMPLETE = {
  error: 'tag_rule_evaluation_incomplete',
  message:
    'Tag rules could not be fully evaluated (their regular expressions used up the time budget), so Segmentra cannot ' +
    'check whether this change would move a host into or out of an SSH credential scope. Simplify or disable the slow ' +
    'tag rule conditions, or ask an admin to make the change.'
} as const;

export type EvalRule = { id: string; tag_id: string; criteria: TagRuleCriteria; enabled: boolean; name?: string };

/** Max (host, tag) changes listed per HOST_TAGS_RULE_SYNC audit event (the counts are always complete). */
const AUDIT_CHANGE_LIMIT = 500;

/** Max rounds of the per-host fixed-point evaluation (rule chains longer than this are cut off). */
const MAX_RULE_ROUNDS = 10;

/**
 * Decide which rules match which hosts. Pure (no I/O apart from the budgeted regex worker).
 *
 * Semantics of `tag` conditions (deterministic, independent of what a previous run stored):
 *  - Evaluation starts from the host's MANUAL tags only; tags stored with source 'rule' are ignored.
 *  - Rules are evaluated in rounds. In round k a rule sees the manual tags plus the tags assigned in
 *    round k-1 by OTHER rules (never tags that only it assigned itself). This lets rules chain
 *    ("has_tag db" assigned by another rule) while a rule like "has_tag T → assign T" can never keep
 *    itself true, and "tag not_equals T → assign T" does not oscillate.
 *  - Rounds repeat until the assignment is stable, at most MAX_RULE_ROUNDS times (mutually negating
 *    rules may not converge; the last round wins).
 */
export function computeRuleMatches(
  rules: EvalRule[],
  hosts: HostData[],
  tagNameById: Map<string, string>,
  matcher: RegexMatcher
): { matchedByRule: Map<string, Set<string>>; unconverged: string[] } {
  const matchedByRule = new Map<string, Set<string>>(rules.map((r) => [r.id, new Set<string>()]));
  const unconverged: string[] = [];
  for (const host of hosts) {
    const stored = host.tags ?? host.tag_names.map((name, i) => ({ id: host.tag_ids[i] ?? name, name, source: 'manual', ruleId: null }));
    const manual = stored.filter((t) => t.source !== 'rule').map((t) => t.name);
    // matched = rules matching in the previous round (initially none, i.e. manual tags only).
    let matched = new Set<string>();
    let converged = false;
    for (let round = 0; round < MAX_RULE_ROUNDS; round++) {
      const assigned = new Map<string, string[]>(); // tagId -> rules assigning it in the previous round
      for (const rule of rules) {
        if (!matched.has(rule.id)) continue;
        const list = assigned.get(rule.tag_id) ?? [];
        list.push(rule.id);
        assigned.set(rule.tag_id, list);
      }
      const nextMatched = new Set<string>();
      for (const rule of rules) {
        const names = new Set(manual);
        for (const [tagId, by] of assigned) {
          if (by.some((rid) => rid !== rule.id)) names.add(tagNameById.get(tagId) ?? tagId);
        }
        if (evaluateCriteria(rule.criteria, { ...host, tag_names: [...names] }, matcher)) nextMatched.add(rule.id);
      }
      const same = nextMatched.size === matched.size && [...nextMatched].every((id) => matched.has(id));
      matched = nextMatched;
      if (same) {
        converged = true;
        break;
      }
    }
    if (!converged) unconverged.push(host.hostname);
    for (const id of matched) matchedByRule.get(id)!.add(host.id);
  }
  return { matchedByRule, unconverged };
}

type EvaluationState = { rules: EvalRule[]; disabledIds: string[]; hosts: HostData[]; tagNameById: Map<string, string>; fingerprint: string };

async function loadEvaluationState(db: Pick<PoolClient, 'query'>, hostIds?: string[]): Promise<EvaluationState> {
  const { rows } = await db.query(
    `SELECT id, tag_id, name, criteria, enabled FROM tag_rules ORDER BY priority DESC, created_at ASC, id ASC`
  );
  const all: EvalRule[] = rows.map((r: any) => ({
    id: r.id,
    tag_id: r.tag_id,
    name: r.name ?? undefined,
    enabled: !!r.enabled,
    criteria: (typeof r.criteria === 'string' ? JSON.parse(r.criteria) : r.criteria) as TagRuleCriteria,
  }));
  const hosts = await getHostData(hostIds, db);
  const { rows: tagRows } = await db.query(`SELECT id, name FROM tags ORDER BY id`);
  const tagNameById = new Map<string, string>(tagRows.map((t: any) => [t.id, t.name]));
  const rules = all.filter((r) => r.enabled);
  const disabledIds = all.filter((r) => !r.enabled).map((r) => r.id);
  const fingerprint = JSON.stringify([all, hosts, tagRows]);
  return { rules, disabledIds, hosts, tagNameById, fingerprint };
}

function evaluateState(state: EvaluationState, shared?: RegexMatcher) {
  const matcher = shared ?? new RegexMatcher();
  const problemsBefore = matcher.problems.length;
  primeMatcher(matcher, state.rules.map((r) => r.criteria), state.hosts, [...state.tagNameById.values()]);
  const matches = computeRuleMatches(state.rules, state.hosts, state.tagNameById, matcher);
  const result = { ...matches, incomplete: matcher.incomplete, problems: matcher.problems.slice() };
  if (matcher.problems.length > problemsBefore) {
    // eslint-disable-next-line no-console
    console.warn('[tag-rules] regex problems:', matcher.problems.slice(problemsBefore).join('; '));
  }
  if (result.unconverged.length) {
    // eslint-disable-next-line no-console
    console.warn(`[tag-rules] rule evaluation did not converge for: ${result.unconverged.slice(0, 10).join(', ')}`);
  }
  return result;
}

/**
 * Bring rule-assigned host tags in line with the ENABLED rules (disabled rules assign nothing).
 * For each (host, tag) the highest-priority matching rule owns the assignment. Manual tags are
 * never touched; a manual tag also satisfies a rule (no duplicate row is created).
 *
 * The CPU work (criteria / regex evaluation) runs BEFORE the transaction and the advisory lock; under
 * the lock the inputs are re-read and only re-evaluated if they changed in the meantime.
 */
/**
 * In-process serialisation of reconciliations. They also serialise across processes on an advisory lock, but waiting
 * for that lock holds a pooled connection: dozens of fire-and-forget re-evaluations (one per host write) would then
 * occupy the whole pool and stall every request. With this queue a process uses at most one connection for it.
 */
let reconcileQueue: Promise<unknown> = Promise.resolve();
function reconcileRuleTags(opts: { hostId?: string } = {}): Promise<ReconcileResult> {
  const run = reconcileQueue.then(() => reconcileRuleTagsNow(opts));
  reconcileQueue = run.catch(() => undefined);
  return run;
}

async function reconcileRuleTagsNow(opts: { hostId?: string } = {}): Promise<ReconcileResult> {
  const hostIds = opts.hostId ? [opts.hostId] : undefined;
  const pre = await loadEvaluationState(pool, hostIds);
  const preResult = evaluateState(pre);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Serialize concurrent reconciliations (interval job vs. API calls).
    await client.query(`SELECT pg_advisory_xact_lock(hashtext('segmentra_tag_rule_reconcile'))`);

    const state = await loadEvaluationState(client, hostIds);
    const evaluation = state.fingerprint === pre.fingerprint ? preResult : evaluateState(state);
    const { rules: enabledRules, disabledIds, hosts } = state;
    if (evaluation.incomplete) {
      // Results of patterns that were never evaluated are "no match": acting on them would remove rule-assigned tags
      // (and with them TAG-scoped SSH credentials and TAG policy sources) that the rules really assign. Keep everything.
      await client.query('ROLLBACK');
      // eslint-disable-next-line no-console
      console.warn('[tag-rules] evaluation incomplete (regex budget used up): rule-assigned tags left unchanged');
      return { perRule: new Map(), hostsEvaluated: hosts.length, rulesEvaluated: enabledRules.length, assigned: [], incomplete: true, problems: evaluation.problems };
    }
    const { matchedByRule } = evaluation;
    const evaluatedHostIds = hosts.map((h) => h.id);

    const perRule = new Map<string, number>();
    const desired = desiredRuleTags(enabledRules, hosts, matchedByRule);

    for (const rule of enabledRules) {
      const matchedSet = matchedByRule.get(rule.id) ?? new Set<string>();
      const matchedIds: string[] = [];
      const unmatchedIds: string[] = [];
      for (const host of hosts) {
        if (matchedSet.has(host.id)) matchedIds.push(host.id);
        else unmatchedIds.push(host.id);
      }
      perRule.set(rule.id, matchedIds.length);
      if (hosts.length > 0) {
        await client.query(
          `INSERT INTO tag_rule_results (tag_rule_id, host_id, matched, evaluated_at)
           SELECT $1, x.host_id, x.matched, now()
             FROM unnest($2::uuid[], $3::boolean[]) AS x(host_id, matched)
           ON CONFLICT (tag_rule_id, host_id) DO UPDATE SET matched = EXCLUDED.matched, evaluated_at = now()`,
          [rule.id, [...matchedIds, ...unmatchedIds], [...matchedIds.map(() => true), ...unmatchedIds.map(() => false)]]
        );
      }
    }

    // Disabled rules match nothing.
    if (disabledIds.length > 0 && evaluatedHostIds.length > 0) {
      await client.query(
        `UPDATE tag_rule_results SET matched = false, evaluated_at = now()
          WHERE tag_rule_id = ANY($1::uuid[]) AND host_id = ANY($2::uuid[])`,
        [disabledIds, evaluatedHostIds]
      );
    }

    // Existing rule-assigned tags for the evaluated hosts.
    const { rows: existing } = evaluatedHostIds.length
      ? await client.query(
          `SELECT host_id, tag_id, source_rule_id FROM host_tags WHERE source = 'rule' AND host_id = ANY($1::uuid[])`,
          [evaluatedHostIds]
        )
      : { rows: [] as any[] };

    const existingKeys = new Set<string>();
    const removed: Array<{ hostId: string; tagId: string; ruleId: string | null }> = [];
    for (const row of existing) {
      const key = `${row.host_id}|${row.tag_id}`;
      existingKeys.add(key);
      const owner = desired.get(key);
      if (!owner) {
        removed.push({ hostId: String(row.host_id), tagId: String(row.tag_id), ruleId: row.source_rule_id ? String(row.source_rule_id) : null });
        await client.query(
          `DELETE FROM host_tags WHERE host_id = $1 AND tag_id = $2 AND source = 'rule'`,
          [row.host_id, row.tag_id]
        );
      } else if (owner !== row.source_rule_id) {
        await client.query(
          `UPDATE host_tags SET source_rule_id = $3 WHERE host_id = $1 AND tag_id = $2 AND source = 'rule'`,
          [row.host_id, row.tag_id, owner]
        );
      }
    }

    const assigned: ReconcileResult['assigned'] = [];
    for (const [key, ruleId] of desired) {
      if (existingKeys.has(key)) continue;
      const [hostId, tagId] = key.split('|');
      const { rowCount } = await client.query(
        `INSERT INTO host_tags (host_id, tag_id, source, source_rule_id)
         VALUES ($1, $2, 'rule', $3)
         ON CONFLICT (host_id, tag_id) DO NOTHING`,
        [hostId, tagId, ruleId]
      );
      if (rowCount) assigned.push({ hostId, tagId, ruleId });
    }

    // One audit event per evaluation that changed something: rule-driven tags feed TAG sources/destinations of
    // approved policies and TAG-scoped SSH credentials, so every change must be traceable (system actor).
    if (assigned.length > 0 || removed.length > 0) {
      const hostnameById = new Map(hosts.map((h) => [String(h.id), h.hostname]));
      const describe = (c: { hostId: string; tagId: string; ruleId: string | null }) => ({
        hostId: c.hostId,
        hostname: hostnameById.get(c.hostId) ?? null,
        tagId: c.tagId,
        tag: state.tagNameById.get(c.tagId) ?? null,
        ruleId: c.ruleId
      });
      await client.query(
        `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
         VALUES (NULL, 'HOST_TAGS_RULE_SYNC', 'host', COALESCE($1::uuid, uuid_generate_v4()), $2)`,
        [opts.hostId ?? null, JSON.stringify({
          added: assigned.slice(0, AUDIT_CHANGE_LIMIT).map(describe),
          removed: removed.slice(0, AUDIT_CHANGE_LIMIT).map(describe),
          addedCount: assigned.length,
          removedCount: removed.length,
          truncated: assigned.length > AUDIT_CHANGE_LIMIT || removed.length > AUDIT_CHANGE_LIMIT,
          ...(opts.hostId ? { scope: 'host' } : { scope: 'all' })
        })]
      );
    }

    await client.query('COMMIT');
    triggerTemplateAutoApply(assigned.map((a) => a.tagId));
    return { perRule, hostsEvaluated: hosts.length, rulesEvaluated: enabledRules.length, assigned };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

/** (host, tag) -> owning rule: for each pair the highest-priority matching rule (rules come in priority order). */
function desiredRuleTags(rules: EvalRule[], hosts: HostData[], matchedByRule: Map<string, Set<string>>): Map<string, string> {
  const desired = new Map<string, string>(); // `${hostId}|${tagId}` -> ruleId
  for (const rule of rules) {
    const matchedSet = matchedByRule.get(rule.id) ?? new Set<string>();
    for (const host of hosts) {
      if (!matchedSet.has(host.id)) continue;
      const key = `${host.id}|${rule.tag_id}`;
      if (!desired.has(key)) desired.set(key, rule.id);
    }
  }
  return desired;
}

/** A change a reconciliation would make to a host's rule-assigned tags. */
export type RuleTagChange = {
  hostId: string;
  hostname: string;
  tagId: string;
  tagName: string;
  ruleId: string | null;
  ruleName: string | null;
  change: 'assign' | 'remove';
};

/**
 * Pure part of pendingRuleTagChanges: compare what the enabled rules want with the hosts' stored tags. A tag the host
 * already carries (manual or rule) is not "assigned"; only rows with source 'rule' can be removed.
 */
export function computePendingRuleTagChanges(
  rules: EvalRule[],
  hosts: HostData[],
  tagNameById: Map<string, string>,
  matchedByRule: Map<string, Set<string>>
): RuleTagChange[] {
  const desired = desiredRuleTags(rules, hosts, matchedByRule);
  const ruleById = new Map(rules.map((r) => [String(r.id), r]));
  const out: RuleTagChange[] = [];
  for (const host of hosts) {
    const stored = host.tags ?? [];
    const storedIds = new Set(stored.map((t) => String(t.id)));
    for (const t of stored) {
      if (t.source !== 'rule') continue;
      if (desired.has(`${host.id}|${t.id}`)) continue;
      const rule = t.ruleId ? ruleById.get(String(t.ruleId)) : undefined;
      out.push({
        hostId: String(host.id), hostname: host.hostname, tagId: String(t.id), tagName: t.name ?? tagNameById.get(String(t.id)) ?? String(t.id),
        ruleId: t.ruleId ? String(t.ruleId) : null, ruleName: rule?.name ?? null, change: 'remove'
      });
    }
    for (const rule of rules) {
      const key = `${host.id}|${rule.tag_id}`;
      if (desired.get(key) !== rule.id || storedIds.has(String(rule.tag_id))) continue;
      out.push({
        hostId: String(host.id), hostname: host.hostname, tagId: String(rule.tag_id), tagName: tagNameById.get(String(rule.tag_id)) ?? String(rule.tag_id),
        ruleId: String(rule.id), ruleName: rule.name ?? null, change: 'assign'
      });
    }
  }
  return out;
}

/**
 * Dry run: the rule-driven tag changes a reconciliation would make right now for the enabled hosts in scope (all, or
 * `hostIds`), evaluated on `db` (e.g. inside the caller's transaction, so uncommitted writes are seen). No writes.
 */
export async function pendingRuleTagChanges(db: Pick<PoolClient, 'query'>, opts: { hostIds?: string[] } = {}): Promise<RuleTagChange[]> {
  return (await evaluatePendingRuleTagChanges(db, opts)).changes;
}

/** pendingRuleTagChanges, plus whether the evaluation was complete (see RegexMatcher.incomplete). */
async function evaluatePendingRuleTagChanges(
  db: Pick<PoolClient, 'query'>,
  opts: { hostIds?: string[] },
  matcher?: RegexMatcher
): Promise<{ changes: RuleTagChange[]; incomplete: boolean }> {
  if (opts.hostIds && opts.hostIds.length === 0) return { changes: [], incomplete: false };
  const state = await loadEvaluationState(db, opts.hostIds ? [...new Set(opts.hostIds.map(String))] : undefined);
  if (state.hosts.length === 0) return { changes: [], incomplete: false };
  const { matchedByRule, incomplete } = evaluateState(state, matcher);
  return { changes: computePendingRuleTagChanges(state.rules, state.hosts, state.tagNameById, matchedByRule), incomplete };
}

/**
 * Transaction-level lock that serialises the guarded (non-admin) inventory writes. Without it two writes that are each
 * harmless alone (enable a host / give it a tag) can run concurrently, each guard evaluating without seeing the other's
 * uncommitted change, and together make a rule assign a credential-scoped tag. Routes that lock host rows take this
 * lock FIRST (right after BEGIN), so the lock order is always guard lock, then rows.
 */
export async function acquireRuleGuardLock(db: Pick<PoolClient, 'query'>): Promise<void> {
  await db.query(`SELECT pg_advisory_xact_lock(hashtext('segmentra_tag_rule_scope_guard'))`);
}

const changeKey = (c: RuleTagChange) => `${c.hostId}|${c.tagId}|${c.change}`;

/** Changes in `after` that were not already pending in `before` (i.e. caused by what happened in between). */
export function newRuleTagChanges(before: RuleTagChange[], after: RuleTagChange[]): RuleTagChange[] {
  const seen = new Set(before.map(changeKey));
  return after.filter((c) => !seen.has(changeKey(c)));
}

/** 403 body: a non-admin's write would make a tag rule assign / remove a credential-scoped tag. */
export function ruleDrivenScopeChangeBody(c: RuleTagChange): { error: string; message: string; hostname: string; tag: string; rule: string | null } {
  const rule = c.ruleName ? `tag rule "${c.ruleName}"` : 'a tag rule';
  return {
    error: CREDENTIAL_SCOPE_CHANGE_FORBIDDEN.error,
    message:
      `The change would make ${rule} ${c.change === 'assign' ? 'assign' : 'remove'} tag "${c.tagName}" ` +
      `${c.change === 'assign' ? 'to' : 'from'} host "${c.hostname}", which an SSH credential is scoped to. ` +
      'Only admins can make changes that move a host into or out of a credential scope.',
    hostname: c.hostname,
    tag: c.tagName,
    rule: c.ruleName
  };
}

/**
 * Guard for non-admin writes: call before the write (inside the transaction) and call the returned check after it.
 * The check answers the 403 body when the write causes a NEW rule-driven assignment or removal of a tag an SSH
 * credential is scoped to (pending changes that existed before the write are not the caller's doing), else null.
 * `afterHostIds` overrides the host scope of the second evaluation (e.g. a host created by the write).
 */
export async function ruleTagScopeGuard(
  db: Pick<PoolClient, 'query'>,
  opts: { hostIds?: string[] } = {},
  guardOpts: { matcher?: RegexMatcher } = {}
): Promise<(after?: { hostIds?: string[] }) => Promise<{ error: string; message: string } | null>> {
  await acquireRuleGuardLock(db);
  const before = await evaluatePendingRuleTagChanges(db, opts, guardOpts.matcher);
  return async (after) => {
    // Fail closed: with an incomplete evaluation the comparison below cannot be trusted (unevaluated conditions count
    // as "no match" in both runs and hide what the write changes).
    if (before.incomplete) return { ...TAG_RULE_EVALUATION_INCOMPLETE };
    const afterEval = await evaluatePendingRuleTagChanges(db, after ?? opts, guardOpts.matcher);
    if (afterEval.incomplete) return { ...TAG_RULE_EVALUATION_INCOMPLETE };
    const fresh = newRuleTagChanges(before.changes, afterEval.changes);
    if (fresh.length === 0) return null;
    const scoped = await credentialScopedIds('TAG', fresh.map((c) => c.tagId), db);
    const hit = fresh.find((c) => scoped.has(c.tagId));
    return hit ? ruleDrivenScopeChangeBody(hit) : null;
  };
}

export async function evaluateRule(ruleId: string): Promise<{ matched: number; total: number; enabled: boolean; incomplete?: boolean; problems?: string[] }> {
  const { rows: rules } = await pool.query(`SELECT id, enabled FROM tag_rules WHERE id = $1`, [ruleId]);
  if (!rules[0]) throw new Error('Tag rule not found');
  const result = await reconcileRuleTags();
  return {
    matched: result.perRule.get(ruleId) ?? 0, total: result.hostsEvaluated, enabled: !!rules[0].enabled,
    ...(result.incomplete ? { incomplete: true, problems: result.problems ?? [] } : {})
  };
}

export async function evaluateAllRules(): Promise<{ rulesEvaluated: number; totalMatches: number; incomplete?: boolean; problems?: string[] }> {
  const result = await reconcileRuleTags();
  let totalMatches = 0;
  for (const n of result.perRule.values()) totalMatches += n;
  return { rulesEvaluated: result.rulesEvaluated, totalMatches, ...(result.incomplete ? { incomplete: true, problems: result.problems ?? [] } : {}) };
}

/** Re-evaluate one host (a disabled host is not evaluated: its tags stay as they are until it is enabled). */
export async function evaluateHostAgainstRules(hostId: string): Promise<{ rulesMatched: number; tagsAssigned: string[] }> {
  const { rows } = await pool.query(`SELECT id FROM hosts WHERE id = $1`, [hostId]);
  if (!rows[0]) throw new Error('Host not found');
  const result = await reconcileRuleTags({ hostId });
  let rulesMatched = 0;
  for (const n of result.perRule.values()) if (n > 0) rulesMatched++;
  return { rulesMatched, tagsAssigned: result.assigned.map((a) => a.tagId) };
}
