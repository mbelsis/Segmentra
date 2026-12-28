/**
 * Parse firewall audit logs to extract communication flows
 */

export type FlowDirection = 'IN' | 'OUT' | 'FORWARD';

export interface ParsedLogEntry {
  timestamp: string;
  direction: FlowDirection;
  sourceIp: string;
  destinationIp: string;
  protocol: string;
  sourcePort?: number;
  destinationPort?: number;
  action: string;
  /** Rule comment / baseline label from the "FW-AUDIT: <ACTION> <comment>: " prefix */
  ruleLabel?: string;
  /** Logged by the baseline established/related rule (reply traffic) */
  established?: boolean;
  /** Logged by the baseline loopback rule */
  loopback?: boolean;
  inInterface?: string;
  outInterface?: string;
  /** Which log prefix the line carried: FW-AUDIT = log-only session, SEGMENTRA = enforced rule with logging on. */
  logPrefix: 'FW-AUDIT' | 'SEGMENTRA';
}

export interface CommunicationFlow {
  direction: FlowDirection;
  sourceIp: string;
  destinationIp: string;
  protocol: string;
  sourcePort?: number;
  destinationPort?: number;
  count: number;
  firstSeen: string;
  lastSeen: string;
  /** True when the flow was only seen via the baseline established/related rule */
  established?: boolean;
  /** Kernel IN= / OUT= interface of the packets (part of the flow key; absent when not logged) */
  inInterface?: string;
  outInterface?: string;
}

/**
 * IP protocol numbers as the kernel logs them when it has no name (PROTO=2) → names. Only tcp, udp
 * and icmp (incl. ICMPv6, which the compiler maps per family) can be expressed in a policy rule; see
 * COMPILER_PROTOCOLS.
 */
const PROTOCOL_NUMBERS: Record<string, string> = {
  '1': 'icmp', '2': 'igmp', '4': 'ipip', '6': 'tcp', '17': 'udp', '41': 'ipv6', '47': 'gre', '50': 'esp',
  '51': 'ah', '58': 'icmp', '89': 'ospf', '103': 'pim', '112': 'vrrp', '132': 'sctp', '136': 'udplite',
};

/** Protocols a policy rule (and so a recommendation) can express. */
export const COMPILER_PROTOCOLS = new Set(['tcp', 'udp', 'icmp']);

/** Normalise a logged protocol: names lower-cased, numbers mapped, icmpv6 → icmp. */
export function normalizeProtocol(raw: string | undefined | null): string {
  const p = String(raw ?? '').trim().toLowerCase();
  if (!p) return 'unknown';
  if (/^\d+$/.test(p)) return PROTOCOL_NUMBERS[String(Number(p))] ?? `proto-${Number(p)}`;
  if (p === 'icmpv6' || p === 'ipv6-icmp' || p === 'icmp6') return 'icmp';
  return p;
}

const MONTHS: Record<string, number> = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/**
 * Parse a log timestamp to epoch milliseconds: RFC 3339 / ISO 8601, or the classic syslog
 * "Mmm dd HH:MM:SS" (no year, local time). For the latter the current year is assumed, or the
 * previous year when that would put the stamp more than a day into the future (a December line read
 * in January). Returns null when the text is not a timestamp.
 */
export function parseLogTimestamp(ts: string, now: Date = new Date()): number | null {
  const s = String(ts ?? '').trim();
  const sys = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})$/.exec(s);
  if (sys) {
    const month = MONTHS[sys[1].toLowerCase()];
    if (month === undefined) return null;
    const build = (year: number) => new Date(year, month, Number(sys[2]), Number(sys[3]), Number(sys[4]), Number(sys[5])).getTime();
    let t = build(now.getFullYear());
    if (t > now.getTime() + 24 * 3600 * 1000) t = build(now.getFullYear() - 1);
    return Number.isFinite(t) ? t : null;
  }
  if (/^\d{4}-\d{2}-\d{2}T/.test(s)) {
    // "+0100" → "+01:00" for Date.parse
    const t = Date.parse(s.replace(/([+-]\d{2})(\d{2})$/, '$1:$2'));
    return Number.isFinite(t) ? t : null;
  }
  return null;
}

/** Longest log line that is parsed; the rest of a longer line is ignored (a kernel netfilter line is far shorter). */
export const MAX_LOG_LINE_LENGTH = 4096;
/** Lines parseFirewallLogs reads at most. */
const MAX_PARSE_LINES = 50_000;

/**
 * Parse firewall log text into entries. For small inputs only (a few hundred lines read from a host); session logs go
 * through aggregateFirewallLogFile, which never holds the whole file or every entry in memory.
 */
export function parseFirewallLogs(logContent: string, maxLines = MAX_PARSE_LINES): ParsedLogEntry[] {
  const entries: ParsedLogEntry[] = [];

  // Lines are taken one by one (never a split of the whole text) and at most `maxLines` of them are read: the text
  // comes from a managed host, which decides how much it prints.
  let seen = 0;
  for (let start = 0; start < logContent.length && seen < maxLines; ) {
    const nl = logContent.indexOf('\n', start);
    const end = nl < 0 ? logContent.length : nl;
    // An over-long line is cut here already, so no step below ever works on more than MAX_LOG_LINE_LENGTH characters.
    const line = logContent.slice(start, Math.min(end, start + MAX_LOG_LINE_LENGTH));
    start = end + 1;
    if (line.trim().length === 0) continue;
    seen++;
    try {
      const entry = parseLogLine(line);
      if (entry) {
        entries.push(entry);
      }
    } catch (error) {
      // Skip unparseable lines
      continue;
    }
  }

  return entries;
}

const IPV4 = String.raw`\d{1,3}(?:\.\d{1,3}){3}`;
const IPV6 = String.raw`[0-9a-fA-F:]*:[0-9a-fA-F:.]+`;

const isSpace = (c: number) => c === 32 || (c >= 9 && c <= 13) || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
const isWord = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;

/**
 * The last `IN=<if> OUT=<if>` pair of a line: what a global /\bIN=(\S*)\s+OUT=(\S*)/ finds last, as a single pass
 * over the text. The regex backtracks over every run of non-space characters for every "IN=" in it (quadratic on a
 * crafted line); here a run that did not match is skipped as a whole, because every other "IN=" inside it ends at the
 * same place and fails the same way.
 */
export function lastInterfacePair(text: string): { index: number; inIf: string; outIf: string } | null {
  let last: { index: number; inIf: string; outIf: string } | null = null;
  const n = text.length;
  let pos = 0;
  for (;;) {
    const idx = text.indexOf('IN=', pos);
    if (idx < 0) break;
    if (idx > 0 && isWord(text.charCodeAt(idx - 1))) { pos = idx + 1; continue; } // \b
    let e = idx + 3;
    while (e < n && !isSpace(text.charCodeAt(e))) e++;
    let w = e;
    while (w < n && isSpace(text.charCodeAt(w))) w++;
    if (w === e || !text.startsWith('OUT=', w)) { pos = Math.max(e, idx + 1); continue; }
    let f = w + 4;
    while (f < n && !isSpace(text.charCodeAt(f))) f++;
    last = { index: idx, inIf: text.slice(idx + 3, e), outIf: text.slice(w + 4, f) };
    pos = f;
  }
  return last;
}

/**
 * Action and rule label of a log prefix, as /^(?:FW-AUDIT|SEGMENTRA):\s*(ALLOW|ACCEPT|DENY|DROP)\b:?\s*(.*?):\s*(?=IN=|$)/
 * reads them, without the lazy group (it re-scans the rest of the line for every colon: quadratic on a crafted line).
 * The label ends at the first colon that is followed, after optional spaces, by "IN=" or the end of the line.
 */
export function parseLogPrefix(afterPrefix: string): { action: string; label: string } | null {
  const head = /^(?:FW-AUDIT|SEGMENTRA):\s*(ALLOW|ACCEPT|DENY|DROP)\b/.exec(afterPrefix);
  if (!head) return null;
  const n = afterPrefix.length;
  const from = head[0].length;
  const colonFirst = afterPrefix.charCodeAt(from) === 58;
  const endsLabel = (i: number) => {
    let j = i + 1;
    while (j < n && isSpace(afterPrefix.charCodeAt(j))) j++;
    return j === n || afterPrefix.startsWith('IN=', j);
  };
  // The label (the lazy group) cannot cross a line terminator ("." does not match one); the spaces before it may.
  let s = colonFirst ? from + 1 : from;
  while (s < n && isSpace(afterPrefix.charCodeAt(s))) s++;
  const term = afterPrefix.slice(s).search(/[\n\r\u2028\u2029]/);
  const stop = term < 0 ? n : s + term;
  // The optional colon after the action belongs to the prefix when a later colon can end the label.
  for (let i = afterPrefix.indexOf(':', colonFirst ? from + 1 : from); i >= 0 && i < stop; i = afterPrefix.indexOf(':', i + 1)) {
    if (endsLabel(i)) return { action: head[1], label: afterPrefix.slice(colonFirst ? from + 1 : from, i) };
  }
  if (colonFirst && endsLabel(from)) return { action: head[1], label: '' };
  return null;
}

/** text.replace(/\[[^\]]*\]/g, ' ') in one pass (the regex rescans to the end of the line for every unclosed "["). */
export function stripBracketed(text: string): string {
  let out = '';
  let pos = 0;
  for (;;) {
    const open = text.indexOf('[', pos);
    const close = open < 0 ? -1 : text.indexOf(']', open + 1);
    if (close < 0) return out + text.slice(pos);
    out += text.slice(pos, open) + ' ';
    pos = close + 1;
  }
}

/**
 * Parse a single log line. Only kernel netfilter lines are accepted (G-06): anything a local user or a service can
 * write to syslog with the marker text must not become a flow (and from there a recommendation).
 *
 * Kernel netfilter log lines (both nftables `log prefix` and iptables `-j LOG`) look like:
 *   ... kernel: [123.4] FW-AUDIT: ALLOW <comment>: IN=eth0 OUT= MAC=... SRC=1.2.3.4 DST=5.6.7.8 ... PROTO=TCP SPT=5555 DPT=22 ...
 * The compiler's prefixes are "FW-AUDIT: <ALLOW|DENY> <comment>: " for policy rules and
 * "FW-AUDIT: ALLOW: <loopback|established|mgmt_ssh|catch-all>: " for baseline/catch-all rules.
 * Required: the text before the prefix is a timestamp, optionally followed by "<host> kernel:" (rsyslog, kern.log,
 * journalctl -k) and a "[uptime]" stamp (dmesg output converted by the executor has only the timestamp); the kernel's
 * own IN= OUT= and SRC= DST= fields follow the prefix. Direction comes from IN=/OUT= (never from the comment):
 * IN set + OUT empty → inbound, IN empty + OUT set → outbound, both set → forwarded.
 */
const TIMESTAMP_RE = /^(\w+\s+\d+\s+\d+:\d+:\d+)|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/;

/** True when the text in front of the log prefix is what the kernel log sources put there (see parseLogLine). */
export function isKernelLogPreamble(pre: string): boolean {
  let rest = pre.replace(TIMESTAMP_RE, '').replace(/\[\s*\d+(?:\.\d+)?\]/g, ' ').trim();
  if (rest === '') return true;
  // "<hostname> kernel:" (rsyslog / kern.log / journalctl short-iso) or a bare "kernel:".
  rest = rest.replace(/\s+/g, ' ');
  return /^(?:\S+ )?kernel:$/.test(rest);
}

function parseLogLine(rawLine: string): ParsedLogEntry | null {
  // Never more than MAX_LOG_LINE_LENGTH characters of a line, whoever the caller is (the text comes from a host).
  const line = rawLine.length > MAX_LOG_LINE_LENGTH ? rawLine.slice(0, MAX_LOG_LINE_LENGTH) : rawLine;
  // FW-AUDIT: log-only sessions. SEGMENTRA: enforced rules with logging on.
  const prefixIdx = line.search(/FW-AUDIT|SEGMENTRA:/);
  if (prefixIdx < 0) return null;
  if (!isKernelLogPreamble(line.slice(0, prefixIdx))) return null;

  // Extract timestamp (format varies by system). Keep the zone offset of RFC 3339 stamps
  // (rsyslog high-precision, journalctl short-iso) so the UI shows the correct local time.
  const timestampMatch = line.match(TIMESTAMP_RE);
  const timestamp = timestampMatch ? timestampMatch[0] : new Date().toISOString();

  // Prefix: "FW-AUDIT: ALLOW: established: " or "FW-AUDIT: DENY my comment: "
  const afterPrefix = line.slice(prefixIdx);
  const logPrefix: ParsedLogEntry['logPrefix'] = afterPrefix.startsWith('FW-AUDIT') ? 'FW-AUDIT' : 'SEGMENTRA';
  let action = 'ALLOW';
  let ruleLabel: string | undefined;
  const prefixMatch = parseLogPrefix(afterPrefix);
  if (prefixMatch) {
    action = prefixMatch.action === 'DENY' || prefixMatch.action === 'DROP' ? 'DENY' : 'ALLOW';
    ruleLabel = prefixMatch.label.trim() || undefined;
  } else if (/^(?:FW-AUDIT|SEGMENTRA):\s*(DENY|DROP)\b/.test(afterPrefix)) {
    action = 'DENY';
  }

  // Kernel fields follow the prefix; take the LAST IN=/OUT= pair so a rule comment can't spoof it.
  const ifaceMatch = lastInterfacePair(afterPrefix);
  if (!ifaceMatch) return null; // not the kernel's field layout
  const inIf = ifaceMatch.inIf;
  const outIf = ifaceMatch.outIf;
  // ICMP error messages quote the offending packet's header in brackets
  // ("... PROTO=ICMP TYPE=3 CODE=3 [SRC=... PROTO=UDP SPT=53 DPT=40000 ...]"): those fields describe the
  // inner packet, not this one, so they are removed before any field is extracted.
  const kernel = stripBracketed(afterPrefix.slice(ifaceMatch.index));

  let direction: FlowDirection;
  if (inIf && !outIf) direction = 'IN';
  else if (!inIf && outIf) direction = 'OUT';
  else if (inIf && outIf) direction = 'FORWARD';
  else return null;

  // Kernel SRC=/DST= fields (IPv4 and IPv6); both are always present in a netfilter log line.
  const srcMatch = kernel.match(new RegExp(String.raw`\bSRC=(${IPV4}|${IPV6})`));
  const dstMatch = kernel.match(new RegExp(String.raw`\bDST=(${IPV4}|${IPV6})`));
  if (!srcMatch || !dstMatch) return null;
  const sourceIp = srcMatch[1];
  const destinationIp = dstMatch[1];

  // Kernel PROTO= field; numeric values such as PROTO=2 are mapped to names.
  let protocol = 'unknown';
  const protoMatch = kernel.match(/\bPROTO=(\w+)/);
  if (protoMatch) protocol = normalizeProtocol(protoMatch[1]);

  // Ports (SPT=12345 DPT=80): only tcp/udp have ports a rule can match.
  let sourcePort: number | undefined;
  let destinationPort: number | undefined;
  if (protocol === 'tcp' || protocol === 'udp') {
    const sptMatch = kernel.match(/\bSPT=(\d+)/);
    if (sptMatch) sourcePort = parseInt(sptMatch[1], 10);
    const dptMatch = kernel.match(/\bDPT=(\d+)/);
    if (dptMatch) destinationPort = parseInt(dptMatch[1], 10);
  }

  const label = (ruleLabel ?? '').toLowerCase();
  // iptables log prefixes are truncated to 29 chars ("FW-AUDIT: ALLOW: establishe").
  // Only the baseline rules write "ALLOW: <label>" with a colon; a policy rule's comment follows the action directly.
  const baseline = /^(?:FW-AUDIT|SEGMENTRA):\s*(?:ALLOW|ACCEPT):/.test(afterPrefix);
  const established = baseline && label.startsWith('establish');
  const loopback = (baseline && label === 'loopback') || inIf === 'lo' || outIf === 'lo';

  return {
    timestamp,
    direction,
    sourceIp,
    destinationIp,
    protocol,
    sourcePort,
    destinationPort,
    action,
    ruleLabel,
    established,
    loopback,
    inInterface: inIf || undefined,
    outInterface: outIf || undefined,
    logPrefix
  };
}

/**
 * The source-port part of a flow key: '~' (not part of the key) for tcp/udp, the port (or '*' when the line has
 * none) for every other protocol. Exported for tests.
 */
export function flowKeySourcePort(entry: Pick<ParsedLogEntry, 'protocol' | 'sourcePort'>): string {
  const proto = String(entry.protocol ?? '').toLowerCase();
  if (proto === 'tcp' || proto === 'udp') return '~';
  return String(entry.sourcePort ?? '*');
}

type FlowAcc = CommunicationFlow & { firstMs: number | null; lastMs: number | null };

/**
 * Incremental flow grouping: entries are added one at a time, so a log never has to be held in memory as a whole.
 * At most `maxFlows` distinct flows are kept, the first ones seen; entries of further flows are only counted
 * (`droppedEntries`).
 */
export class FlowAccumulator {
  private readonly flowMap = new Map<string, FlowAcc>();
  droppedEntries = 0;

  constructor(private readonly now: Date = new Date(), private readonly maxFlows = Number.POSITIVE_INFINITY) {}

  add(entry: ParsedLogEntry): void {
    // Loopback packets are never filtered by Segmentra. Forwarded packets are kept (direction FORWARD):
    // gateways filter them with FORWARD rules, and consumers that only handle IN/OUT skip them.
    if (entry.loopback) return;

    // Create a key for this flow (the interfaces are part of it: interface-scoped rules depend on them).
    // The source port of a tcp/udp packet is not part of it: every new connection of a client uses another
    // ephemeral source port, so keyed with it each connection would be its own flow and one busy service would
    // fill maxFlows. The flow keeps a source port only while every packet used the same one.
    const key = [
      entry.direction, entry.sourceIp, entry.destinationIp, entry.protocol,
      flowKeySourcePort(entry), entry.destinationPort ?? '*', entry.inInterface ?? '', entry.outInterface ?? '',
    ].join('|');
    const ms = parseLogTimestamp(entry.timestamp, this.now);

    let flow = this.flowMap.get(key);
    if (!flow) {
      if (this.flowMap.size >= this.maxFlows) {
        this.droppedEntries++;
        return;
      }
      flow = {
        direction: entry.direction,
        sourceIp: entry.sourceIp,
        destinationIp: entry.destinationIp,
        protocol: entry.protocol,
        sourcePort: entry.sourcePort,
        destinationPort: entry.destinationPort,
        count: 0,
        firstSeen: entry.timestamp,
        lastSeen: entry.timestamp,
        established: !!entry.established,
        ...(entry.inInterface ? { inInterface: entry.inInterface } : {}),
        ...(entry.outInterface ? { outInterface: entry.outInterface } : {}),
        firstMs: ms,
        lastMs: ms,
      };
      this.flowMap.set(key, flow);
    } else if (flow.sourcePort !== undefined && flow.sourcePort !== entry.sourcePort) {
      // Several connections between the same endpoints and service: there is no single source port to show.
      delete flow.sourcePort;
    }

    flow.count++;
    // A flow is "established-only" if every packet came through the established baseline rule.
    if (!entry.established) flow.established = false;
    // Compare as points in time ("Dec  1" is later than "Nov 30"); fall back to text only when unparseable.
    const earlier = ms !== null && flow.firstMs !== null ? ms < flow.firstMs : entry.timestamp < flow.firstSeen;
    const later = ms !== null && flow.lastMs !== null ? ms > flow.lastMs : entry.timestamp > flow.lastSeen;
    if (earlier) {
      flow.firstSeen = entry.timestamp;
      flow.firstMs = ms;
    }
    if (later) {
      flow.lastSeen = entry.timestamp;
      flow.lastMs = ms;
    }
  }

  get size(): number {
    return this.flowMap.size;
  }

  flows(): CommunicationFlow[] {
    return Array.from(this.flowMap.values())
      .map(({ firstMs: _f, lastMs: _l, ...flow }) => flow)
      .sort((a, b) => b.count - a.count);
  }
}

/**
 * Group parsed log entries into communication flows
 */
export function groupCommunicationFlows(entries: ParsedLogEntry[], now: Date = new Date()): CommunicationFlow[] {
  const acc = new FlowAccumulator(now);
  for (const entry of entries) acc.add(entry);
  return acc.flows();
}

// ---- Session logs: streaming aggregation with bounded memory and bounded stored size (G-01) ------------------------

const envInt = (name: string, def: number, min: number, max: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= min ? Math.min(Math.floor(n), max) : def;
};

/** Limits for collected session logs. Env: SEGMENTRA_SESSION_LOG_MAX_BYTES, SEGMENTRA_SESSION_MAX_FLOWS, SEGMENTRA_SESSION_MAX_ENTRIES. */
export const SESSION_LOG_LIMITS = {
  /** Bytes of a collected log that are read (the rest is ignored and the result is marked truncated). Default 50 MB. */
  maxBytes: envInt('SEGMENTRA_SESSION_LOG_MAX_BYTES', 50 * 1024 * 1024, 1024, 2 * 1024 * 1024 * 1024),
  /** Distinct flows kept (sorted by packet count when stored). Default 20000. */
  maxFlows: envInt('SEGMENTRA_SESSION_MAX_FLOWS', 20_000, 10, 1_000_000),
  /** Parsed entries kept as a sample (the first ones of the log; no raw line per entry). Default 500. */
  maxSampleEntries: envInt('SEGMENTRA_SESSION_MAX_ENTRIES', 500, 0, 100_000),
  /** Raw lines kept as a sample, each cut to maxLineLength. */
  maxSampleLines: 50,
  /** Longer lines are cut (a kernel netfilter line is far shorter). */
  maxLineLength: MAX_LOG_LINE_LENGTH,
};

export type SessionLogLimits = typeof SESSION_LOG_LIMITS;

export type SampleLogEntry = ParsedLogEntry;

/** What a session stores as its log (log_data / raw_log_data): flows plus bounded samples and counters. */
export interface AggregatedSessionLog {
  /** First parsed entries (sample, at most maxSampleEntries). entryCount is the real number. */
  entries: SampleLogEntry[];
  entryCount: number;
  flows: CommunicationFlow[];
  flowCount: number;
  /** More distinct flows than maxFlows: their entries are counted in droppedFlowEntries only. */
  flowsTruncated: boolean;
  droppedFlowEntries: number;
  /** Non-empty lines read and how many of them were firewall lines that parsed. */
  lineCount: number;
  bytesRead: number;
  /** First raw firewall lines (sample, each cut to maxLineLength). */
  sampleLines: string[];
  /** The log was larger than maxBytes (or the download was capped): only its beginning was read. */
  truncated: boolean;
}

/** Collects lines one by one. */
export class SessionLogAggregator {
  private readonly acc: FlowAccumulator;
  private readonly sample: SampleLogEntry[] = [];
  private readonly sampleLines: string[] = [];
  entryCount = 0;
  lineCount = 0;
  bytesRead = 0;
  truncated = false;

  constructor(private readonly limits: SessionLogLimits = SESSION_LOG_LIMITS, now: Date = new Date()) {
    this.acc = new FlowAccumulator(now, limits.maxFlows);
  }

  addLine(raw: string): void {
    const line = raw.length > this.limits.maxLineLength ? raw.slice(0, this.limits.maxLineLength) : raw;
    if (!line.trim()) return;
    this.lineCount++;
    let entry: ParsedLogEntry | null = null;
    try {
      entry = parseLogLine(line);
    } catch {
      entry = null;
    }
    if (!entry) return;
    this.entryCount++;
    if (this.sample.length < this.limits.maxSampleEntries) this.sample.push(entry);
    if (this.sampleLines.length < this.limits.maxSampleLines) this.sampleLines.push(line.slice(0, 1000));
    this.acc.add(entry);
  }

  result(): AggregatedSessionLog {
    const flows = this.acc.flows();
    return {
      entries: this.sample,
      entryCount: this.entryCount,
      flows,
      flowCount: flows.length,
      flowsTruncated: this.acc.droppedEntries > 0,
      droppedFlowEntries: this.acc.droppedEntries,
      lineCount: this.lineCount,
      bytesRead: this.bytesRead,
      sampleLines: this.sampleLines,
      truncated: this.truncated,
    };
  }
}

/** Aggregate log text held in memory (small inputs, tests). */
export function aggregateFirewallLogText(text: string, limits: SessionLogLimits = SESSION_LOG_LIMITS, now: Date = new Date()): AggregatedSessionLog {
  const agg = new SessionLogAggregator(limits, now);
  const slice = Buffer.byteLength(text) > limits.maxBytes ? Buffer.from(text).subarray(0, limits.maxBytes).toString('utf8') : text;
  agg.truncated = slice.length !== text.length;
  agg.bytesRead = Buffer.byteLength(slice);
  for (const line of slice.split('\n')) agg.addLine(line);
  return agg.result();
}

/**
 * Stream a collected session log file into flows without reading it into memory: chunks are split into lines as they
 * arrive (an over-long line is cut, never buffered whole), at most `limits.maxBytes` are read, and only the bounded
 * result is returned. Awaiting each chunk keeps the event loop responsive while a large file is parsed.
 */
export async function aggregateFirewallLogFile(
  filePath: string,
  limits: SessionLogLimits = SESSION_LOG_LIMITS,
  now: Date = new Date()
): Promise<AggregatedSessionLog> {
  const { createReadStream, statSync } = await import('node:fs');
  const agg = new SessionLogAggregator(limits, now);
  let size = 0;
  try {
    size = statSync(filePath).size;
  } catch {
    return agg.result();
  }
  const end = Math.min(size, limits.maxBytes);
  agg.truncated = size > limits.maxBytes;
  if (end === 0) return agg.result();
  const stream = createReadStream(filePath, { start: 0, end: end - 1, highWaterMark: 256 * 1024 });
  let carry = '';
  let skippingLongLine = false;
  const decoder = new (await import('node:string_decoder')).StringDecoder('utf8');
  for await (const chunk of stream as AsyncIterable<Buffer>) {
    agg.bytesRead += chunk.length;
    let text = carry + decoder.write(chunk);
    carry = '';
    let start = 0;
    for (;;) {
      const nl = text.indexOf('\n', start);
      if (nl < 0) break;
      if (skippingLongLine) skippingLongLine = false; // the rest of an over-long line ends here; it was already cut
      else agg.addLine(text.slice(start, nl));
      start = nl + 1;
    }
    const rest = text.slice(start);
    text = '';
    if (skippingLongLine) continue;
    if (rest.length > limits.maxLineLength) {
      agg.addLine(rest.slice(0, limits.maxLineLength));
      skippingLongLine = true;
    } else {
      carry = rest;
    }
  }
  carry += decoder.end();
  if (carry && !skippingLongLine) agg.addLine(carry);
  return agg.result();
}

/** Only the stored summary fields of a session log (no entries/flows/samples): for list endpoints. */
export const SESSION_LOG_SUMMARY_KEYS = [
  'entryCount', 'flowCount', 'flowsTruncated', 'droppedFlowEntries', 'truncated', 'bytesRead', 'log_source', 'logWarning',
  'error', 'start_error', 'start_failed', 'interrupted', 'restore', 'restore_error', 'restore_failed_at', 'restoreSkipped',
  'restored_at', 'rulesChangedSinceTest',
] as const;

/**
 * SQL expression for the summary of a stored session log column: the summary keys, plus entryCount / flowCount for
 * logs stored by older versions (which have only the arrays). Never the arrays themselves.
 */
export function sessionLogSummarySql(col: string): string {
  const keys = SESSION_LOG_SUMMARY_KEYS.map((k) => `'${k}'`).join(', ');
  return `(CASE WHEN ${col} IS NULL OR jsonb_typeof(${col}) <> 'object' THEN NULL ELSE
     (SELECT COALESCE(jsonb_object_agg(k, v), '{}'::jsonb) FROM jsonb_each(${col}) AS e(k, v) WHERE k IN (${keys}))
     || jsonb_build_object(
          'entryCount', COALESCE(${col}->'entryCount', CASE WHEN jsonb_typeof(${col}->'entries') = 'array' THEN to_jsonb(jsonb_array_length(${col}->'entries')) ELSE '0'::jsonb END),
          'flowCount', COALESCE(${col}->'flowCount', CASE WHEN jsonb_typeof(${col}->'flows') = 'array' THEN to_jsonb(jsonb_array_length(${col}->'flows')) ELSE '0'::jsonb END))
   END)`;
}

/** Page parameters for session log arrays (?entryOffset=&entryLimit=&flowOffset=&flowLimit=). */
export function sessionLogPage(q: Record<string, unknown>): { entryOffset: number; entryLimit: number; flowOffset: number; flowLimit: number } {
  const int = (v: unknown, def: number, min: number, max: number) => {
    const n = Number(v);
    return v !== undefined && v !== '' && Number.isFinite(n) ? Math.min(Math.max(Math.floor(n), min), max) : def;
  };
  return {
    entryOffset: int(q.entryOffset, 0, 0, 10_000_000),
    entryLimit: int(q.entryLimit, 100, 0, 1000),
    flowOffset: int(q.flowOffset, 0, 0, 10_000_000),
    flowLimit: int(q.flowLimit, 1000, 0, 5000),
  };
}

/**
 * SQL selecting one page of a stored session log column: `<alias>_meta` (everything but the arrays and samples, plus
 * entryCount/flowCount), `<alias>_entries` and `<alias>_flows` (the requested slices). Parameters $p..$p+3 are
 * entryOffset, entryLimit, flowOffset, flowLimit. Only the slices reach the API process, however large the column is.
 */
export function sessionLogPageSql(col: string, alias: string, p: number): string {
  const slice = (key: string, off: number, lim: number) =>
    `(SELECT COALESCE(jsonb_agg(x.e ORDER BY x.i), '[]'::jsonb)
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(${col}->'${key}') = 'array' THEN ${col}->'${key}' ELSE '[]'::jsonb END) WITH ORDINALITY AS x(e, i)
       WHERE x.i > $${off}::bigint AND x.i <= $${off}::bigint + $${lim}::bigint)`;
  return `CASE WHEN ${col} IS NULL OR jsonb_typeof(${col}) <> 'object' THEN ${col} ELSE (${col} - 'entries' - 'flows' - 'sampleLines')
            || jsonb_build_object(
                 'entryCount', COALESCE(${col}->'entryCount', CASE WHEN jsonb_typeof(${col}->'entries') = 'array' THEN to_jsonb(jsonb_array_length(${col}->'entries')) ELSE '0'::jsonb END),
                 'flowCount', COALESCE(${col}->'flowCount', CASE WHEN jsonb_typeof(${col}->'flows') = 'array' THEN to_jsonb(jsonb_array_length(${col}->'flows')) ELSE '0'::jsonb END),
                 'storedEntries', CASE WHEN jsonb_typeof(${col}->'entries') = 'array' THEN jsonb_array_length(${col}->'entries') ELSE 0 END,
                 'sampleLines', COALESCE(${col}->'sampleLines', '[]'::jsonb)) END AS ${alias}_meta,
          ${slice('entries', p, p + 1)} AS ${alias}_entries,
          ${slice('flows', p + 2, p + 3)} AS ${alias}_flows`;
}

/** Assemble the paged log object from a row selected with sessionLogPageSql. */
export function pagedSessionLog(row: any, alias: string, page: ReturnType<typeof sessionLogPage>): Record<string, unknown> | null {
  const meta = row[`${alias}_meta`];
  if (!meta || typeof meta !== 'object') return meta ?? null;
  // Old rows kept the raw line per entry: never send it.
  const entries = (row[`${alias}_entries`] ?? []).map((e: any) => {
    if (e && typeof e === 'object' && 'rawLine' in e) { const { rawLine: _r, ...rest } = e; return rest; }
    return e;
  });
  return {
    ...meta,
    entries,
    flows: row[`${alias}_flows`] ?? [],
    page: { ...page },
  };
}

/**
 * Full rule name for a log line. iptables keeps only 29 bytes of a log prefix, so "Legacy service is closed" arrives as
 * "Legacy serv". `rules` holds the comments of the host's deployed policies, newest deployment first. A rule named exactly
 * like the label wins; otherwise the newest deployment (`deploymentId`) with names of the same action that start with the
 * label decides, when that is one name. A label that matches nothing, or several rules of that deployment, is returned as
 * it is: a guess would name the wrong rule.
 */
export function expandRuleLabel(
  label: string | null | undefined,
  action: string,
  rules: Array<{ comment: string | null; action: string; deploymentId?: string }>
): string | null {
  if (!label) return null;
  const matches = rules.filter((r) => r.comment && r.action === action && r.comment.startsWith(label));
  if (matches.some((r) => r.comment === label)) return label;
  const names = new Set(matches.filter((r) => r.deploymentId === matches[0].deploymentId).map((r) => r.comment!));
  return names.size === 1 ? [...names][0] : label;
}
