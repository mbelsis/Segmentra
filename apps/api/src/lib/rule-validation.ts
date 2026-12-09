import net from 'node:net';

import { z } from 'zod';

/**
 * Shared validation for policy rules and policy template rules, applied at the route boundary
 * so invalid values never reach the compiler (and never get interpolated into firewall configs).
 */

export const PORTS_REGEX = /^(\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*)$/;
export const PORTS_MESSAGE = 'Invalid port format. Use: 80, 80,443, or 8000-9000 (ports 1-65535)';

/** Linux interface names: max 15 chars, no whitespace/quotes. */
export const INTERFACE_NAME_REGEX = /^[A-Za-z0-9_.:@-]{1,15}$/;
/** Interface roles are labels matched against host_interfaces.role. */
export const INTERFACE_ROLE_REGEX = /^[A-Za-z0-9_.-]{1,64}$/;

export const protocolSchema = z.enum(['tcp', 'udp', 'icmp', 'any']);
export const sourceTypeSchema = z.enum(['CIDR', 'TAG', 'VLAN', 'HOST']);
/** IN/OUT/BOTH = traffic to/from the host; FORWARD = traffic routed through the host (gateways). */
export const directionSchema = z.enum(['IN', 'OUT', 'BOTH', 'FORWARD']);
/** Destination of a FORWARD rule (IOT_ASSET = iot_assets.id). */
export const destinationTypeSchema = z.enum(['CIDR', 'TAG', 'VLAN', 'HOST', 'IOT_ASSET']);
export const interfaceScopeTypeSchema = z.enum(['ALL_INTERFACES', 'INTERFACE_ROLE', 'INTERFACE_NAME']);
export const interfaceNamesSchema = z.array(z.string().regex(INTERFACE_NAME_REGEX, 'Invalid interface name'));
export const interfaceRolesSchema = z.array(z.string().regex(INTERFACE_ROLE_REGEX, 'Invalid interface role'));
/** Rule comments end up in firewall configs: keep them single-line and free of quotes/backslashes. */
export const ruleCommentSchema = z
  .string()
  .max(255, 'Comment must be at most 255 characters')
  // \u0085 (NEL), the other C1 controls and \u2028 / \u2029 are line breaks too for Python's splitlines(), which the
  // UFW / firewalld manager script used on rule text.
  .regex(/^[^"\\\r\n`$\u0080-\u009f\u2028\u2029]*$/, 'Comment must not contain quotes, backslashes, backticks, $ or line breaks');

/** True when every port/range is within 1-65535 and ranges are ascending. */
export function portsInRange(ports: string): boolean {
  for (const part of ports.split(',')) {
    const [a, b] = part.split('-').map((x) => Number(x));
    if (!Number.isInteger(a) || a < 1 || a > 65535) return false;
    if (b !== undefined) {
      if (!Number.isInteger(b) || b < 1 || b > 65535 || b < a) return false;
    }
  }
  return true;
}

export const portsSchema = z
  .string()
  .regex(PORTS_REGEX, PORTS_MESSAGE)
  .refine(portsInRange, PORTS_MESSAGE)
  .transform((p) => normalizePorts(p));

/** Canonical port text: "00080, 443" -> "80,443" (what the compiler applies). Invalid input is returned unchanged. */
export function normalizePorts(ports: string): string;
export function normalizePorts(ports: string | null | undefined): string | null | undefined;
export function normalizePorts(ports: string | null | undefined): string | null | undefined {
  if (ports === null || ports === undefined) return ports;
  const compact = String(ports).replace(/\s+/g, '');
  if (!PORTS_REGEX.test(compact)) return ports;
  return compact
    .split(',')
    .map((part) => part.split('-').map((x) => String(Number(x))).join('-'))
    .join(',');
}

/** order_index of a rule: a non-negative PostgreSQL int. */
export const orderIndexSchema = z.number().int().min(0).max(2147483647, 'orderIndex must be at most 2147483647');

/** IPv4/IPv6 address or CIDR with a valid prefix length (no IPv6 zone id such as fe80::1%eth0: nothing compiles it). */
export function isIpOrCidr(value: string): boolean {
  const [addr, prefix, ...rest] = value.trim().split('/');
  if (rest.length > 0) return false;
  if (addr.includes('%')) return false;
  const family = net.isIP(addr);
  if (!family) return false;
  if (prefix === undefined) return true;
  // Canonical prefix only (no leading zeros): "/000" would slip past checks that read the prefix as text.
  if (!/^(0|[1-9]\d{0,2})$/.test(prefix)) return false;
  const p = Number(prefix);
  return family === 4 ? p >= 0 && p <= 32 : p >= 0 && p <= 128;
}

/**
 * Source/destination of a CIDR-type rule: a single IP/CIDR, a comma-separated list of them, or
 * "any" / "*". This mirrors what the compiler (parseAddrList) and the source resolver accept.
 */
export function isCidrList(value: string): boolean {
  const v = value.trim();
  if (/^(any|\*)$/i.test(v)) return true;
  const parts = v.split(',').map((p) => p.trim());
  return parts.length > 0 && parts.every((p) => p !== '' && isIpOrCidr(p));
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Source / destination value as it is stored. TAG / VLAN / HOST / IOT_ASSET ids are stored in lower case: the columns
 * are text, the inventory guards (lib/approved-references.ts, lib/rule-references.ts) and the name lookups of the
 * exports compare them as text, and PostgreSQL prints uuids in lower case. CIDR values are kept as typed.
 */
export function normalizeReferenceValue<T extends string | null | undefined>(type: string | null | undefined, value: T): T {
  if (typeof value !== 'string' || !type || type === 'CIDR') return value;
  const v = value.trim();
  return (UUID_REGEX.test(v) ? v.toLowerCase() : v) as T;
}

export type RuleSemanticsInput = {
  protocol?: string | null;
  ports?: string | null;
  sourceType?: string | null;
  sourceValue?: string | null;
  /** TAG sources only: limit the source to the hosts in the project group of the host the rule is deployed on. */
  sourceSameGroup?: boolean | null;
  /** When given, FORWARD/destination consistency is checked. */
  direction?: string | null;
  destinationType?: string | null;
  destinationValue?: string | null;
};

/**
 * Cross-field validation. Returns a list of human-readable problems (empty = valid).
 * Pass the *effective* rule (merged with existing values on partial updates).
 */
export function validateRuleSemantics(rule: RuleSemanticsInput): string[] {
  const problems: string[] = [];
  const ports = rule.ports ?? '';
  if (ports !== '') {
    if (!PORTS_REGEX.test(ports) || !portsInRange(ports)) problems.push(PORTS_MESSAGE);
    if (rule.protocol === 'any' || rule.protocol === 'icmp') {
      problems.push(`Ports cannot be specified when protocol is '${rule.protocol}'. Use tcp or udp, or clear the ports.`);
    }
  }
  if (rule.sourceType && rule.sourceValue !== undefined && rule.sourceValue !== null) {
    const value = String(rule.sourceValue).trim();
    if (rule.sourceType === 'CIDR') {
      if (!isCidrList(value)) problems.push(`Source value '${value}' is not a valid IP address, CIDR, comma-separated list of them, or 'any'`);
    } else if (['TAG', 'VLAN', 'HOST'].includes(rule.sourceType)) {
      if (!UUID_REGEX.test(value)) problems.push(`Source value for ${rule.sourceType} must be the ${rule.sourceType.toLowerCase()} id (uuid)`);
    }
  }
  if (rule.sourceSameGroup === true && rule.sourceType !== 'TAG') {
    problems.push('"Same project group only" applies to TAG sources; turn it off or choose a tag as the source');
  }
  if (rule.direction !== undefined) {
    const dType = rule.destinationType ?? null;
    const dValue = rule.destinationValue === null || rule.destinationValue === undefined ? '' : String(rule.destinationValue).trim();
    if (rule.direction === 'FORWARD') {
      if (!dType || !dValue) {
        problems.push('FORWARD rules require a destination (destinationType and destinationValue)');
      } else if (dType === 'CIDR') {
        if (!isCidrList(dValue)) problems.push(`Destination value '${dValue}' is not a valid IP address, CIDR, comma-separated list of them, or 'any'`);
      } else if (['TAG', 'VLAN', 'HOST', 'IOT_ASSET'].includes(dType)) {
        if (!UUID_REGEX.test(dValue)) problems.push(`Destination value for ${dType} must be the ${dType === 'IOT_ASSET' ? 'IoT asset' : dType.toLowerCase()} id (uuid)`);
      } else {
        problems.push(`Invalid destination type '${dType}'`);
      }
    } else if (dType || dValue) {
      problems.push(`Only FORWARD rules can have a destination (direction is '${rule.direction}'); clear destinationType/destinationValue`);
    }
  }
  return problems;
}
