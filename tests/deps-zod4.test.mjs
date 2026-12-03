// Dependency upgrade to Zod 4: behaviour changes that would silently alter the API.
//  - Zod 4 applies `.default()` values inside `.partial()` (Zod 3 did not). Update (PUT/PATCH) schemas built with
//    `.partial()` would turn an omitted field into its default, e.g. re-enable a host or wipe its tags with
//    `tagIds: []`. Update schemas go through `updateSchema()` (apps/api/src/lib/zod-update.ts) instead.
//  - Zod 4's `.uuid()` only accepts RFC 9562 UUIDs; PostgreSQL's uuid type accepts any 32 hex digits, so ids are
//    validated with `.guid()` (the Zod 3 behaviour).
// Run after `npm run build`: node --test tests/deps-zod4.test.mjs
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { updateSchema } = await import(new URL('../apps/api/dist/lib/zod-update.js', import.meta.url).href);

function sourceFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourceFiles(p));
    else if (/\.tsx?$/.test(name)) out.push(p);
  }
  return out;
}
const API_SOURCES = [...sourceFiles(path.join(ROOT, 'apps/api/src')), ...sourceFiles(path.join(ROOT, 'packages/shared/src'))];

test('updateSchema: omitted keys stay omitted, defaults are not applied', () => {
  const create = z.object({
    name: z.string().min(1),
    enabled: z.boolean().default(true),
    tagIds: z.array(z.string()).optional().default([]),
    priority: z.number().int().default(0),
    nested: z.object({ logic: z.enum(['AND', 'OR']).default('AND') }).optional()
  });
  // The trap this guards against: plain .partial() fills in the defaults in Zod 4.
  assert.deepEqual(create.partial().parse({ name: 'x' }), { name: 'x', enabled: true, tagIds: [], priority: 0 });

  const update = updateSchema(create);
  assert.deepEqual(update.parse({}), {});
  assert.deepEqual(update.parse({ name: 'x' }), { name: 'x' });
  assert.deepEqual(update.parse({ enabled: false }), { enabled: false });
  // A value that is sent is still validated, and defaults inside a sent object still apply.
  assert.equal(update.safeParse({ name: '' }).success, false);
  assert.equal(update.safeParse({ priority: 1.5 }).success, false);
  assert.deepEqual(update.parse({ nested: {} }), { nested: { logic: 'AND' } });
});

test('updateSchema keeps strict objects strict and allows .extend()', () => {
  const strict = z.object({ a: z.string().default('x') }).strict();
  assert.equal(updateSchema(strict).safeParse({ b: 1 }).success, false);
  const extended = updateSchema(z.object({ a: z.string().default('x') })).extend({ b: z.number() });
  assert.deepEqual(extended.parse({ b: 1 }), { b: 1 });
});

test('no .partial() on a schema that has defaults in the API sources', () => {
  const offenders = [];
  for (const file of API_SOURCES.filter((f) => !f.endsWith(path.join('lib', 'zod-update.ts')))) {
    const src = readFileSync(file, 'utf8');
    for (const m of src.matchAll(/\.partial\(\)/g)) {
      const before = src.slice(0, m.index);
      // Only an inline `z.object({ ... }).partial()` without any .default( / .prefault( in its literal is allowed.
      if (!before.endsWith('})')) { offenders.push(`${path.relative(ROOT, file)}: ${before.slice(-60).split('\n').pop()}.partial()`); continue; }
      const start = before.lastIndexOf('z.object({');
      const literal = before.slice(start);
      if (start < 0 || /\.(default|prefault)\(/.test(literal)) offenders.push(`${path.relative(ROOT, file)}: inline object with defaults`);
    }
  }
  assert.deepEqual(offenders, [], 'use updateSchema() from lib/zod-update.ts instead of .partial()');
});

test('ids are validated with .guid(), not the RFC-strict .uuid()', () => {
  const offenders = API_SOURCES.filter((f) => /\.uuid\(\)|z\.uuid\(/.test(readFileSync(f, 'utf8'))).map((f) => path.relative(ROOT, f));
  assert.deepEqual(offenders, []);
  // Ids PostgreSQL accepts but that are not RFC 9562 UUIDs (fixtures, hand-written or imported rows).
  for (const id of ['00000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 'AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA']) {
    assert.equal(z.string().guid().safeParse(id).success, true, id);
  }
  for (const bad of ['', 'not-a-uuid', '00000000-0000-0000-0000-00000000000', "1' OR '1'='1"]) {
    assert.equal(z.string().guid().safeParse(bad).success, false, bad);
  }
});

test('z.record is always called with a key schema (Zod 4 requires two arguments)', () => {
  const offenders = [];
  for (const file of API_SOURCES) {
    const src = readFileSync(file, 'utf8');
    for (const m of src.matchAll(/\.record\(\s*z\.(\w+)\(/g)) {
      if (!['string', 'enum', 'number', 'literal', 'union'].includes(m[1])) offenders.push(`${path.relative(ROOT, file)}: z.record(z.${m[1]}(...))`);
    }
  }
  assert.deepEqual(offenders, []);
});
