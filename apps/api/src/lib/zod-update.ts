import { z } from 'zod';

type StripDefault<T> = T extends z.ZodDefault<infer I> ? I : T extends z.ZodPrefault<infer I> ? I : T;
type UpdateShape<S extends z.ZodRawShape> = { [K in keyof S]: z.ZodOptional<StripDefault<S[K]>> };

function stripDefault(schema: z.ZodType): z.ZodType {
  if (schema instanceof z.ZodDefault || schema instanceof z.ZodPrefault) return stripDefault(schema.unwrap() as z.ZodType);
  return schema;
}

/**
 * Partial schema for update (PUT/PATCH) bodies: every key optional and **no defaults**.
 *
 * Zod 4 applies `.default()` values inside `.partial()` (Zod 3 did not), so `createSchema.partial()`
 * would turn an omitted field into its default and an update would silently reset it (e.g.
 * `enabled: true`). Use this instead of `.partial()` on any schema that has defaults.
 */
export function updateSchema<S extends z.ZodRawShape>(schema: z.ZodObject<S>): z.ZodObject<UpdateShape<S>> {
  const shape: Record<string, z.ZodType> = {};
  for (const [key, value] of Object.entries(schema.shape)) shape[key] = stripDefault(value as z.ZodType).optional();
  return schema.extend(shape) as unknown as z.ZodObject<UpdateShape<S>>;
}
