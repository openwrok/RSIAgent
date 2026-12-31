// Small JSON Schema checker for the keywords the view response schemas use.
import { readFileSync } from 'node:fs';

const NORMS = new URL('../../../docs/phase2/norms/n7-views-findings/schemas/', import.meta.url);

const typeOf = (value) => {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (Number.isInteger(value)) return 'integer';
  return typeof value;
};

export function check(schema, value, path = '$') {
  const errors = [];
  const fail = (text) => errors.push(`${path}: ${text}`);
  const passes = (sub) => check(sub, value, path).length === 0;
  const type = typeOf(value);
  if (schema.type) {
    const allowed = [schema.type].flat();
    if (!allowed.includes(type) && !(type === 'integer' && allowed.includes('number'))) fail(`type ${type}`);
  }
  if ('const' in schema && value !== schema.const) fail('const');
  if (schema.enum && !schema.enum.includes(value)) fail('enum');
  if (schema.allOf) for (const sub of schema.allOf) errors.push(...check(sub, value, path));
  if (schema.anyOf && !schema.anyOf.some(passes)) fail('anyOf');
  if (schema.oneOf && schema.oneOf.filter(passes).length !== 1) fail('oneOf');
  if (schema.not && passes(schema.not)) fail('not');
  if (schema.if) {
    if (passes(schema.if)) {
      if (schema.then) errors.push(...check(schema.then, value, path));
    } else if (schema.else) {
      errors.push(...check(schema.else, value, path));
    }
  }
  if (type === 'string') {
    if (schema.pattern && !new RegExp(schema.pattern, 'u').test(value)) fail('pattern');
    if (schema.maxLength !== undefined && [...value].length > schema.maxLength) fail('maxLength');
  }
  if (type === 'integer' || type === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) fail('minimum');
    if (schema.maximum !== undefined && value > schema.maximum) fail('maximum');
  }
  if (type === 'array') {
    if (schema.minItems !== undefined && value.length < schema.minItems) fail('minItems');
    if (schema.maxItems !== undefined && value.length > schema.maxItems) fail('maxItems');
    if (schema.items) value.forEach((item, i) => errors.push(...check(schema.items, item, `${path}[${i}]`)));
  }
  if (type === 'object') {
    for (const key of schema.required ?? []) if (!Object.hasOwn(value, key)) fail(`missing ${key}`);
    for (const [key, item] of Object.entries(value)) {
      if (schema.properties && Object.hasOwn(schema.properties, key)) {
        errors.push(...check(schema.properties[key], item, `${path}.${key}`));
      } else if (schema.additionalProperties === false) {
        fail(`unknown key ${key}`);
      }
    }
  }
  return errors;
}

export function normSchema(name) {
  return JSON.parse(readFileSync(new URL(`${name}.schema.json`, NORMS), 'utf8'));
}

export const responseSchema = (view) => normSchema(`${view}.response`);
