#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { evaluateTemplate, isBlocking, merge } from './engine';
import { evidence, formatFinding } from './plugin';

const USAGE = 'Usage: quantum-safe-check [--strict] [--fips] [--json] <template.json>...';

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { strict: { type: 'boolean' }, fips: { type: 'boolean' }, json: { type: 'boolean' } },
  });
  if (!positionals.length) throw new Error('No templates given');
  const options = { mode: values.strict ? 'strict' as const : 'transition' as const, fips: values.fips };
  const result = merge(positionals.map((file) => {
    const template = JSON.parse(readFileSync(file, 'utf8'));
    if (typeof template?.Resources !== 'object') throw new Error(`${file} is not a CloudFormation template`);
    return evaluateTemplate(template, file, options);
  }));
  if (values.json) {
    console.log(JSON.stringify(evidence(result, options), null, 2));
  } else {
    result.findings.forEach((f) => console.log(formatFinding(f)));
    result.notEvaluated.forEach((n) => console.log(`[quantum-safe] NOT EVALUATED ${n.logicalId} (${n.resourceType})`));
    console.log(`${result.checks} checks, ${result.findings.filter(isBlocking).length} blocking`);
  }
  process.exitCode = result.findings.some(isBlocking) ? 1 : 0;
} catch (e) {
  console.error(`${(e as Error).message}\n${USAGE}`);
  process.exitCode = 2;
}
