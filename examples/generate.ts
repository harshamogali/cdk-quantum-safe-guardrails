import { writeFileSync } from 'node:fs';
import { listenerScp, RULES } from '../src';

// Titles checked against SP 800-53 Rev. 5 and CSF 2.0.
const CONTROLS: Record<string, string> = {
  'AC-4': 'Information Flow Enforcement', 'AU-2': 'Event Logging', 'AU-12': 'Audit Record Generation',
  'CM-2': 'Baseline Configuration', 'CM-6': 'Configuration Settings', 'CM-7': 'Least Functionality',
  'CM-8': 'System Component Inventory', 'RA-3': 'Risk Assessment', 'SC-7': 'Boundary Protection',
  'SC-8': 'Transmission Confidentiality and Integrity', 'SC-8(1)': 'Cryptographic Protection (in transit)',
  'SC-12': 'Cryptographic Key Establishment and Management', 'SC-12(3)': 'Asymmetric Keys',
  'SC-13': 'Cryptographic Protection', 'SC-17': 'Public Key Infrastructure Certificates',
  'SC-28': 'Protection of Information at Rest', 'SI-7(15)': 'Code Authentication',
};
const CSF: Record<string, string> = {
  'ID.AM-02': 'Software, service and system inventories', 'ID.RA-01': 'Vulnerabilities identified and recorded',
  'PR.DS-01': 'Data at rest protected', 'PR.DS-02': 'Data in transit protected',
  'PR.PS-01': 'Configuration management', 'PR.PS-04': 'Log records generated',
};
const title = (map: Record<string, string>, id: string) => {
  if (!map[id]) throw new Error(`No title for ${id}`);
  return map[id];
};
const reverse = (map: Record<string, string>, pick: (r: (typeof RULES)[number]) => string[]) => {
  const used = [...new Set(RULES.flatMap(pick))];
  return Object.keys(map).filter((id) => used.includes(id) && title(map, id))
    .map((id) => `| ${id} | ${map[id]} | ${RULES.filter((r) => pick(r).includes(id)).map((r) => r.id).join(', ')} |`);
};
RULES.forEach((r) => { r.nist.sp80053.forEach((c) => title(CONTROLS, c)); r.nist.csf.forEach((c) => title(CSF, c)); });

const lines = [
  '# Guardrails and NIST mapping', '',
  '<!-- Generated from src/rules.ts by `npm run generate`. Do not edit by hand. -->', '',
  'The mapping is the author\'s reading of which controls each check **supports**. It is not published or endorsed by NIST, and passing the checks does not by itself satisfy a control. Your assessor decides that.', '',
  '## By guardrail', '',
  '| ID | Guardrail | Transition mode | SP 800-53 Rev. 5 | CSF 2.0 | Publications |', '|---|---|---|---|---|---|',
  ...RULES.map((r) => `| ${r.id} | ${r.title} | ${r.severity} | ${r.nist.sp80053.join(', ')} | ${r.nist.csf.join(', ')} | ${r.nist.publications.join(', ')} |`), '',
  '## By SP 800-53 control', '', '| Control | Title | Guardrails |', '|---|---|---|', ...reverse(CONTROLS, (r) => r.nist.sp80053), '',
  '## By CSF 2.0 subcategory', '', '| Subcategory | Outcome (short form) | Guardrails |', '|---|---|---|', ...reverse(CSF, (r) => r.nist.csf), '',
  '## Why each guardrail exists', '',
  ...RULES.flatMap((r) => [`### ${r.id}: ${r.title}`, '', r.nist.rationale, '', `- **Applies to:** ${r.resourceTypes.map((t) => `\`${t}\``).join(', ')}`, `- **Fix:** ${r.fix}`, '']),
];
writeFileSync('docs/NIST-MAPPING.md', lines.join('\n').trimEnd() + '\n');
for (const [file, o] of [['', {}], ['-strict', { mode: 'strict' as const }], ['-fips', { fips: true }]] as const) {
  writeFileSync(`policies/scp-quantum-safe-listeners${file}.json`, JSON.stringify(listenerScp(o), null, 2) + '\n');
}
