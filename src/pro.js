/**
 * fixqueue — optional paid-tier feature gate.
 *
 * The free CLI is complete: merging, dedupe, EPSS/KEV enrichment, scoring,
 * suppression and reporting all run without a paid plan. Paid value is
 * delivered as services around the tool (hosted feed mirroring, team
 * dashboards, tracker integrations, support), never by disabling free
 * functionality. This gate records explicit operator opt-in only.
 * @module fixqueue/pro
 */

const TRUTHY = new Set(['1', 'true', 'yes', 'on']);

/**
 * @param {Record<string,string|undefined>} [environ]
 * @returns {boolean} True only when FIXQUEUE_PRO is explicitly truthy.
 */
export function proEnabled(environ = process.env) {
  return TRUTHY.has(String(environ.FIXQUEUE_PRO || '').trim().toLowerCase());
}
