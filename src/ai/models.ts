/**
 * Firebase AI Logic hybrid models.
 *
 *  - redactor:     ONLY_ON_DEVICE   (Gemini Nano in Chrome). Raw config text is only
 *                  ever given to this model — never to the cloud. If Nano is not
 *                  available it throws, and we fall back to deterministic-only
 *                  redaction (and tell the user).
 *  - auditor:      PREFER_IN_CLOUD  Deep audit of the *sanitized* config with a
 *                  cloud Gemini model; falls back to on-device automatically
 *                  when offline / cloud unavailable.
 *  - localAuditor: ONLY_ON_DEVICE   "Air-gapped mode" — the whole pipeline stays on
 *                  the device, chunk by chunk.
 */
import { getGenerativeModel, InferenceMode, type GenerativeModel } from 'firebase/ai';
import { requireAI } from '../firebase';
import { AUDIT_SCHEMA, LOCAL_AUDIT_MAX, LOCAL_AUDIT_SCHEMA, REDACTION_SCHEMA } from './schemas';

export const REDACTOR_SYSTEM = `You are a privacy filter for network device configurations.
Placeholders like <SECRET_1>, <IP_PRIV_2>, <HOST_1> are ALREADY redacted — ignore them.
Find any REMAINING sensitive free-text values that identify a real organisation or person:
company / customer / bank names, people's names, street addresses, cities or site/building names,
circuit IDs, carrier account numbers, phone numbers, and any secret-looking strings.
They usually appear in "description", "location", "contact", "name", "comment" and "alias" lines.
Do NOT return configuration keywords, interface names (GigabitEthernet1/0/1), VLAN numbers,
protocol names, ACL names that are generic (e.g. MGMT-IN), or vendor product names.
Return each value EXACTLY as it appears in the text (verbatim substring). If nothing, return {"items":[]}.`;

export const AUDITOR_SYSTEM = `You are a senior network security engineer auditing a SANITIZED device configuration.
Sensitive values were replaced with placeholders: <SECRET_n> (passwords/keys), <WEAKSECRET_n> (a password/community/key that a local check found to be a vendor default, dictionary word or shorter than 8 chars — always report it), <HASH_n>, <IP_PRIV_n> (RFC1918),
<IP_PUB_n> (public IP), <HOST_n>, <USER_n>, <DOMAIN_n>, <ORG_n>, <FREETEXT_n> (a whole description/comment) etc. Treat placeholders as opaque — never guess them.
Audit against vendor hardening guides and CIS-style baselines: management plane (SSH v2 only, no telnet/http,
VTY ACLs, exec-timeout), AAA (TACACS+/RADIUS, local fallback), weak password types (type 0/7, MD5),
SNMP (v1/v2c communities, ACLs), logging/NTP/timestamps, control-plane protection, unused services,
segmentation/ACL hygiene (any/any rules), crypto (IKEv1, DES/3DES, SHA1, weak DH groups), and wireless security.
Rules: cite the exact config line(s) as evidence (with placeholders kept as-is), give a concrete CLI fix for the
same vendor, order findings by severity, do not invent lines that are not present, keep each field concise.`;

/** Short on-device task: few, compact findings, so Nano finishes in reasonable time on a CPU. */
export const LOCAL_AUDITOR_SYSTEM = `You audit SANITIZED network device configurations. Values like <SECRET_1> or <IP_PUB_2> are placeholders — treat them as opaque.
Report at most ${LOCAL_AUDIT_MAX} of the most serious security problems actually present: insecure management access (telnet, http), missing AAA,
weak or default secrets (<WEAKSECRET_n>), weak crypto (DES, MD5, DH group 1/2/5), any-to-any rules, risky SNMP, missing logging.
For each give a short title, a severity, a category and the exact config line as evidence. Do not invent lines. Be brief.`;

const ON_DEVICE_IO = {
  expectedInputs: [{ type: 'text' as const, languages: ['en'] }],
  expectedOutputs: [{ type: 'text' as const, languages: ['en'] }],
};

export function createRedactor(): GenerativeModel {
  return getGenerativeModel(requireAI(), {
    mode: InferenceMode.ONLY_ON_DEVICE,
    onDeviceParams: {
      createOptions: {
        ...ON_DEVICE_IO,
        initialPrompts: [{ role: 'system', content: [{ type: 'text', value: REDACTOR_SYSTEM }] }],
      },
      promptOptions: { responseConstraint: REDACTION_SCHEMA },
    },
  });
}

export function createAuditor(cloudModel: string, mode: 'hybrid' | 'cloud' = 'hybrid'): GenerativeModel {
  return getGenerativeModel(requireAI(), {
    mode: mode === 'cloud' ? InferenceMode.ONLY_IN_CLOUD : InferenceMode.PREFER_IN_CLOUD,
    inCloudParams: {
      model: cloudModel,
      systemInstruction: AUDITOR_SYSTEM,
      generationConfig: {
        temperature: 0.2,
        responseMimeType: 'application/json',
        responseJsonSchema: AUDIT_SCHEMA as unknown as Record<string, unknown>,
      },
    },
    onDeviceParams: {
      createOptions: {
        ...ON_DEVICE_IO,
        initialPrompts: [{ role: 'system', content: [{ type: 'text', value: LOCAL_AUDITOR_SYSTEM }] }],
      },
      promptOptions: { responseConstraint: LOCAL_AUDIT_SCHEMA },
    },
  });
}

export function createLocalAuditor(): GenerativeModel {
  return getGenerativeModel(requireAI(), {
    mode: InferenceMode.ONLY_ON_DEVICE,
    onDeviceParams: {
      createOptions: {
        ...ON_DEVICE_IO,
        initialPrompts: [{ role: 'system', content: [{ type: 'text', value: LOCAL_AUDITOR_SYSTEM }] }],
      },
      promptOptions: { responseConstraint: LOCAL_AUDIT_SCHEMA },
    },
  });
}

/** Chrome Prompt API availability probe (Gemini Nano). */
export type NanoAvailability = 'available' | 'downloadable' | 'downloading' | 'unavailable' | 'unsupported';

export async function probeNano(): Promise<NanoAvailability> {
  const LM = (globalThis as unknown as { LanguageModel?: { availability: (o?: unknown) => Promise<string> } }).LanguageModel;
  if (!LM?.availability) return 'unsupported';
  try {
    return (await LM.availability(ON_DEVICE_IO)) as NanoAvailability;
  } catch {
    return 'unavailable';
  }
}
