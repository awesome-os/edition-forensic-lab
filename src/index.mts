/**
 * @file src/index.mts
 * @description Awesome-OS Forensic-Lab Edition Capability (`io.github.awesome-os.edition-forensic-lab`).
 * Defines the hardened post-quantum forensic analysis workstation profile, deterministic
 * kernel boot configuration, and `cap-noqtis` evidence capsule sealing policy.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export interface ForensicTelemetryPolicy {
  readonly enabled: boolean;
  readonly crashReports: boolean;
  readonly usageMetrics: boolean;
}

export interface ChainOfCustodyPolicy {
  readonly verificationEnabled: boolean;
  readonly requireSignedManifest: boolean;
  readonly auditLogImmutable: boolean;
}

export interface EvidenceMountDefaults {
  readonly readOnly: boolean;
  readonly noExec: boolean;
  readonly noSuid: boolean;
  readonly noDev: boolean;
  readonly noAtime: boolean;
  readonly mountFlags: readonly string[];
}

export interface ForensicLabSealPolicy {
  readonly provider: string;
  readonly signatureAlgorithm: 'ML-DSA-65';
  readonly fipsStandard: 'FIPS 204';
  readonly digestAlgorithms: readonly ('SHA-256' | 'SHA3-256')[];
  readonly dualDigestRequired: boolean;
  readonly verifyOnIngest: boolean;
  readonly verifyOnExport: boolean;
  readonly rejectUnsignedCapsules: boolean;
}

export interface ForensicLabShellPreset {
  readonly shellMode: string;
  readonly theme: string;
  readonly windowManager: string;
  readonly desktopShell: string;
  readonly readOnlyEvidenceMode: boolean;
  readonly pinnedApps: readonly string[];
}

export interface ForensicLabProfile {
  readonly id: 'io.github.awesome-os.edition-forensic-lab';
  readonly edition: 'edition-forensic-lab';
  readonly kernelCapability: 'io.github.awesome-os.kernel-linux';
  readonly kernelProfile: 'hardened';
  readonly telemetry: ForensicTelemetryPolicy;
  readonly chainOfCustody: ChainOfCustodyPolicy;
  readonly evidenceMountDefaults: EvidenceMountDefaults;
  readonly sealPolicy: ForensicLabSealPolicy;
  readonly shellPreset: ForensicLabShellPreset;
  readonly includedCapabilities: readonly string[];
}

export interface ForensicLabBootConfig {
  readonly kernelCapability: 'io.github.awesome-os.kernel-linux';
  readonly kernelProfile: 'hardened';
  readonly cmdlineFlags: readonly string[];
  readonly cmdline: string;
}

interface RawEditionCatalog {
  readonly schemaVersion: number;
  readonly edition: 'edition-forensic-lab';
  readonly kernelProfile: 'hardened';
  readonly telemetry: ForensicTelemetryPolicy;
  readonly chainOfCustody: ChainOfCustodyPolicy;
  readonly evidenceMountDefaults: EvidenceMountDefaults;
  readonly sealPolicy: ForensicLabSealPolicy;
  readonly shellPreset: ForensicLabShellPreset;
  readonly capabilities: readonly string[];
  readonly bootCmdlineFlags: readonly string[];
}

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const catalog = JSON.parse(
  readFileSync(join(root, 'edition.json'), 'utf8'),
) as RawEditionCatalog;

const freezeArray = <T,>(items: readonly T[]): readonly T[] => Object.freeze([...items]);

export const FORENSIC_LAB_PROFILE: ForensicLabProfile = Object.freeze({
  id: 'io.github.awesome-os.edition-forensic-lab',
  edition: catalog.edition,
  kernelCapability: 'io.github.awesome-os.kernel-linux',
  kernelProfile: catalog.kernelProfile,
  telemetry: Object.freeze({ ...catalog.telemetry }),
  chainOfCustody: Object.freeze({ ...catalog.chainOfCustody }),
  evidenceMountDefaults: Object.freeze({
    ...catalog.evidenceMountDefaults,
    mountFlags: freezeArray(catalog.evidenceMountDefaults.mountFlags),
  }),
  sealPolicy: Object.freeze({
    ...catalog.sealPolicy,
    digestAlgorithms: freezeArray(catalog.sealPolicy.digestAlgorithms),
  }),
  shellPreset: Object.freeze({
    ...catalog.shellPreset,
    pinnedApps: freezeArray(catalog.shellPreset.pinnedApps),
  }),
  includedCapabilities: freezeArray(catalog.capabilities),
});

/**
 * Returns the complete immutable Forensic-Lab Edition profile.
 */
export function getForensicLabProfile(): ForensicLabProfile {
  return FORENSIC_LAB_PROFILE;
}

/**
 * Returns deterministic hardened kernel boot configuration and cmdline flags
 * for the Awesome-OS Forensic-Lab Edition.
 */
export function getForensicLabBootConfig(): ForensicLabBootConfig {
  const cmdlineFlags = freezeArray(catalog.bootCmdlineFlags);
  return Object.freeze({
    kernelCapability: 'io.github.awesome-os.kernel-linux',
    kernelProfile: catalog.kernelProfile,
    cmdlineFlags,
    cmdline: cmdlineFlags.join(' '),
  });
}

/**
 * Returns the `cap-noqtis` post-quantum signing and verification policy for
 * evidence capsules (ML-DSA-65 + dual SHA-256 / SHA3-256).
 */
export function getForensicLabSealPolicy(): ForensicLabSealPolicy {
  return FORENSIC_LAB_PROFILE.sealPolicy;
}
