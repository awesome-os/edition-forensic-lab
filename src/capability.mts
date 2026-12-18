/**
 * @file src/capability.mts
 * @description Awesome-OS Capability entrypoint (`io.github.awesome-os.edition-forensic-lab`).
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  FORENSIC_LAB_PROFILE,
  getForensicLabBootConfig,
  getForensicLabProfile,
  getForensicLabSealPolicy,
} from './index.mts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

export const capabilityManifest = JSON.parse(
  readFileSync(join(root, 'manifest.json'), 'utf8'),
) as Record<string, unknown>;

export {
  FORENSIC_LAB_PROFILE,
  getForensicLabBootConfig,
  getForensicLabProfile,
  getForensicLabSealPolicy,
};

export function createForensicLabEditionCapability() {
  return {
    'edition.forensic-lab': () => getForensicLabProfile(),
    'edition.forensic-lab.profile': () => getForensicLabProfile(),
    'edition.forensic-lab.bootConfig': () => getForensicLabBootConfig(),
    'edition.forensic-lab.sealPolicy': () => getForensicLabSealPolicy(),
  };
}
