import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  FORENSIC_LAB_PROFILE,
  getForensicLabBootConfig,
  getForensicLabProfile,
  getForensicLabSealPolicy,
} from '../src/index.mts';
import {
  capabilityManifest,
  createForensicLabEditionCapability,
} from '../src/capability.mts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

test('FORENSIC_LAB_PROFILE enforces hardened kernel, zero telemetry, read-only mounts, and chain-of-custody', () => {
  assert.equal(FORENSIC_LAB_PROFILE.id, 'io.github.awesome-os.edition-forensic-lab');
  assert.equal(FORENSIC_LAB_PROFILE.edition, 'edition-forensic-lab');
  assert.equal(FORENSIC_LAB_PROFILE.kernelCapability, 'io.github.awesome-os.kernel-linux');
  assert.equal(FORENSIC_LAB_PROFILE.kernelProfile, 'hardened');

  assert.equal(FORENSIC_LAB_PROFILE.telemetry.enabled, false);
  assert.equal(FORENSIC_LAB_PROFILE.telemetry.crashReports, false);
  assert.equal(FORENSIC_LAB_PROFILE.telemetry.usageMetrics, false);

  assert.equal(FORENSIC_LAB_PROFILE.chainOfCustody.verificationEnabled, true);
  assert.equal(FORENSIC_LAB_PROFILE.chainOfCustody.requireSignedManifest, true);
  assert.equal(FORENSIC_LAB_PROFILE.chainOfCustody.auditLogImmutable, true);

  assert.equal(FORENSIC_LAB_PROFILE.evidenceMountDefaults.readOnly, true);
  assert.equal(FORENSIC_LAB_PROFILE.evidenceMountDefaults.noExec, true);
  assert.equal(FORENSIC_LAB_PROFILE.evidenceMountDefaults.noSuid, true);
  assert.equal(FORENSIC_LAB_PROFILE.evidenceMountDefaults.noDev, true);
  assert.ok(FORENSIC_LAB_PROFILE.evidenceMountDefaults.mountFlags.includes('ro'));
  assert.ok(FORENSIC_LAB_PROFILE.evidenceMountDefaults.mountFlags.includes('noexec'));

  const expectedCapabilities = [
    'io.github.awesome-os.cap-wm',
    'io.github.awesome-os.cap-desktop',
    'io.github.awesome-os.cap-noqtis',
    'io.github.awesome-os.cap-forensic',
    'io.github.awesome-os.cap-rkanary',
    'io.github.awesome-os.cap-pacwiz',
    'io.github.awesome-os.cap-labels',
    'io.github.awesome-os.cap-scheduler',
    'io.github.awesome-os.cap-updater',
    'io.github.awesome-os.cap-recovery',
  ];
  assert.deepEqual(FORENSIC_LAB_PROFILE.includedCapabilities, expectedCapabilities);
  assert.deepEqual(FORENSIC_LAB_PROFILE.shellPreset, {
    shellMode: 'win311',
    theme: 'high-contrast',
    windowManager: 'io.github.awesome-os.cap-wm',
    desktopShell: 'io.github.awesome-os.cap-desktop',
    readOnlyEvidenceMode: true,
    pinnedApps: [
      'File Integrity Checker',
      'Label Auditor',
      'cap-forensic',
      'cap-rkanary',
      'cap-pacwiz',
      'Terminal',
      'Everyday Guides',
    ],
  });
  assert.equal(getForensicLabProfile(), FORENSIC_LAB_PROFILE);
});

test('getForensicLabBootConfig returns deterministic hardened kernel cmdline flags', () => {
  const first = getForensicLabBootConfig();
  const second = getForensicLabBootConfig();

  assert.equal(first.kernelCapability, 'io.github.awesome-os.kernel-linux');
  assert.equal(first.kernelProfile, 'hardened');
  assert.deepEqual(first.cmdlineFlags, second.cmdlineFlags);
  assert.equal(first.cmdline, second.cmdline);
  assert.equal(first.cmdline, first.cmdlineFlags.join(' '));

  for (const flag of [
    'lockdown=confidentiality',
    'iommu=force',
    'slab_nomerge',
    'init_on_alloc=1',
    'audit=1',
  ]) {
    assert.ok(first.cmdlineFlags.includes(flag), `Missing required kernel flag: ${flag}`);
  }
});

test('getForensicLabSealPolicy specifies ML-DSA-65 and dual SHA-256/SHA3-256 via cap-noqtis', () => {
  const policy = getForensicLabSealPolicy();
  assert.equal(policy.provider, 'io.github.awesome-os.cap-noqtis');
  assert.equal(policy.signatureAlgorithm, 'ML-DSA-65');
  assert.equal(policy.fipsStandard, 'FIPS 204');
  assert.deepEqual(policy.digestAlgorithms, ['SHA-256', 'SHA3-256']);
  assert.equal(policy.dualDigestRequired, true);
  assert.equal(policy.verifyOnIngest, true);
  assert.equal(policy.verifyOnExport, true);
  assert.equal(policy.rejectUnsignedCapsules, true);
});

test('Capability manifest, runtime entrypoint, and prebuilt/manifest conform to SemVer-Triplet Algebra', () => {
  assert.equal(capabilityManifest.id, 'io.github.awesome-os.edition-forensic-lab');
  assert.equal(capabilityManifest.license, 'Apache-2.0');
  assert.equal(capabilityManifest.isolation, 'section');
  assert.equal(capabilityManifest.kernelProfile, 'hardened');
  assert.deepEqual(capabilityManifest.kinds, ['edition']);
  assert.deepEqual(capabilityManifest.requires, [
    'io.github.awesome-os.kernel-linux',
    'io.github.awesome-os.cap-wm',
    'io.github.awesome-os.cap-desktop',
    'io.github.awesome-os.cap-noqtis',
    'io.github.awesome-os.cap-forensic',
    'io.github.awesome-os.cap-rkanary',
    'io.github.awesome-os.cap-pacwiz',
    'io.github.awesome-os.cap-labels',
    'io.github.awesome-os.cap-scheduler',
    'io.github.awesome-os.cap-updater',
    'io.github.awesome-os.cap-recovery',
  ]);
  assert.deepEqual(capabilityManifest.provides, [
    'edition.forensic-lab',
    'edition.forensic-lab.profile',
    'edition.forensic-lab.bootConfig',
    'edition.forensic-lab.sealPolicy',
  ]);
  assert.match(
    String(capabilityManifest.version),
    /^0\.0\.0-t[a-f0-9]{8}\.[a-f0-9]{8}\.[a-f0-9]{8}\.0$/,
  );

  const cap = createForensicLabEditionCapability();
  assert.equal(cap['edition.forensic-lab'](), FORENSIC_LAB_PROFILE);
  assert.equal(cap['edition.forensic-lab.profile'](), FORENSIC_LAB_PROFILE);
  assert.deepEqual(cap['edition.forensic-lab.bootConfig'](), getForensicLabBootConfig());
  assert.equal(cap['edition.forensic-lab.sealPolicy'](), getForensicLabSealPolicy());

  const prebuiltText = readFileSync(join(root, 'prebuilt', 'manifest'), 'utf8');
  assert.match(prebuiltText, /^abi=[a-f0-9]{8}$/m);
  assert.match(prebuiltText, /^signature=[a-f0-9]{8}$/m);
  assert.match(prebuiltText, /^impl=[a-f0-9]{8}$/m);
});
