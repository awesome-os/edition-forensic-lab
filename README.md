# awesome-os/edition-forensic-lab

Awesome-OS Forensic-Lab Edition Capability (`io.github.awesome-os.edition-forensic-lab`).

Hardened post-quantum forensic analysis workstation edition built on the `hardened` flavor of `awesome-os/kernel-linux`, integrating:

- **`cap-noqtis`** — Post-quantum evidence capsule sealing (`ML-DSA-65`, FIPS 204) with dual `SHA-256` / `SHA3-256` digests
- **`cap-forensic` (`libcrimlab`)** — Forensic & sociolegal statistics library with capsule verification
- **`cap-rkanary`** — Kernel/runtime integrity monitoring and anomaly detection
- **`cap-scheduler`**, **`cap-updater`**, **`cap-recovery`** — Deterministic scheduling, atomic updates, and verified recovery

## Defaults

- **Kernel profile:** `hardened` (`lockdown=confidentiality`, `iommu=force`, `slab_nomerge`, `init_on_alloc=1`, `audit=1`)
- **Evidence mounts:** Read-only by default (`ro,noexec,nosuid,nodev,noatime`)
- **Telemetry:** Disabled (`enabled: false`, `crashReports: false`, `usageMetrics: false`)
- **Chain of custody:** Signed manifest verification enabled with immutable audit logs

## Commands

```bash
npm run build:prebuilt
npm test
```

## License

Apache-2.0 (2027 AwesomeOs contributors)
