# Third-Party Notices

SCC-plus bundles or uses the following third-party open-source components:

## 1. lpac (eUICC Local Profile Assistant)
- **Source**: https://github.com/estkme-group/lpac (commit `2b8cfbc`, post-v2.3.0 with `stdio` APDU driver fix)
- **Location**: `bin/aarch64/lpac`, `bin/x86_64/lpac` (and bundled `driver/`, `lib/`)
- **License**: GNU Affero General Public License v3.0 (AGPL-3.0) / LGPL-2.1 (libeuicc)
- **Usage**: Invoked as an unmodified standalone external CLI executable via subprocess over AT APDU. Full license texts are included alongside the binaries in `bin/aarch64/` and `bin/x86_64/`.

## 2. Open Carrier Data (`apns-conf.xml`)
- **Source**: https://github.com/open-carrier-data/open-carrier-data
- **Location**: `core/apns-conf.xml`
- **License**: CC0-1.0 (Public Domain)
