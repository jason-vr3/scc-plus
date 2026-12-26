# Third-Party Notices

SCC-plus bundles or uses the following third-party open-source components:

## 1. lpac (eUICC Local Profile Assistant)
- **Source**: https://github.com/estkme-group/lpac (commit `2b8cfbc`, post-v2.3.0 with `stdio` APDU driver fix)
- **Location**: `bin/aarch64/lpac`, `bin/x86_64/lpac` (and bundled `driver/`, `lib/`)
- **License**: GNU Affero General Public License v3.0 (AGPL-3.0) / LGPL-2.1 (libeuicc)
- **Usage**: The default engine invokes the unmodified standalone lpac executable over stdio. The optional native worker dynamically loads the bundled, unmodified libeuicc.so using ctypes. It uses its own APDU and HTTPS callbacks. Full license texts are included alongside the binaries in `bin/aarch64/` and `bin/x86_64/`.
- **Library source and build files**: [estkme-group/lpac at the exact revision](https://github.com/estkme-group/lpac/tree/2b8cfbcd2cd1c42e6ca05997706bd7eabbebaf4d). See its `euicc/`, `REUSE.toml` and `LICENSES/LGPL-2.1-only.txt`. The worker checks the hashes in `core/esim.py` because its ABI bindings depend on this revision. When adapting or relinking with a rebuilt compatible library, verify the ABI and update those digests in the supplied source.
- **Design reference**: [EasyLPAC](https://github.com/creamlike1024/EasyLPAC) uses libeuicc directly. No EasyLPAC application code or binaries are bundled.

## 2. Open Carrier Data (`apns-conf.xml`)
- **Source**: https://github.com/open-carrier-data/open-carrier-data
- **Location**: `core/apns-conf.xml`
- **License**: CC0-1.0 (Public Domain)
