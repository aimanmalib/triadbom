# TriadBOM report: openwrt-25.12.6-ath79-generic-tplink_archer-c7-v5-squashfs-sysupgrade.bin

- Image format: `squashfs`
- SHA-256: `0ec9643bb9f43d65c689761d916a9e0c13bad5968656d74e516df010deb0be9d`
- Tool: triadbom 0.1.0
- SBOM: `openwrt-25.12.6-ath79-generic.bom.cdx.json`, `profiles.json` (as supplied, unmodified)

## Summary

| Layer | Confirmed | Needs review | Unverifiable | None found |
|---|---|---|---|---|
| SBOM | 566 | 13 | 0 | 0 |
| CBOM | 1 | 4 | 0 | 0 |
| AI-BOM | 0 | 0 | 0 | 1 |
| Cross-BOM | 0 | 2 | 0 | 0 |
| Documentation | 0 | 0 | 0 | 0 |
| Compliance | 22 | 0 | 0 | 0 |
| **Total** | **589** | **19** | **0** | **1** |

> Every finding carries one of four labels and at least one piece of evidence (a path and offset inside the image, or the reason it could not be obtained).

- **Confirmed**: Direct, deterministic evidence; no manual check needed.
- **Needs review**: Heuristic evidence; a person should look before acting.
- **Unverifiable**: The evidence cannot be obtained from this image.
- **None found**: We looked and found no evidence of the thing.

## Minimum-element compliance: openwrt-25.12.6-ath79-generic.bom.cdx.json

| Standard | Elements met | Source text |
|---|---|---|
| ntia-2021 (P1, final) | 3 / 7 | <https://www.ntia.gov/sites/default/files/publications/sbom_minimum_elements_report_0.pdf> |
| cisa-2025 (P2, public comment draft) | 4 / 11 | <https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf> |
| bsi-tr-03183-2 (P3, final) | 3 / 14 | <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile> |

## Findings

### S1: missing software component (24)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | Package ath10k-board-qca988x 20260221-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 702` (apk-db) |
| Confirmed | Package ath10k-firmware-qca988x-ct 2023.04.04-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 1258` (apk-db) |
| Confirmed | Package kmod-ath10k-ct 6.12.112.2025.12.01~bb84e159-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 28239` (apk-db) |
| Confirmed | Package kmod-hwmon-core 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 40432` (apk-db) |
| Confirmed | Package kmod-i2c-core 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 40876` (apk-db) |
| Confirmed | Package kmod-nls-base 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 50249` (apk-db) |
| Confirmed | Package kmod-phy-ath79-usb 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 50684` (apk-db) |
| Confirmed | Package kmod-usb-common 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 53637` (apk-db) |
| Confirmed | Package kmod-usb-core 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 54194` (apk-db) |
| Confirmed | Package kmod-usb-ehci 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 54783` (apk-db) |
| Confirmed | Package kmod-usb-ledtrig-usbport 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 55357` (apk-db) |
| Confirmed | Package kmod-usb2 6.12.112-r1 is installed but not declared in openwrt-25.12.6-ath79-generic.bom.cdx.json (granularity gap). | `/lib/apk/db/installed @ 56116` (apk-db) |
| Needs review | Package libblobmsg-json20260213 is declared only under its base name libblobmsg-json; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 56825` (apk-db) |
| Needs review | Package libgcc1 is declared only under its base name libgcc; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 57812` (apk-db) |
| Needs review | Package libiwinfo20230701 is declared only under its base name libiwinfo; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 58627` (apk-db) |
| Needs review | Package libjson-script20260213 is declared only under its base name libjson-script; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 59750` (apk-db) |
| Needs review | Package liblucihttp0 is declared only under its base name liblucihttp; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 60708` (apk-db) |
| Needs review | Package libmbedtls21 is declared only under its base name libmbedtls; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 61215` (apk-db) |
| Needs review | Package libubox20260213 is declared only under its base name libubox; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 64195` (apk-db) |
| Needs review | Package libubus20251202 is declared only under its base name libubus; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 64604` (apk-db) |
| Needs review | Package libuci20250120 is declared only under its base name libuci; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 65038` (apk-db) |
| Needs review | Package libuclient20201210 is declared only under its base name libuclient; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 65505` (apk-db) |
| Needs review | Package libucode20230711 is declared only under its base name libucode; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 65954` (apk-db) |
| Needs review | Package libustream-mbedtls20201210 is declared only under its base name libustream-mbedtls; the ABI suffix was removed to match it. | `/lib/apk/db/installed @ 66852` (apk-db) |

### S3a: incorrect component version (116)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | apk-mbedtls: declared version 3.0.5, installed 3.0.5-r3 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 0` (apk-db) |
| Confirmed | busybox: declared version 1.37.0, installed 1.37.0-r6 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 10173` (apk-db) |
| Confirmed | ca-bundle: declared version 20260816, installed 20260816-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 17403` (apk-db) |
| Confirmed | cgi-io: declared version 2026.07.21~31cb3c89, installed 2026.07.21~31cb3c89-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 17875` (apk-db) |
| Confirmed | dnsmasq: declared version 2.93, installed 2.93-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 18604` (apk-db) |
| Confirmed | dropbear: declared version 2025.89, installed 2025.89-r3 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 20118` (apk-db) |
| Confirmed | firewall4: declared version 2025.03.17~b6e51575, installed 2025.03.17~b6e51575-r2 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 21203` (apk-db) |
| Confirmed | fstools: declared version 2026.05.23~16718b6e, installed 2026.05.23~16718b6e-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 23243` (apk-db) |
| Confirmed | fwtool: declared version 2025.10.03~04cd252e, installed 2025.10.03~04cd252e-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 23836` (apk-db) |
| Confirmed | getrandom: declared version 2025.10.30~6f78fa49, installed 2025.10.30~6f78fa49-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 24247` (apk-db) |
| Confirmed | hostapd-common: declared version 2025.08.26~ca266cc2, installed 2025.08.26~ca266cc2-r6 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 24633` (apk-db) |
| Confirmed | iw: declared version 6.17, installed 6.17-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 25346` (apk-db) |
| Confirmed | jshn: declared version 2026.06.19~7dd12784, installed 2026.06.19~7dd12784-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 26276` (apk-db) |
| Confirmed | jsonfilter: declared version 2026.03.16~b9034210, installed 2026.03.16~b9034210-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 26790` (apk-db) |
| Confirmed | kernel: declared version 6.12.112, installed 6.12.112~7f15b2e770f44b07009c08f8e8971baf-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 27246` (apk-db) |
| Confirmed | kmod-crypto-aead: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 30842` (apk-db) |
| Confirmed | kmod-crypto-ccm: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 31344` (apk-db) |
| Confirmed | kmod-crypto-cmac: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 31793` (apk-db) |
| Confirmed | kmod-crypto-crc32c: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 32334` (apk-db) |
| Confirmed | kmod-crypto-ctr: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 32934` (apk-db) |
| Confirmed | kmod-crypto-gcm: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 33379` (apk-db) |
| Confirmed | kmod-crypto-geniv: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 33833` (apk-db) |
| Confirmed | kmod-crypto-gf128: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 34365` (apk-db) |
| Confirmed | kmod-crypto-ghash: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 34802` (apk-db) |
| Confirmed | kmod-crypto-hash: declared version 6.12.112, installed 6.12.112-r1 (only the packaging release suffix differs). | `/lib/apk/db/installed @ 35252` (apk-db) |

91 more findings for this rule are in the JSON report.

### S3b: incorrect component version (5)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | kmod-ath: declared version 6.12.112, installed 6.12.112.6.18.55-r2 (the upstream version differs). | `/lib/apk/db/installed @ 27706` (apk-db) |
| Confirmed | kmod-ath9k: declared version 6.12.112, installed 6.12.112.6.18.55-r2 (the upstream version differs). | `/lib/apk/db/installed @ 28913` (apk-db) |
| Confirmed | kmod-ath9k-common: declared version 6.12.112, installed 6.12.112.6.18.55-r2 (the upstream version differs). | `/lib/apk/db/installed @ 29584` (apk-db) |
| Confirmed | kmod-cfg80211: declared version 6.12.112, installed 6.12.112.6.18.55-r2 (the upstream version differs). | `/lib/apk/db/installed @ 30232` (apk-db) |
| Confirmed | kmod-mac80211: declared version 6.12.112, installed 6.12.112.6.18.55-r2 (the upstream version differs). | `/lib/apk/db/installed @ 42299` (apk-db) |

### S4: undeclared dependency (286)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | busybox links libgcc_s.so.1 from libgcc, but the BOM declares no dependency between them. | `/bin/busybox` (elf-dynamic) |
| Confirmed | busybox links libc.so from libc, but the BOM declares no dependency between them. | `/bin/busybox` (elf-dynamic) |
| Confirmed | ubus links libubus.so.20251202 from libubus, but the BOM declares no dependency between them. | `/bin/ubus` (elf-dynamic) |
| Confirmed | ubus links libubox.so.20260213 from libubox, but the BOM declares no dependency between them. | `/bin/ubus` (elf-dynamic) |
| Confirmed | ubus links libblobmsg_json.so.20260213 from libblobmsg-json, but the BOM declares no dependency between them. | `/bin/ubus` (elf-dynamic) |
| Confirmed | ubus links libjson-c.so.5 from libjson-c, but the BOM declares no dependency between them. | `/bin/ubus` (elf-dynamic) |
| Confirmed | ubus links libgcc_s.so.1 from libgcc, but the BOM declares no dependency between them. | `/bin/ubus` (elf-dynamic) |
| Confirmed | ubus links libc.so from libc, but the BOM declares no dependency between them. | `/bin/ubus` (elf-dynamic) |
| Confirmed | uclient-fetch links libuclient.so from libuclient, but the BOM declares no dependency between them. | `/bin/uclient-fetch` (elf-dynamic) |
| Confirmed | uclient-fetch links libubox.so.20260213 from libubox, but the BOM declares no dependency between them. | `/bin/uclient-fetch` (elf-dynamic) |
| Confirmed | uclient-fetch links libgcc_s.so.1 from libgcc, but the BOM declares no dependency between them. | `/bin/uclient-fetch` (elf-dynamic) |
| Confirmed | uclient-fetch links libc.so from libc, but the BOM declares no dependency between them. | `/bin/uclient-fetch` (elf-dynamic) |
| Confirmed | libblobmsg-json links libubox.so.20260213 from libubox, but the BOM declares no dependency between them. | `/lib/libblobmsg_json.so.20260213` (elf-dynamic) |
| Confirmed | libblobmsg-json links libjson-c.so.5 from libjson-c, but the BOM declares no dependency between them. | `/lib/libblobmsg_json.so.20260213` (elf-dynamic) |
| Confirmed | libblobmsg-json links libgcc_s.so.1 from libgcc, but the BOM declares no dependency between them. | `/lib/libblobmsg_json.so.20260213` (elf-dynamic) |
| Confirmed | libblobmsg-json links libc.so from libc, but the BOM declares no dependency between them. | `/lib/libblobmsg_json.so.20260213` (elf-dynamic) |
| Confirmed | fstools links libubox.so.20260213 from libubox, but the BOM declares no dependency between them. | `/lib/libfstools.so` (elf-dynamic) |
| Confirmed | fstools links libgcc_s.so.1 from libgcc, but the BOM declares no dependency between them. | `/lib/libfstools.so` (elf-dynamic) |
| Confirmed | fstools links libc.so from libc, but the BOM declares no dependency between them. | `/lib/libfstools.so` (elf-dynamic) |
| Confirmed | libgcc links libc.so from libc, but the BOM declares no dependency between them. | `/lib/libgcc_s.so.1` (elf-dynamic) |
| Confirmed | libjson-script links libubox.so.20260213 from libubox, but the BOM declares no dependency between them. | `/lib/libjson_script.so.20260213` (elf-dynamic) |
| Confirmed | libjson-script links libgcc_s.so.1 from libgcc, but the BOM declares no dependency between them. | `/lib/libjson_script.so.20260213` (elf-dynamic) |
| Confirmed | libjson-script links libc.so from libc, but the BOM declares no dependency between them. | `/lib/libjson_script.so.20260213` (elf-dynamic) |
| Confirmed | procd-seccomp links libubox.so.20260213 from libubox, but the BOM declares no dependency between them. | `/lib/libpreload-seccomp.so` (elf-dynamic) |
| Confirmed | procd-seccomp links libblobmsg_json.so.20260213 from libblobmsg-json, but the BOM declares no dependency between them. | `/lib/libpreload-seccomp.so` (elf-dynamic) |

261 more findings for this rule are in the JSON report.

### S6: wrong or missing license information (3)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | Firmware package ath10k-board-qca988x (1 files, licence: -) is shipped but not declared. | `/lib/apk/db/installed @ 702` (apk-db) |
| Confirmed | Firmware package ath10k-firmware-qca988x-ct (1 files, licence: -) is shipped but not declared. | `/lib/apk/db/installed @ 1258` (apk-db) |
| Needs review | kernel: declared licence GPL-2.0 and package licence GPL-2.0-only differ only in SPDX spelling. | `/lib/apk/db/installed @ 27246` (apk-db) |

### S7: unverifiable provenance claim (145)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | apk-mbedtls has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | attendedsysupgrade-common has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | base-files has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | busybox has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | ca-bundle has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | cgi-io has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | dnsmasq has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | dropbear has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | firewall4 has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | fstools has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | fwtool has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | getrandom has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | hostapd-common has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | iw has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | jansson has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | jshn has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | jsonfilter has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kernel has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-ath has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-ath9k has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-ath9k-common has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-cfg80211 has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-crypto-aead has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-crypto-ccm has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |
| Confirmed | kmod-crypto-cmac has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (cyclonedx) |

120 more findings for this rule are in the JSON report.

### C1: deprecated cryptographic primitive (4)

| Label | Finding | Evidence |
|---|---|---|
| Needs review | /usr/sbin/dropbear contains ssh-rsa, which may mean SHA-1 signatures are offered or may only name the RSA key type; SHA-1 for digital signature generation is disallowed. | `/usr/sbin/dropbear @ 211776` (protocol-list) |
| Needs review | Code for 3des is present in 1 files (export-symbol); whether it is used needs review. TDEA encryption is disallowed after 2023 (legacy decryption only) (disallowed). | `/usr/lib/libmbedcrypto.so.3.6.7` (export-symbol) |
| Needs review | Code for des is present in 1 files (constant, export-symbol); whether it is used needs review. single DES is not an approved block cipher (not-approved). | `/usr/lib/libmbedcrypto.so.3.6.7` (export-symbol) |
| Needs review | Code for md5 is present in 6 files (constant, export-symbol); whether it is used needs review. MD5 is not an approved hash function (not-approved). | `/bin/busybox @ 279780` (constant) |

### C4: declared CBOM contradicted by evidence (1)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | The image shows 15 algorithms, 121 certificates and 0 private keys, but none of the 2 supplied documents is a CBOM. | `/usr/lib/libmbedcrypto.so.3.6.7` (export-symbol) |

### A1: AI model without declaration (1)

| Label | Finding | Evidence |
|---|---|---|
| None found | No AI model evidence was found in the image (0 models declared). | `/ @ 2751134` (unpack) |

### X1: cross-BOM consistency (2)

| Label | Finding | Evidence |
|---|---|---|
| Needs review | Crypto library libtomcrypt appears compiled into /usr/sbin/dropbear (LibTomCrypt hash descriptor OID (SHA-256)); no supplied SBOM declares it as a component. Check the program's build: a static copy needs its own SBOM entry. | `/usr/sbin/dropbear @ 232604` (static-bundle) |
| Needs review | Crypto library libtommath appears compiled into /usr/sbin/dropbear (LibTomMath small-prime table); no supplied SBOM declares it as a component. Check the program's build: a static copy needs its own SBOM entry. | `/usr/sbin/dropbear @ 228544` (static-bundle) |

### P1: compliance (NTIA minimum elements) (4)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Supplier Name (ntia-2021); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 93 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Other Unique Identifiers (ntia-2021); coverage 35.9%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Dependency Relationship (ntia-2021); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json has no Author of SBOM Data, a minimum element of ntia-2021. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |

### P2: compliance (CISA minimum elements) (7)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json has no SBOM Author, a minimum element of cisa-2025. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Software Producer (cisa-2025); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 93 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Software Identifiers (cisa-2025); coverage 35.9%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Component Hash (cisa-2025); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Dependency Relationship (cisa-2025); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json has no Tool Name, a minimum element of cisa-2025. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json has no Generation Context, a minimum element of cisa-2025. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |

### P3: compliance (BSI TR-03183-2) (11)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json is CycloneDX 1.4; bsi-tr-03183-2 requires 1.6 or higher. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json has no Creator of the SBOM, a minimum element of bsi-tr-03183-2. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Component creator (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Filename of the component (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Dependencies on other components (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | openwrt-25.12.6-ath79-generic.bom.cdx.json has no Dependencies on other components (completeness indicated), a minimum element of bsi-tr-03183-2. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Distribution licences (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Hash value of the deployable component (SHA-512) (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Executable property (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Archive property (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
| Confirmed | 145 of 145 components in openwrt-25.12.6-ath79-generic.bom.cdx.json lack Structured property (bsi-tr-03183-2); coverage 0.0%. | `openwrt-25.12.6-ath79-generic.bom.cdx.json` (declared) |
