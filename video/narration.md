# TriadBOM pitch video: narration script

Built by `slides/build_slides.py` from `slides/content.json`; numbers come from `results/`.
Estimated length at 150 words per minute: **4:42** (limit 4:45).

## 0:00 Slide 1: title (~16 s)

*Visual: slide: SAFE-IoT — Cover*

This is TriadBOM, our entry for Track 2 of the SafeIoT Hackathon. It takes an IoT firmware image and the bills of materials published for it, and checks every claim against evidence pulled from the image itself.

## 0:16 Slide 2: problem (~37 s)

*Visual: slide: SAFE-IoT — Light Content*

SBOMs are now asked for by regulators and buyers, but nobody checks them against the binary. We took the official SBOMs of OpenWrt 25.12.6 and 152 real device images. In 87.5 percent of the images, the image ships packages its SBOM does not list. That is a granularity gap of one document per target, not a mistake by the project, but a consumer cannot see it. Versions drop the packaging release, nothing carries a hash, and no image comes with a cryptography or AI bill of materials at all.

## 0:52 Slide 3: how (~3 s)

*Visual: slide: SAFE-IoT — Section Divider*

TriadBOM works evidence first.

## 0:55 Slide 4: pipeline (~45 s)

*Visual: slide: SAFE-IoT — Two Column*

First it unpacks the image: SquashFS root file systems for Linux devices, application images for ESP32. Formats it cannot open are labelled unverifiable, never guessed. Then it extracts evidence: installed packages, ELF dependencies, cryptographic libraries and constants, certificates and keys, and embedded TensorFlow Lite models. Names are normalised so that packaging conventions do not create false alarms. The verify stage runs software, crypto, AI and cross-BOM rules, plus the NTIA, CISA and BSI minimum elements. Every finding is confirmed, needs review, or unverifiable, and it always points to its evidence. The output is JSON, SARIF for CI, an HTML report, and one unified CycloneDX 1.6 BOM built from evidence.

## 1:40 Slide 5: live (~3 s)

*Visual: slide: SAFE-IoT — Section Divider*

Here it is running for real.

## 1:43 Screen recording: demo-run (~14 s)

*Visual: screen: Terminal: pipeline_harness/triadbom/run.sh quick from a fresh clone (downloads, SHA-256 checks, scans, exit code 0)*

From a fresh clone, the SafeIoT harness script downloads two public images, checks their published hashes and scans both. The quick run finishes in well under a minute and exits with code 0.

## 1:57 Screen recording: demo-archer (~29 s)

*Visual: screen: HTML report, Archer C7 v5: summary by label, SBOM findings with evidence, CBOM section*

This is the HTML report for the Archer C7 router, with 609 findings. Each one names the claim, the rule and the label. Here an undeclared package: the SBOM is silent, the package database in the image is the evidence. Here, a version that is truncated. In the crypto section, the algorithms, certificates and SSH names found in the image, none of them declared, because there is no CBOM.

## 2:26 Screen recording: demo-vpe (~30 s)

*Visual: screen: HTML report, Voice PE 26.11.0: AI-BOM section with embedded models and cross-BOM findings*

Now the Voice PE smart speaker. TriadBOM finds 5 TensorFlow Lite models inside the application image and matches 5 of 5 byte for byte to the declared model files, so the identity claims hold. But the model cards carry no licence, training data or hash, and the firmware embeds TensorFlow Lite Micro and mbedTLS with no SBOM declaring them. Those are cross-BOM findings, and the same report is also written as SARIF.

## 2:56 Slide 6: bench (~33 s)

*Visual: slide: SAFE-IoT — Light Content*

To measure it, we injected 18 kinds of contradiction into copies of 20 real images, giving 1,051 labelled cases. TriadBOM detects them with a macro F1 of 1.00, with a false-positive rate of 0.00 on clean controls. The benchmark is built on our own extractors, so read that as each check working on real data. The comparison is the point: the best existing tool reaches a recall of 0.33, and five existing tools and two scripted baselines together reach 0.69.

## 3:29 Slide 7: audit (~28 s)

*Visual: slide: SAFE-IoT — Dark Content*

On real firmware, the findings come from documents we did not write. Across 167 public OpenWrt images, every confirmed package and certificate finding was re-derived by a second tool, and 21,575 of 21,575 checks agreed. Release to release, 30 expired certificate findings on 24.10.4 drop to 0 on 25.12.6. And a scan takes a median of 1.37 seconds per image, so it can run on every build.

## 3:56 Slide 8: impact (~25 s)

*Visual: slide: SAFE-IoT — Two Column*

Manufacturers can run it before publishing a BOM. Auditors and labs can attach its evidence to a report. Regulators and buyers can check the claims they are handed. For SafeIoT, the repository already contains the pipeline folder and harness, so TriadBOM can sit in CI as a gate on every firmware release and hand a verified BOM to the next stage.

## 4:22 Slide 9: limits (~21 s)

*Visual: slide: SAFE-IoT — Dark Content*

The limits are honest ones. Encrypted images stay unverifiable, stripped or static binaries give weaker evidence that is labelled for review, and we evaluated OpenWrt and one ESP32 product. TriadBOM is open source under the MIT licence. The code, data and the paper are in the repository on screen.
