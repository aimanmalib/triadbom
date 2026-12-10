# TriadBOM pitch video: narration script

Built by `slides/build_slides.py` from `slides/content.json`; numbers come from `results/`.
Estimated length at 150 words per minute: **4:23** (limit 4:45).

## 0:00 Slide 1: title (~9 s)

*Visual: slide: SAFE-IoT — Cover*

A bill of materials is a claim. TriadBOM, our Track 2 entry, checks those claims against the firmware itself.

## 0:09 Slide 2: problem (~22 s)

*Visual: slide: SAFE-IoT — Dark Content*

Regulators and buyers now ask IoT vendors for software, cryptographic and AI bills of materials. Existing tools generate these documents or score their fields; we found none that checks all three against the shipped firmware. On planted contradictions, the best existing tool reached a recall of 0.33, and all of them combined 0.69.

## 0:31 Slide 3: pipe-unpack (~9 s)

*Visual: slide: SAFE-IoT — Two Column*

TriadBOM works evidence first. Step one unpacks the image. A format it cannot open is labelled unverifiable, never guessed.

## 0:39 Slide 4: pipe-extract (~8 s)

*Visual: slide: SAFE-IoT — Two Column*

Step two extracts evidence: installed packages, linked libraries, cryptographic constants, certificates and keys, and embedded TensorFlow Lite models.

## 0:48 Slide 5: pipe-verify (~11 s)

*Visual: slide: SAFE-IoT — Two Column*

Step three checks every claim against that evidence and across the three documents, and labels each finding confirmed, needs review, or unverifiable, with its evidence.

## 0:59 Slide 6: live (~3 s)

*Visual: slide: SAFE-IoT — Section Divider*

Here it is, running for real.

## 1:02 Screen recording: demo-run (~11 s)

*Visual: screen: Terminal: pipeline_harness/triadbom/run.sh quick from a fresh clone (downloads, SHA-256 checks, scans, exit code 0)*

From a fresh clone, one harness command downloads two public images, checks their published hashes and scans both, in well under a minute, exit code 0.

## 1:13 Screen recording: demo-triad (~61 s)

*Visual: screen: HTML report, Voice PE 26.11.0: vendor AI-BOM plus seeded test SBOM and CBOM; findings from the S, C, A and X rule families*

This is the report for the Home Assistant Voice PE speaker, firmware 26.11.0. At the top are its three documents. The AI-BOM is the vendor's own: the release manifest and the model files it publishes. The SBOM and CBOM are seeded test documents. The vendor publishes neither, so we wrote them and planted 6 errors on purpose, and 6 of 6 are caught. In the SBOM, the declared ESP-IDF version disagrees with the one the image header records. In the CBOM, triple DES is declared, but the image shows no evidence of it. In the AI-BOM, the vendor's model files match the 5 embedded models byte for byte, but the model cards leave out training data and a hash. And across documents, the image carries a TensorFlow Lite runtime that no SBOM declares. Every finding names its claim, its rule, its label and where its evidence sits in the image.

## 2:14 Slide 7: audit (~35 s)

*Visual: slide: SAFE-IoT — Light Content*

On real firmware, the documents are the vendors' own. Against the official SBOMs of OpenWrt 25.12.6, 87.5 percent of 152 images ship packages their SBOM does not list. 2,486 of those 2,487 packages follow from publishing one SBOM per target: a granularity gap, not a mistake, but a buyer cannot see it. Across all 167 images, a second tool re-derived 21,575 of 21,575 confirmed checks. And one thing no published SBOM mentions: LibTomCrypt and LibTomMath appear compiled into Dropbear in 167 of 167 images.

## 2:49 Slide 8: bench (~31 s)

*Visual: slide: SAFE-IoT — Light Content*

To compare with existing tools, we injected 18 kinds of contradiction into copies of 20 real images: 1,051 labelled cases, plus clean controls for false alarms. Five existing tools and two scripted baselines, taken together, reach a recall of 0.69, and 4 classes of error are missed by all of them. TriadBOM detects 1,051 of 1,051, but we built that benchmark with our own extractors, so the audit of real images is the stronger evidence.

## 3:20 Slide 9: impact (~35 s)

*Visual: slide: SAFE-IoT — Two Column*

TriadBOM is built to sit in the SafeIoT pipeline. The repository ships a safeiot folder in the pipeline's own layout, with the analysis object, preprocessing, security analysis and output stages and a harness script, tested in a fresh clone of the official pipeline repository. Once evidence is stored, re-checking a changed BOM takes a median of 13 milliseconds, so it can gate every firmware release in CI. Manufacturers can run it before they publish, and auditors and buyers can check the claims they are handed.

## 3:55 Slide 10: limits (~28 s)

*Visual: slide: SAFE-IoT — Dark Content*

The limits are honest ones. The software rules trust the package database inside the image, so a database edited to agree with a wrong SBOM would pass. Encrypted images stay unverifiable, stripped or static binaries give weaker evidence labelled for review, and we evaluated OpenWrt and one ESP32 product. TriadBOM is open source under the MIT licence; the code, data and paper are in the repository on screen.
