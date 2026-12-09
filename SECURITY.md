# Security policy

## Reporting a vulnerability in TriadBOM

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue for a security problem. We aim to acknowledge a
report within 7 days.

TriadBOM parses untrusted input (firmware images and BOM documents). Bugs that matter most are those that
let a crafted image or BOM write outside the working folder, run code, or exhaust memory or disk. The
unpackers already cap decompressed sizes and tool run time (`data/unpack.json`).

## Findings about third-party firmware

TriadBOM reports differences between what a vendor declares and what an image contains. Such findings are
about the vendor's product, not about TriadBOM. Report them to the vendor or project concerned through its
own disclosure process. This project does not test live devices.
