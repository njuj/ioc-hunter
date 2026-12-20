// Prints a STIX 2.1 bundle with every kind of object ioc-hunter exports, for the OASIS validator in CI:
//   node scripts/stix-bundle.mjs > bundle.json && stix2_validator bundle.json
import { extract, toSTIX } from "../src/extract.js";
import { SAMPLE } from "../src/sample.js";

// The sample's network indicators are documentation addresses, which the export leaves out. Public resolver
// addresses stand in for them here: they only give the validator one object of each type to check.
const extra = `
SHA512 ${"ab".repeat(64)}
Loader written to HKLM\\SYSTEM\\CurrentControlSet\\Services\\evil and C:\\ProgramData\\it's here\\run.exe
URL with a quote: https://dns.google/a'b?c=1
Stand-ins: 8.8.8.8 8.8.4.0/24 2001:4860:4860::8888 2001:4860::/32 dns.google ops@dns.google
`;
process.stdout.write(toSTIX(extract(SAMPLE + extra)) + "\n");
