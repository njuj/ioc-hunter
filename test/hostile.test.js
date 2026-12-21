// Input written to hurt the tool or the people who use its output: regex cost, exports, look-alikes.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

import { defang, extract, refang, stixPattern, toCSV, toSTIX } from "../src/extract.js";

const values = (items) => items.map((i) => i.value);
const timed = (text) => {
  const started = performance.now();
  extract(text, { includePrivate: true, includeKnown: true });
  return performance.now() - started;
};

test("a long dotted run without a TLD is scanned in linear time", () => {
  assert.ok(timed("a.".repeat(50_000) + "1") < 1500);         // 0.1 s; quadratic before, about 40 s
  assert.ok(timed("a--a.".repeat(20_000) + "1") < 1500);
});

test("a URL ending in a long run of dots is trimmed in linear time", () => {
  assert.ok(timed("http://a.example.com/" + ".".repeat(100_000) + "x.") < 1500);
});

test("OIDs and assembly versions are not IPv4 addresses", () => {
  const r = extract("Policy: 1.3.6.1.4.1.6449.1.2.1.3.2 and 2.23.140.1.4.1; mscorlib, Version=4.0.0.0, Culture=neutral");
  assert.deepEqual(r.ipv4, []);
  assert.deepEqual(values(extract("C2 8.8.8.8. Fallback 8.8.4.4:443").ipv4), ["8.8.8.8", "8.8.4.4"]);
});

test("a defanged ftp URL is not left live", () => {
  assert.equal(defang("ftp://intranet/drop", "urls"), "fxp://intranet/drop");
  assert.equal(refang(defang("ftp://files.example.com/a", "urls")), "ftp://files.example.com/a");
  assert.deepEqual(values(extract("fxp://files[.]example[.]com/a").urls), ["ftp://files.example.com/a"]);
});

test("csv quotes a semicolon so it cannot start a formula cell", () => {
  const csv = toCSV(extract("http://a.example.com/;=1+1"));
  assert.ok(csv.includes(`urls,"http://a.example.com/;=1+1",documentation`), csv);
});

test("bidi and zero-width characters in a URL are percent-encoded", () => {
  const r = extract("get http://a.example.com/\u202Egpj.exe and http://a.example.com/x\u200By");
  assert.deepEqual(values(r.urls), ["http://a.example.com/%E2%80%AEgpj.exe", "http://a.example.com/x%E2%80%8By"]);
});

test("reserved names and addresses are labelled and left out of STIX", () => {
  const r = extract("8.8.8.8 203.0.113.5 10.0.0.1 evil.example.com http://10.0.0.1/x http://127.0.0.1/y ops@host.test",
    { includePrivate: true });
  assert.deepEqual(r.domains, [{ value: "evil.example.com", note: "documentation" }]);
  assert.deepEqual(r.urls.map((u) => u.note), ["private", "loopback"]);
  assert.equal(r.emails[0].note, "special-use");
  const patterns = JSON.parse(toSTIX(r)).objects.map((o) => o.pattern);
  assert.deepEqual(patterns, ["[ipv4-addr:value = '8.8.8.8']"]);
});

test("a STIX path at the drive root keeps its backslash", () => {
  assert.equal(stixPattern("paths", "C:\\a.exe"), "[file:name = 'a.exe' AND file:parent_directory_ref.path = 'C:\\\\']");
});

test("sources hold no bidi or invisible characters", () => {
  const files = ["index.html", ...["src", "test", "scripts"].flatMap((d) => readdirSync(d).map((f) => `${d}/${f}`))];
  for (const f of files) {
    assert.doesNotMatch(readFileSync(f, "utf8"), /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/, f);
  }
});
