# Changelog

## 0.3.1

### Output
- Web page: the copy button says "copied" without a check mark, and the privacy note loses its lock
  emoji. Exports are unchanged.

## 0.3.0

### Security
- Regex cost: the e-mail and domain patterns retried from every word boundary of a long dotted run, and
  the trailing-punctuation trim from every character of a long punctuation run, so crafted text took
  quadratic time (50 KB of `a.a.a.` 10.7 s, 200 KB 174 s; a URL ending in 50 KB of dots 3.6 s). Every
  extractor is now linear: the slowest crafted 5 MB input in the probe set takes 3.4 s.
- Size: pasted text had no limit, and every indicator became a list row with up to three links. A 5 MB
  paste of 382,716 IPs froze the tab for 43.7 s and built 2.3 million DOM nodes. The page now scans the
  first 5 MB and says so in the status line, and draws at most 500 rows per type (8.3 s, 3,072 nodes);
  copy and the exports still carry everything.
- Display spoofing: a bidi override (U+202E) or zero-width character inside a URL or path made it read
  as something else. URLs now hold such characters percent-encoded, as a browser sends them; in other
  values the page and copied text show them as `[U+202E]`.
- Defanging: `ftp://intranet/x` came out unchanged, still a live link. `ftp` now becomes `fxp`, and
  refang turns `fxp` back.
- CSV: a cell holding `;` was not quoted, so a spreadsheet using `;` as its separator split
  `http://a/;=1+1` and read the second half as a formula. Such cells are quoted now.
- The Content-Security-Policy requires Trusted Types: where the browser supports them, assigning a
  string to `innerHTML` throws. The page already wrote text nodes only; probes with script, `<img onerror>`
  and `javascript:` payloads found no injection and no request leaving the page.

### Detection
- A dotted quad inside a longer dotted number is not an IPv4 address: OIDs (`1.3.6.1.4.1.6449…`: three
  false addresses on the ESET set), a DOI, an `ip6.arpa` name. Neither is one right after "version" or "build"
  (`Version=4.0.0.0` in .NET assembly names).
- Names that never resolve on the internet are labelled: `documentation` for `example.com` / `.net` / `.org`
  and `.example`, `special-use` for `.test`, `.invalid`, `.localhost`, `.local` and `home.arpa`. URLs to a
  private, loopback or documentation address carry that scope too.
- Re-measured on the ESET malware-ioc reports (clone of 2026-12-15): 4,906 hashes, 1,152 domains, 958 IPs
  and 343 URLs, all found, as by 0.2.0. Regression compare with 0.2.0 on those reports and on Python 3.12's
  standard library: no indicator gained; 3 and 5 dotted numbers like the above dropped.

### Output
- STIX: indicators labelled private, loopback, link-local, CGNAT, reserved, documentation or special-use are
  left out of the bundle; shared as `malicious-activity`, they would make others block their own networks.
  A file at a drive root has `C:\` as its parent directory, not `C:`.
- JSON and CSV: `note` now also appears on domains, URLs and e-mail addresses (additive).

### Known limitations
- A crafted 5 MB input still takes up to 3.4 s to scan, during which the page does not respond.
- Text past the first 5 MB is not scanned.
- A host name never starts right after a label and a dot or hyphen, so a label over 63 characters
  (invalid in DNS) hides the name that follows it. E-mail local parts over 64 characters are not reported.
- Bidi characters in values other than URLs are kept as found in JSON, CSV and STIX.
- Windows binaries named in a report (`cmd.exe`) are exported to STIX as `file:name` indicators.
- STIX ids are random UUIDs, not derived from the content.
