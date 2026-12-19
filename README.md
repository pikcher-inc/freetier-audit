# FreeTier Audit

Find multi-accounts and free-tier abuse in an AI product's signups. Drop a CSV, get a scored report: shared inboxes behind Gmail dot and plus aliases, disposable domains, datacenter and Tor IPs, automation user agents, sequential usernames, signup bursts, linked account rings, and what their usage cost.

Everything runs in the browser. The page makes no network requests beyond its own files, so user data never leaves the machine.

## Run

Open `index.html` in a browser, or serve the folder with any static host (GitHub Pages works as is).

Only an email column is required. Signup IP, signup time, user agent, device ID, usage and plan columns each add checks. Columns are detected by name and can be remapped in the UI.

## Files

| Path | What |
|---|---|
| `index.html` | Page and styles |
| `assets/app.js` | CSV parsing, scoring, report |
| `assets/config.js` | Product name, pilot price, contact URL |
| `data/blocklists.js` | Generated reference data |
| `data/sample.js`, `sample/signups_sample.csv` | Synthetic demo data |
| `scripts/build_data.py` | Rebuilds `data/blocklists.js` from the sources below |
| `scripts/make_sample.py` | Rebuilds the synthetic sample |
| `tests/run_test.js` | Headless check with Playwright |

## Scoring

Each signal adds points; a paid plan subtracts 40. Score 60+ is high risk, 30–59 medium.

| Signal | Points |
|---|---|
| Disposable email domain | 60 |
| Same inbox as other accounts (Gmail dots, `+tags`) | 60 |
| Same device ID as other accounts | 60 |
| Tor exit node | 45 |
| Automation user agent | 40 |
| 10+ accounts on one IP / 3–9 accounts | 40 / 25 |
| Datacenter or cloud IP | 35 |
| Sequential username series within 24 h | 35 |
| 5+ signups from one /24 or /64 within 24 h | 20 |
| Signup in a statistically abnormal hour | 10 |
| Plus-alias address | 10 |
| Random-looking username | 10 |
| Used the full free quota (only with another signal) | 10 |

Shared IPs can be offices, universities or mobile carriers: scores are leads to review, not verdicts.

## Reference data

`scripts/build_data.py` fetches, and the weekly GitHub Action refreshes:

- Disposable domains: [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains), CC0 1.0
- Cloud IP ranges from the providers' published feeds: AWS, Google Cloud, Oracle Cloud, DigitalOcean, Linode/Akamai, Vultr
- Tor exit nodes: check.torproject.org bulk exit list

Font: Manrope, SIL Open Font License 1.1 (`assets/Manrope-OFL.txt`).

## Test

```
node tests/run_test.js
```

Needs Playwright with Chromium. It runs the sample audit, compares it to the sample's ground-truth labels, checks parsers, fails on console errors, external requests or horizontal overflow on a phone width, and writes screenshots to `tests/out/`. The sample is synthetic and built alongside the rules, so its precision and recall show the code works, not real-world accuracy.
