# PhishGuard: Phishing Email Analyser

Paste an email with its headers and get a first-pass triage. [Live demo](https://varunjajoo.github.io/phishing-analyser/)

![Screenshot](screenshot.png)

## What it does
- Reads SPF, DKIM and DMARC results from the headers
- Flags risky URLs (suspicious top-level domains, raw IP addresses), attachment names and reply-to mismatches
- Extracts IOCs: URLs, domains, IPs, email addresses, file hashes and attachments
- Scores the email from 0 to 100: Low Risk, Suspicious or High Risk
- Suggests next actions and downloads a report
- Gives one-click VirusTotal lookup links; you choose what to submit

## How to use
Open the live demo, load a sample or paste an email, and run the analysis.

## Limitations
Rule-based, so it can miss attacks and raise false positives. It does not verify SPF or DKIM itself; it reads the results already in the headers.

## Built with
HTML, CSS and JavaScript
