# PhishGuard: phishing email triage

A browser tool that does the first pass a SOC analyst makes on a reported email: check the headers, pull the indicators, score the risk and write it up.

**[Try the live demo](https://varunjajoo.github.io/phishing-analyser/)**. Pick a sample email and select Analyse.

![PhishGuard showing a high risk result](screenshot.png)

## Why I built it
Reported phishing needs a quick, consistent first answer, and a reason for it. PhishGuard shows which rules matched, the evidence, and what to do next.

## What it checks
| Area | Checks |
| --- | --- |
| Headers | SPF, DKIM and DMARC results, Reply-To mismatch |
| Links | Suspicious domains, shortened links, raw IP URLs, misleading link text |
| Wording | Urgency, credential and MFA code requests, payment fraud, BEC, impersonation |
| Attachments | Dangerous file types and names, requests to enable macros |

## Analyst workflow
1. Paste the email or open a `.eml` file
2. Read the verdict (Low Risk, Suspicious, High Risk) and the matched rules
3. Check indicators on VirusTotal with one click
4. Copy defanged IOCs into a ticket, or download the report

## Privacy
The email is analysed in your browser and is not uploaded.

## Limitations
- Rule based, so expect false positives and missed attacks
- Reads SPF, DKIM and DMARC results from the headers; it does not verify them itself
- Does not decode Base64 message bodies or scan attachment contents

## Roadmap
- MITRE ATT&CK mapping
- MIME and Base64 decoding
- A test set of emails with expected verdicts

## Built with
HTML, CSS and JavaScript, with no framework or backend. Run it by opening `index.html`.

## Author
Varun Jajoo, Cybersecurity Analyst. [LinkedIn](https://linkedin.com/in/varun--jajoo)
