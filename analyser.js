/* ═══════════════════════════════════════════════════════════
   PhishGuard — analyser.js
   All analysis runs locally in the browser.
   No data is uploaded, stored, or transmitted anywhere.
   ═══════════════════════════════════════════════════════════ */

'use strict';

/* ════════════════════════════════════════════════════════════
   SECTION 1: DETECTION RULES
   Each rule contributes a defined number of points to the
   total risk score. The score is capped at 100.
   ════════════════════════════════════════════════════════════ */

const RULES = [

  /* ── SOCIAL ENGINEERING ─────────────────────────── */
  {
    id: 'urgency',
    name: 'Urgency & Pressure Language',
    category: 'Social Engineering',
    icon: '⏰',
    score: 15,
    severity: 'med',
    description:
      'Uses time-pressure tactics designed to stop you thinking clearly and force immediate action. ' +
      'Real organisations give you time to verify requests.',
    keywords: [
      'urgent','urgently','immediately','act now','act today','action required',
      'respond immediately','respond now','expires in','expiring soon',
      'within 24 hours','within 48 hours','within 2 hours','within one hour',
      'limited time','time sensitive','time-sensitive','final notice','last chance',
      'last warning','last opportunity','no later than','must respond','without delay',
      'asap','right away','deadline','expire soon','expires today','critical action',
      'immediate attention','prompt action','action needed immediately'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length >= 2) return { triggered: true, evidence: `Found: "${hits.slice(0, 3).join('", "')}"`, count: hits.length };
      if (hits.length === 1) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: 1 };
      return { triggered: false };
    }
  },

  {
    id: 'account_threat',
    name: 'Account Suspension / Closure Threat',
    category: 'Social Engineering',
    icon: '🚫',
    score: 15,
    severity: 'med',
    description:
      'Threatens account suspension, termination, or restriction to create fear and urgency. ' +
      'Attackers use this to push you into handing over credentials.',
    keywords: [
      'account suspended','account closed','account restricted','account blocked',
      'account disabled','account terminated','account termination','account deleted',
      'will be terminated','will be suspended','will be closed','will be restricted',
      'will be deleted','will be disabled','access revoked','access removed',
      'access will be removed','account has been locked','locked your account',
      'suspended your account','suspended due to','permanently deleted',
      'permanently closed','account will be','being restricted','account restriction'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  /* ── CREDENTIAL HARVESTING ─────────────────────── */
  {
    id: 'password_request',
    name: 'Password Request',
    category: 'Credential Harvesting',
    icon: '🔑',
    score: 25,
    severity: 'high',
    description:
      'Legitimate organisations will NEVER ask for your password via email. Any email that does is ' +
      'almost certainly attempting to steal your credentials.',
    keywords: [
      'enter your password','confirm your password','provide your password',
      'type your password','submit your password','send your password',
      'your current password','verify your password','share your password',
      'retype your password','input your password','supply your password'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'mfa_request',
    name: 'MFA / Verification Code Request',
    category: 'Credential Harvesting',
    icon: '📱',
    score: 20,
    severity: 'high',
    description:
      'Asking you to supply a one-time code is a hallmark of real-time phishing attacks where the ' +
      'attacker uses your code immediately to access your account.',
    keywords: [
      'one-time code','one time code','verification code','authentication code',
      'one-time password','one time password','6-digit code','6 digit code',
      'enter the code','enter your code','otp','totp','mfa code','2fa code',
      'two-factor code','two factor code','security code','your code is',
      'authentication token','temporary code','single-use code'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'credential_harvesting',
    name: 'Credential Harvesting Language',
    category: 'Credential Harvesting',
    icon: '🎣',
    score: 10,
    severity: 'low',
    description:
      'Generic language designed to push you to a fake login page to steal your credentials. ' +
      'Attackers mimic legitimate account-verification flows.',
    keywords: [
      'verify your identity','confirm your identity','validate your account',
      'update your credentials','re-enter your details','reconfirm your',
      'validate your information','update your information','confirm your details',
      'verify your account','confirm your account','reactivate your account',
      'restore your account','unlock your account','validate your identity',
      'update your login','reverify your'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  /* ── FINANCIAL FRAUD ───────────────────────────── */
  {
    id: 'payment_gift_card',
    name: 'Payment / Gift Card Request',
    category: 'Financial Fraud',
    icon: '💳',
    score: 25,
    severity: 'high',
    description:
      'No legitimate business or government agency accepts gift cards as payment. ' +
      'Gift-card requests are always a scam. Wire transfers to unknown accounts are also major red flags.',
    keywords: [
      'gift card','gift cards','google play card','amazon gift','itunes card',
      'steam gift card','steam card','apple gift card','ebay gift card',
      'wire transfer','wire the funds','wire funds','money transfer',
      'western union','moneygram','send money','transfer money',
      'cryptocurrency','bitcoin payment','crypto payment','send bitcoin',
      'purchase cards','buy gift cards','get gift cards'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'bank_details',
    name: 'Bank Detail Change Request',
    category: 'Financial Fraud',
    icon: '🏦',
    score: 20,
    severity: 'high',
    description:
      'Requests to update bank account or payment details are a classic Business Email Compromise (BEC) tactic. ' +
      'Always verify any bank-detail change via a known, trusted phone number.',
    keywords: [
      'bank details have changed','banking details have changed','bank account has changed',
      'new bank account','new account details','new banking details',
      'change bank account','update bank details','update payment details',
      'payment details have changed','updated payment information',
      'new payment details','routing number','iban','swift code','swift/bic',
      'account number has changed','sort code','new wire details'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'invoice_bec',
    name: 'Unexpected Invoice / BEC Language',
    category: 'Financial Fraud',
    icon: '📄',
    score: 10,
    severity: 'low',
    description:
      'Unexpected invoices or payment demands — particularly from domains slightly different to known suppliers — ' +
      'may indicate Business Email Compromise (BEC) fraud.',
    keywords: [
      'invoice attached','invoice #','invoice no','invoice number',
      'payment overdue','payment is overdue','payment due','payment pending',
      'immediate payment required','make payment','remittance advice',
      'wire the funds','transfer funds','funds transfer','pending invoice',
      'outstanding balance','please remit','remit payment'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length >= 2) return { triggered: true, evidence: `Found: "${hits.slice(0,2).join('", "')}"`, count: hits.length };
      if (hits.length === 1) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: 1 };
      return { triggered: false };
    }
  },

  /* ── URL & LINK ANALYSIS ───────────────────────── */
  {
    id: 'suspicious_urls',
    name: 'Suspicious Domain / TLD',
    category: 'URL & Link Analysis',
    icon: '🔗',
    score: 15,
    severity: 'med',
    description:
      'URLs using unusual or free top-level domains (.xyz, .top, .tk, .click, etc.) or domains ' +
      'that mimic well-known brands with lookalike characters. Attackers register these cheaply.',
    test(text) {
      const suspiciousTLD = /https?:\/\/[^\s<>"')\]]+\.(xyz|top|tk|ga|cf|ml|gq|pw|click|download|work|date|review|stream|win|loan|racing|accountant|science|cricket|party|trade|webcam|country|kim|faith|zip|mov|phish|hack)[^\s<>"')\]]*/gi;
      const lookalike = /https?:\/\/[^\s<>"')\]]*(paypa1|micros0ft|g00gle|amaz0n|faceb00k|appl3|netfl1x|linkedln|bankofamerica|wellsfarg0|citibank-|paypal-|microsoft-|google-|amazon-|apple-|netflix-|facebook-|instagram-|twitter-|linkedin-)[^\s<>"')\]]*/gi;
      const m1 = text.match(suspiciousTLD) || [];
      const m2 = text.match(lookalike) || [];
      const all = [...m1, ...m2];
      if (all.length > 0) return { triggered: true, evidence: `Found: "${all[0].substring(0, 70)}"`, count: all.length };
      return { triggered: false };
    }
  },

  {
    id: 'shortened_urls',
    name: 'Shortened URLs',
    category: 'URL & Link Analysis',
    icon: '🔀',
    score: 15,
    severity: 'med',
    description:
      'Shortened URLs hide the true destination. Legitimate organisations rarely use link shorteners ' +
      'in security-sensitive emails — attackers use them to conceal malicious domains.',
    keywords: [
      'bit.ly/','tinyurl.com/','t.co/','goo.gl/','ow.ly/','tiny.cc/',
      'is.gd/','buff.ly/','short.link/','rb.gy/','cutt.ly/','shorturl.at/',
      'tiny.one/','bl.ink/','rebrand.ly/','shorte.st/','adf.ly/',
      'linktr.ee/','snip.ly/','clck.ru/','0rz.tw/'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'ip_url',
    name: 'Raw IP Address URL',
    category: 'URL & Link Analysis',
    icon: '🌐',
    score: 20,
    severity: 'high',
    description:
      'URLs using a numeric IP address instead of a domain name are almost always malicious. ' +
      'No legitimate service sends you to http://1.2.3.4/login.',
    test(text) {
      const ipUrl = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/gi;
      const hits = text.match(ipUrl) || [];
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'misleading_links',
    name: 'Misleading Link Text',
    category: 'URL & Link Analysis',
    icon: '🎭',
    score: 15,
    severity: 'med',
    description:
      'An HTML link where the visible text shows one site but the actual href leads somewhere else. ' +
      'A classic trick to make a malicious URL look legitimate.',
    test(text) {
      const anchorRe = /<a[^>]+href=["']([^"']+)["'][^>]*>([^<]{4,80})<\/a>/gi;
      let m;
      const found = [];
      while ((m = anchorRe.exec(text)) !== null) {
        const href  = m[1].trim();
        const label = m[2].trim().toLowerCase();
        if ((label.startsWith('http') || label.includes('.com') || label.includes('.org') || label.includes('.net')) && label.length > 5) {
          const hd = extractDomain(href);
          const ld = extractDomain(label.startsWith('http') ? label : 'https://' + label);
          if (hd && ld && hd !== ld) found.push(`Text shows "${m[2].trim()}" → actual href is "${href.substring(0, 60)}"`);
        }
      }
      if (found.length > 0) return { triggered: true, evidence: found[0], count: found.length };
      return { triggered: false };
    }
  },

  /* ── IMPERSONATION ─────────────────────────────── */
  {
    id: 'impersonation',
    name: 'Brand / Authority Impersonation Language',
    category: 'Impersonation',
    icon: '🏴',
    score: 10,
    severity: 'low',
    description:
      'Language that mimics trusted brands, government agencies, or IT departments to establish false legitimacy. ' +
      'Look for the actual sender domain — not just the display name.',
    keywords: [
      'microsoft security','microsoft account team','apple security','google security',
      'amazon security','paypal security team','bank security','it security team',
      'it helpdesk','it department','technical support team','your account administrator',
      'official notice','official communication','official alert','official warning',
      'internal revenue','irs notice','hmrc','federal bureau','government notice',
      'department of','ministry of','your bank','your financial institution'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length >= 2) return { triggered: true, evidence: `Found: "${hits.slice(0,2).join('", "')}"`, count: hits.length };
      if (hits.length === 1) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: 1 };
      return { triggered: false };
    }
  },

  /* ── MALICIOUS ATTACHMENTS ─────────────────────── */
  {
    id: 'executable_attachment',
    name: 'Executable / Dangerous Attachment Type',
    category: 'Malicious Attachments',
    icon: '☣️',
    score: 25,
    severity: 'high',
    description:
      'The email references a file with a dangerous executable extension. Opening such files can ' +
      'immediately compromise your system. Never open these from unexpected emails.',
    keywords: [
      '.exe','.bat','.cmd','.ps1','.vbs','.js ','.jar','.scr','.pif',
      '.com ','<.com>','.msi','.dll','.reg','.hta','.wsf','.lnk','.iso',
      '.img','.vhd','.appx','.msix'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found attachment type: "${hits[0].trim()}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'suspicious_filename',
    name: 'Suspicious Attachment Filename',
    category: 'Malicious Attachments',
    icon: '📎',
    score: 10,
    severity: 'low',
    description:
      'An attachment filename designed to look urgent or routine while concealing its true nature. ' +
      'Attackers often name files "Invoice_", "Urgent_", "Scan_" etc.',
    test(text) {
      const re = /\b(invoice_?|payment_?|urgent_?|account_?|statement_?|receipt_?|scan_?|document_?|contract_?|agreement_?|important_?|notice_?|confidential_?|secure_?)[^\s]{0,30}\.(doc|docx|xls|xlsx|pdf|zip|rar|7z|gz|tar)\b/gi;
      const hits = text.match(re) || [];
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  {
    id: 'macro_request',
    name: 'Request to Enable Macros / Content',
    category: 'Malicious Attachments',
    icon: '⚠️',
    score: 20,
    severity: 'high',
    description:
      'Asking you to enable macros or "Enable Content" in Office documents is one of the primary ' +
      'methods for delivering malware. Legitimate documents almost never require this.',
    keywords: [
      'enable macros','enable content','enable editing','allow macros',
      'click enable','macros must be enabled','enable active content',
      'click on enable','content is disabled','protected view',
      'this document requires macros','please enable','to view this document enable',
      'click allow','allow content'
    ],
    test(text) {
      const lower = text.toLowerCase();
      const hits = this.keywords.filter(k => lower.includes(k));
      if (hits.length > 0) return { triggered: true, evidence: `Found: "${hits[0]}"`, count: hits.length };
      return { triggered: false };
    }
  },

  /* ── EMAIL HEADER ANALYSIS ─────────────────────── */
  {
    id: 'reply_to_mismatch',
    name: 'Sender / Reply-To Mismatch',
    category: 'Email Header Analysis',
    icon: '📧',
    score: 20,
    severity: 'high',
    description:
      'The From address and Reply-To address belong to different domains. When you click Reply, ' +
      'your response goes to the attacker, not the stated sender.',
    test(text) {
      const fromM    = text.match(/^From:.*?([a-zA-Z0-9._%+\-]+@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}))/mi);
      const replyM   = text.match(/^Reply-To:.*?([a-zA-Z0-9._%+\-]+@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}))/mi);
      if (!fromM || !replyM) return { triggered: false };
      const fromDom  = fromM[2].toLowerCase();
      const replyDom = replyM[2].toLowerCase();
      if (fromDom !== replyDom) {
        return {
          triggered: true,
          evidence: `From: @${fromDom}  ≠  Reply-To: @${replyDom}`,
          count: 1
        };
      }
      return { triggered: false };
    }
  },

  {
    id: 'spf_fail',
    name: 'SPF Authentication Failure',
    category: 'Email Header Analysis',
    icon: '🛡️',
    score: 20,
    severity: 'high',
    description:
      'SPF (Sender Policy Framework) failure means the email was sent from an IP address not authorised ' +
      'by the domain owner. This is a strong technical indicator that the sender address is spoofed.',
    test(text) {
      const r1 = /received-spf:\s*(fail|softfail|permerror|temperror)/mi;
      const r2 = /spf=(fail|softfail|permerror|temperror)/mi;
      const m = text.match(r1) || text.match(r2);
      if (m) return { triggered: true, evidence: `SPF result: ${m[1].toUpperCase()}`, count: 1 };
      return { triggered: false };
    }
  },

  {
    id: 'dkim_fail',
    name: 'DKIM Authentication Failure',
    category: 'Email Header Analysis',
    icon: '🔐',
    score: 15,
    severity: 'med',
    description:
      'DKIM (DomainKeys Identified Mail) failure means the email\'s digital signature is missing or invalid. ' +
      'The email may have been tampered with in transit, or the sender is spoofing the domain.',
    test(text) {
      const r = /dkim=(fail|none|invalid|permerror|temperror)/mi;
      const m = text.match(r);
      if (m) return { triggered: true, evidence: `DKIM result: ${m[1].toUpperCase()}`, count: 1 };
      return { triggered: false };
    }
  },

  {
    id: 'dmarc_fail',
    name: 'DMARC Policy Failure',
    category: 'Email Header Analysis',
    icon: '🏛️',
    score: 20,
    severity: 'high',
    description:
      'DMARC (Domain-based Message Authentication) failure means the email failed both SPF and DKIM alignment. ' +
      'The sending domain is very likely being spoofed by an unauthorised sender.',
    test(text) {
      const r = /dmarc=(fail|none|invalid|quarantine)/mi;
      const m = text.match(r);
      if (m) return { triggered: true, evidence: `DMARC result: ${m[1].toUpperCase()}`, count: 1 };
      return { triggered: false };
    }
  },

]; // end RULES

/* ════════════════════════════════════════════════════════════
   SECTION 2: DEMO EMAILS (all fictional — no real malicious content)
   ════════════════════════════════════════════════════════════ */

const DEMOS = {

  obvious_phishing: `From: security-alert@paypa1-verification.xyz
Reply-To: collect.info@gmail-support.tk
Subject: URGENT: Your PayPal Account Has Been SUSPENDED - Act Now!!!
Date: Sat, 29 Nov 2026 00:01:00 +0000
Received-SPF: fail (domain of paypa1-verification.xyz does not designate as permitted sender)
Authentication-Results: mx.mailserver.example.com;
   spf=fail (paypa1-verification.xyz);
   dkim=fail;
   dmarc=fail

DEAR VALUED CUSTOMER,

YOUR PAYPAL ACCOUNT HAS BEEN PERMANENTLY SUSPENDED DUE TO SUSPICIOUS ACTIVITY!!!

You must IMMEDIATELY click the link below and confirm your identity or your account will be
PERMANENTLY DELETED within 24 HOURS.

>>> CLICK TO VERIFY: http://192.168.254.123/paypal-login/secure-verify?id=839201 <<<

We need you to provide the following without delay:
  1. Enter your current password
  2. Enter your 6-digit OTP / verification code
  3. Confirm your bank account number and routing number

If you do NOT respond IMMEDIATELY your account will be closed and all funds frozen.

IMPORTANT: Download and open the attachment: URGENT_ACCOUNT_NOTICE.exe

This is your FINAL NOTICE. Act now or lose access FOREVER!!!

PayPal Security Team
paypa1-verification.xyz`,

  /* ── ── ── ── */

  sophisticated_phishing: `From: noreply@microsoft365-admin.com
Reply-To: support@ms-helpdesk-portal.net
Subject: Action Required: Unusual sign-in activity detected on your Microsoft 365 account
Date: Sat, 29 Nov 2026 09:14:33 +0000
Received-SPF: softfail (microsoft365-admin.com: transitioning)
Authentication-Results: mx.example.com;
   spf=softfail;
   dkim=none;
   dmarc=fail

[Microsoft 365 Security]

Hello,

We detected a sign-in attempt to your Microsoft 365 account from an unrecognised device.

  Location:    Kyiv, Ukraine
  Device:      Windows 11 / Chrome 120
  Time:        29 Nov 2026, 03:47 UTC
  IP Address:  185.220.101.47

If this was you, no action is needed.

If this was NOT you, your account may be compromised. Please verify your identity
immediately — this link expires in 2 hours:

  Verify my account now → https://bit.ly/ms365-secure-verify-acct

You will be asked to:
  • Confirm your current password
  • Enter a one-time verification code sent to your recovery phone

Failure to verify within 2 hours will result in your account being restricted.

If you have additional questions, do not reply. Contact our helpdesk:
  https://tinyurl.com/ms365-helpdesk-ticket

Microsoft Account Security Team
microsoft365-admin.com`,

  /* ── ── ── ── */

  fake_microsoft: `From: MicrosoftAccount@microsoft-accounts-noreply.com
Reply-To: MicrosoftAccount@microsoft-accounts-noreply.com
Subject: Your Microsoft 365 subscription will expire — update payment to avoid interruption
Date: Sat, 29 Nov 2026 11:30:00 +0000
Authentication-Results: mx.example.com;
   spf=fail;
   dkim=fail;
   dmarc=fail

[Microsoft 365]

Important: Your Subscription Has Expired

Dear Microsoft 365 User,

Your Microsoft 365 Business subscription has expired. To avoid interruption to Outlook,
OneDrive, Teams and Office apps, please update your payment details immediately.

  Subscription status: EXPIRED
  Services affected:   Outlook, Teams, OneDrive, SharePoint
  Action deadline:     Within 48 hours

  Update Payment → https://ms365-billing.update-subscription.click/renew?user=94712

Alternatively, you may purchase a new subscription using an Amazon gift card or
Google Play card for instant activation.

If we do not receive updated payment details within 48 hours, your account data will
be permanently deleted and cannot be recovered.

To complete the update you will need:
  • Your current Microsoft account password
  • Your credit card information or gift card codes

Microsoft 365 Billing & Subscriptions
microsoft-accounts-noreply.com`,

  /* ── ── ── ── */

  fake_parcel: `From: delivery-notification@dhl-track-parcel.top
Subject: DHL Express — Your parcel could not be delivered: action required
Date: Sat, 29 Nov 2026 08:22:11 +0000
Received-SPF: fail
Authentication-Results: mx.example.com;
   spf=fail;
   dkim=none;
   dmarc=fail

[DHL Express]

Delivery Notification

Dear Customer,

We attempted to deliver your parcel today but were unable to complete the delivery.

  Tracking Number:   1Z999AA10123456784
  Parcel contents:   Commercial Goods
  Delivery attempt:  29 November 2026, 09:15

To reschedule your delivery you must pay a small redelivery fee of £2.99.

Please click the link below and provide your payment details to release your parcel:

  Schedule Redelivery & Pay Fee →
  https://dhl-parcel-redelivery.top/pay?ref=DHL8812993&token=aXNlY3VyZQ

Accepted payment methods:
  • Credit / debit card
  • Google Play gift card codes

IMPORTANT: If the redelivery fee is not paid within 24 hours, your parcel will be
returned to the sender and a £15 storage fee will be applied.

DHL Express Customer Services
dhl-track-parcel.top`,

  /* ── ── ── ── */

  fake_invoice: `From: accounts@globalcorp-finance.com
Reply-To: payments@quicktransfer-finance.net
Subject: Invoice #INV-2026-11-8841 — Payment Due Immediately
Date: Fri, 28 Nov 2026 16:44:00 +0000

Dear Finance Team,

Please find attached Invoice #INV-2026-11-8841 for professional services rendered during
November 2026, totalling $47,850.00 USD.

INVOICE ATTACHED: Invoice_INV-2026-11-8841_November.zip

IMPORTANT: Our banking details have recently changed. Please do not use previous
account information. All payments must be made to our new account with immediate effect:

  Bank Name:    First International Bank
  Account Name: Global Corp Finance Ltd
  IBAN:         GB29NWBK60161331926819
  SWIFT/BIC:    NWBKGB2L
  Routing:      021000021

Payment is overdue. Please wire the funds today to avoid a 5% late-payment penalty.
If payment is not received within 24 hours we will escalate this matter legally.

Please confirm receipt and payment details by responding to:
payments@quicktransfer-finance.net

Kind regards,
James Whitfield
Head of Accounts Receivable
Global Corp Finance Ltd`,

  /* ── ── ── ── */

  legitimate: `From: newsletter@github.com
Reply-To: newsletter@github.com
Subject: GitHub Digest — Your weekly activity summary
Date: Sat, 29 Nov 2026 06:00:00 +0000
Authentication-Results: mx.google.com;
   spf=pass (google.com: domain of newsletter@github.com);
   dkim=pass header.d=github.com;
   dmarc=pass (p=REJECT)

Hi there,

Here is your weekly GitHub activity digest for the week ending 28 November 2026.

YOUR REPOSITORIES
─────────────────
• my-project: 3 commits, 2 pull requests merged
• dev-tools: 1 new issue opened

STARRED THIS WEEK
─────────────────
• awesome-python (starred by 142 others this week)
• react-query (starred by 89 others this week)

TRENDING
────────
• rust-lang/rust · Systems programming language
• vercel/next.js · The React Framework
• microsoft/vscode · Visual Studio Code

Manage notification preferences:
https://github.com/settings/notifications

Questions? Visit our help pages:
https://docs.github.com/en

This email was sent because you subscribed to GitHub digests.
To unsubscribe: https://github.com/settings/emails

GitHub, Inc. · 88 Colin P Kelly Jr Street, San Francisco, CA 94107`

}; // end DEMOS

/* ════════════════════════════════════════════════════════════
   SECTION 3: IOC EXTRACTION ENGINE
   Pulls indicators of compromise from the pasted email text.
   ════════════════════════════════════════════════════════════ */

function extractDomain(url) {
  try { return new URL(url).hostname.toLowerCase().replace(/^www\./, ''); }
  catch { return null; }
}

function extractIOCs(text) {
  const iocs = { urls: [], domains: [], ipAddresses: [], emailAddresses: [], fileHashes: [], attachments: [] };

  // URLs
  const urlRe = /https?:\/\/[^\s<>"')\]\,;]+/gi;
  const rawUrls = [...new Set(text.match(urlRe) || [])].map(u => u.replace(/[.,;:!?]$/, ''));
  iocs.urls = rawUrls;

  // Domains from URLs
  const domainSet = new Set();
  rawUrls.forEach(u => { const d = extractDomain(u); if (d && d.length > 3 && d.includes('.')) domainSet.add(d); });
  // Also standalone domains
  const domainRe = /\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.(?:[a-zA-Z]{2,}))\b/g;
  let dm;
  const boring = new Set(['com','org','net','edu','gov','the','for','are','not','its']);
  while ((dm = domainRe.exec(text)) !== null) {
    const d = dm[1].toLowerCase();
    if (!boring.has(d) && d.includes('.') && d.length > 5) domainSet.add(d);
  }
  iocs.domains = [...domainSet];

  // IP addresses (non-private)
  const ipRe = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
  iocs.ipAddresses = [...new Set(text.match(ipRe) || [])].filter(ip =>
    !ip.startsWith('127.') && !ip.startsWith('0.') &&
    !ip.startsWith('192.168.') && !ip.startsWith('10.') && ip !== '0.0.0.0'
  );

  // Email addresses
  const emailRe = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
  iocs.emailAddresses = [...new Set(text.match(emailRe) || [])];

  // File hashes (SHA-256 / SHA-1 / MD5)
  const sha256Re = /\b[a-fA-F0-9]{64}\b/g;
  const sha1Re   = /\b[a-fA-F0-9]{40}\b/g;
  const md5Re    = /\b[a-fA-F0-9]{32}\b/g;
  const hashes   = new Set([
    ...(text.match(sha256Re) || []),
    ...(text.match(sha1Re)   || []),
    ...(text.match(md5Re)    || []),
  ]);
  iocs.fileHashes = [...hashes];

  // Attachment filenames
  const attachRe = /\b[\w\-. ]+\.(exe|bat|cmd|ps1|vbs|jar|scr|hta|wsf|lnk|msi|dll|reg|pif|pdf|doc|docx|xls|xlsx|zip|rar|7z|gz)\b/gi;
  iocs.attachments = [...new Set(text.match(attachRe) || [])];

  return iocs;
}

function iocCount(iocs) {
  return Object.values(iocs).reduce((n, arr) => n + arr.length, 0);
}

/* ════════════════════════════════════════════════════════════
   SECTION 4: SCORING ENGINE
   ════════════════════════════════════════════════════════════ */

function scoreEmail(text) {
  const findings = [];
  let raw = 0;

  for (const rule of RULES) {
    try {
      const r = rule.test(text);
      if (r && r.triggered) {
        findings.push({ ...rule, evidence: r.evidence || '', matchCount: r.count || 1 });
        raw += rule.score;
      }
    } catch(e) {
      console.warn('[PhishGuard] Rule error:', rule.id, e);
    }
  }

  const score = Math.min(100, raw);
  const classification =
    score < 30 ? 'low' :
    score < 60 ? 'suspicious' : 'high';
  const classLabel =
    classification === 'low' ? 'Low Risk' :
    classification === 'suspicious' ? 'Suspicious' : 'High Risk';

  const iocs = extractIOCs(text);
  const categories = [...new Set(findings.map(f => f.category))];

  return { score, classification, classLabel, findings, iocs, categories, iocTotal: iocCount(iocs) };
}

/* ════════════════════════════════════════════════════════════
   SECTION 5: RECOMMENDATIONS ENGINE
   ════════════════════════════════════════════════════════════ */

function buildRecommendations(result) {
  const r = [];

  if (result.classification === 'high') {
    r.push({ icon: '🚨', html: '<strong>Do NOT interact with this email.</strong> Do not click any links, open any attachments, or reply. Mark it as phishing or spam immediately in your email client.' });
    r.push({ icon: '📢', html: '<strong>Report the phishing attempt:</strong> Forward it to your IT or security team. You can also report to your national agency (e.g. NCSC in the UK: report@phishing.gov.uk · CISA in the US: phishing-report@us-cert.gov · APWG: reportphishing@apwg.org).' });
  }

  if (result.classification === 'suspicious') {
    r.push({ icon: '⚠️', html: '<strong>Treat this email with caution.</strong> Do not click links or open attachments until you have independently confirmed the email is genuine via official channels.' });
  }

  r.push({ icon: '🔍', html: '<strong>Verify independently:</strong> If the email claims to be from your bank, employer, or a service you use, contact them directly via their official website, app, or a known phone number — never use contact details from the suspicious email itself.' });

  if (result.iocs.urls.length > 0 || result.iocs.domains.length > 0) {
    r.push({ icon: '🔗', html: '<strong>Hover before you click:</strong> Always hover over links to see the real destination URL in your browser\'s status bar. Use the <strong>VT ↗</strong> buttons in the IOC panel above to safely research URLs on VirusTotal — nothing is submitted automatically.' });
  }

  if (result.iocs.attachments.length > 0) {
    r.push({ icon: '📎', html: '<strong>Do not open attachments</strong> from unexpected emails. Even PDFs and Word documents can carry malware. If macros are requested, refuse — legitimate documents almost never need macros.' });
  }

  const headerRules = ['reply_to_mismatch','spf_fail','dkim_fail','dmarc_fail'];
  const hasHeaderIssues = result.findings.some(f => headerRules.includes(f.id));
  if (hasHeaderIssues) {
    r.push({ icon: '📋', html: '<strong>Check the full email headers:</strong> Header failures (SPF, DKIM, DMARC) mean the sender\'s domain could not be verified. The display name can be anything — only trust the actual domain in the From address after the @ symbol.' });
  }

  if (result.classification === 'high') {
    r.push({ icon: '🔒', html: '<strong>If you already clicked a link or entered credentials:</strong> Change your password immediately on the real website, enable multi-factor authentication (MFA) if not already on, and check for any unauthorised account activity.' });
  }

  r.push({ icon: '📚', html: '<strong>Keep building your skills:</strong> Phishing emails are designed to bypass your critical thinking. Use free resources like the <a href="https://www.ncsc.gov.uk/cyberaware" target="_blank" rel="noopener noreferrer">NCSC Cyber Aware programme</a> or the SANS Security Awareness training to sharpen your detection skills.' });

  return r;
}

/* ════════════════════════════════════════════════════════════
   SECTION 6: UI RENDERING
   ════════════════════════════════════════════════════════════ */

let _lastResult = null;

function runAnalysis() {
  const text = document.getElementById('emailInput').value;
  if (!text.trim()) {
    alert('Please paste an email into the text area first, or select one of the demo emails.');
    return;
  }

  const btn = document.getElementById('analyseBtn');
  btn.disabled = true;
  btn.innerHTML = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg> Analysing…`;

  // Small delay so the UI updates before heavy work
  setTimeout(() => {
    try {
      const result = scoreEmail(text);
      _lastResult = result;
      renderResults(result);
      document.getElementById('resultsSection').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } finally {
      btn.disabled = false;
      btn.innerHTML = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg> Analyse Email`;
    }
  }, 60);
}

function renderResults(result) {
  const section = document.getElementById('resultsSection');
  section.style.display = 'flex';

  // Timestamp
  document.getElementById('analysisTimestamp').textContent = new Date().toLocaleString();

  // Gauge
  renderGauge(result.score, result.classification);

  // Classification badge
  const badge = document.getElementById('classificationBadge');
  badge.className = `classification-badge ${result.classification}`;
  document.getElementById('classIcon').textContent =
    result.classification === 'low' ? '✅' : result.classification === 'suspicious' ? '⚠️' : '🚨';
  document.getElementById('classText').textContent = result.classLabel;

  // Stats
  document.getElementById('statIndicators').textContent = result.findings.length;
  document.getElementById('statCategories').textContent = result.categories.length;
  document.getElementById('statIOCs').textContent = result.iocTotal;

  // Meter dot
  document.getElementById('meterDot').style.left = `${result.score}%`;

  // IOC panel
  renderIOCs(result.iocs);

  // Findings
  renderFindings(result.findings);

  // Recommendations
  renderRecs(result);
}

/* ── Gauge (SVG circle) ── */
function renderGauge(score, cls) {
  const r = 80;
  const circ = 2 * Math.PI * r;
  const colors = { low: '#22c55e', suspicious: '#f59e0b', high: '#ef4444' };
  const color  = colors[cls];

  const el = document.getElementById('gaugeEl');
  el.innerHTML = `
    <svg viewBox="0 0 190 190" width="190" height="190" role="img" aria-label="Risk score ${score} out of 100">
      <circle cx="95" cy="95" r="${r}" fill="none"
        stroke="rgba(255,255,255,0.05)" stroke-width="13"/>
      <circle cx="95" cy="95" r="${r}" fill="none"
        stroke="${color}" stroke-width="13"
        stroke-linecap="round"
        stroke-dasharray="${circ}"
        stroke-dashoffset="${circ}"
        transform="rotate(-90 95 95)"
        id="_gaugeRing"
        style="transition:stroke-dashoffset 1.3s cubic-bezier(.4,0,.2,1);
               filter:drop-shadow(0 0 8px ${color}80);"/>
    </svg>
    <div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);text-align:center;">
      <div id="_scoreNum" style="font-size:2.7rem;font-weight:700;line-height:1;
           font-family:var(--mono);color:${color};transition:color .5s;">0</div>
      <div style="font-size:0.78rem;color:var(--text-muted);">/ 100</div>
    </div>
  `;
  el.style.position = 'relative';

  setTimeout(() => {
    const ring = document.getElementById('_gaugeRing');
    if (ring) ring.style.strokeDashoffset = circ - (score / 100) * circ;
    countUp('_scoreNum', 0, score, 1300);
  }, 80);
}

function countUp(id, from, to, duration) {
  const el = document.getElementById(id);
  if (!el) return;
  const start = performance.now();
  (function tick(now) {
    const p = Math.min((now - start) / duration, 1);
    const ease = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(from + (to - from) * ease);
    if (p < 1) requestAnimationFrame(tick);
  })(start);
}

/* ── IOC Grid ── */
function renderIOCs(iocs) {
  const categories = [
    { key: 'urls',           title: 'URLs',            icon: '🔗', vt: true  },
    { key: 'domains',        title: 'Domains',         icon: '🌐', vt: true  },
    { key: 'ipAddresses',    title: 'IP Addresses',    icon: '📡', vt: true  },
    { key: 'emailAddresses', title: 'Email Addresses', icon: '📧', vt: false },
    { key: 'fileHashes',     title: 'File Hashes',     icon: '🔍', vt: true  },
    { key: 'attachments',    title: 'Attachments',     icon: '📎', vt: false },
  ];

  document.getElementById('iocGrid').innerHTML = categories.map(cat => {
    const items = (iocs[cat.key] || []).slice(0, 6);
    const total  = (iocs[cat.key] || []).length;
    return `
      <div class="ioc-cat">
        <div class="ioc-cat-hdr">
          <span>${cat.icon}</span>
          <span class="ioc-cat-title">${cat.title}</span>
          <span class="ioc-count-badge">${total}</span>
        </div>
        <div class="ioc-items">
          ${total === 0
            ? '<span class="ioc-empty">None detected</span>'
            : items.map(v => `
                <div class="ioc-item">
                  <span class="ioc-val" title="${esc(v)}">${esc(trunc(v, 36))}</span>
                  ${cat.vt ? `<a href="https://www.virustotal.com/gui/search/${encodeURIComponent(v)}" target="_blank" rel="noopener noreferrer" class="vt-btn" title="Search VirusTotal for this indicator (opens new tab)">VT ↗</a>` : ''}
                </div>`)
              .join('')
              + (total > 6 ? `<span class="ioc-empty">+${total - 6} more</span>` : '')
          }
        </div>
      </div>`;
  }).join('');
}

/* ── Findings List ── */
function renderFindings(findings) {
  const summary = document.getElementById('findingsSummary');
  const list    = document.getElementById('findingsList');
  summary.textContent = `${findings.length} indicator${findings.length !== 1 ? 's' : ''} detected`;

  if (findings.length === 0) {
    list.innerHTML = `
      <div class="findings-empty">
        <span class="findings-empty-icon">✅</span>
        <strong>No significant warning signs detected.</strong>
        <p style="font-size:.8rem;margin-top:6px;">
          This does not guarantee the email is safe. PhishGuard looks for known patterns —
          sophisticated attacks may evade detection. Always verify independently.
        </p>
      </div>`;
    return;
  }

  // Sort highest score first
  const sorted = [...findings].sort((a, b) => b.score - a.score);

  list.innerHTML = sorted.map((f, i) => {
    const ptsClass = f.score >= 20 ? 'pts-high' : f.score >= 15 ? 'pts-med' : 'pts-low';
    return `
      <div class="finding-card sev-${f.severity}" style="animation-delay:${i * 40}ms">
        <div class="finding-icon">${f.icon}</div>
        <div class="finding-body">
          <div class="finding-name">${esc(f.name)}</div>
          <div class="finding-desc">${esc(f.description)}</div>
          ${f.evidence ? `<div class="finding-evidence">${esc(f.evidence)}</div>` : ''}
          <div class="finding-footer">
            <span class="finding-category">${esc(f.category)}</span>
            <span class="finding-pts ${ptsClass}">+${f.score} pts</span>
          </div>
        </div>
      </div>`;
  }).join('');
}

/* ── Recommendations ── */
function renderRecs(result) {
  const recs = buildRecommendations(result);
  document.getElementById('recsList').innerHTML = recs.map(r => `
    <div class="rec-item">
      <span class="rec-icon">${r.icon}</span>
      <span class="rec-text">${r.html}</span>
    </div>`).join('');
}

/* ════════════════════════════════════════════════════════════
   SECTION 7: REPORT GENERATION
   Builds a plain-text incident triage report and downloads it.
   All report generation happens in the browser — no server.
   ════════════════════════════════════════════════════════════ */

function downloadReport() {
  if (!_lastResult) { alert('Please run an analysis first.'); return; }
  const result = _lastResult;
  const now    = new Date();
  const iocs   = result.iocs;
  const sorted = [...result.findings].sort((a, b) => b.score - a.score);
  const recs   = buildRecommendations(result).map(r => r.html.replace(/<[^>]+>/g, ''));

  const fmtList = (arr) => arr.length === 0 ? '  (none)\n' : arr.map(v => `  • ${v}`).join('\n') + '\n';

  const report = [
    '╔═══════════════════════════════════════════════════════════════╗',
    '║          PHISHGUARD — EMAIL THREAT ANALYSIS REPORT            ║',
    '║          Educational Triage Tool · NOT a legal determination  ║',
    '╚═══════════════════════════════════════════════════════════════╝',
    '',
    `Generated  : ${now.toLocaleString()}`,
    `Tool       : PhishGuard v1.0`,
    `Privacy    : All analysis performed locally in the browser.`,
    `             No email data was uploaded, stored, or transmitted.`,
    '',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    'RISK ASSESSMENT SUMMARY',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '',
    `  Risk Score      : ${result.score} / 100`,
    `  Classification  : ${result.classLabel.toUpperCase()}`,
    `  Indicators      : ${result.findings.length} detected`,
    `  Categories      : ${result.categories.join(', ') || 'None'}`,
    `  Total IOCs      : ${result.iocTotal}`,
    '',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    'INDICATORS OF COMPROMISE (IOCs)',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '',
    `[URLs] (${iocs.urls.length})`,
    fmtList(iocs.urls),
    `[Domains] (${iocs.domains.length})`,
    fmtList(iocs.domains),
    `[IP Addresses] (${iocs.ipAddresses.length})`,
    fmtList(iocs.ipAddresses),
    `[Email Addresses] (${iocs.emailAddresses.length})`,
    fmtList(iocs.emailAddresses),
    `[File Hashes] (${iocs.fileHashes.length})`,
    fmtList(iocs.fileHashes),
    `[Attachment Filenames] (${iocs.attachments.length})`,
    fmtList(iocs.attachments),
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    `DETECTED WARNING SIGNS (${sorted.length})`,
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '',
    ...sorted.map((f, i) => [
      `[${i + 1}] ${f.name}  (+${f.score} pts)`,
      `    Category  : ${f.category}`,
      `    Severity  : ${f.severity === 'high' ? 'HIGH' : f.severity === 'med' ? 'MEDIUM' : 'LOW'}`,
      `    Detail    : ${f.description}`,
      `    Evidence  : ${f.evidence || 'N/A'}`,
      '',
    ].join('\n')),
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    'RECOMMENDED ACTIONS',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '',
    ...recs.map((r, i) => `[${i + 1}] ${r}\n`),
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    'THREAT INTELLIGENCE (VirusTotal)',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '',
    '  To investigate extracted IOCs with VirusTotal:',
    '  Visit https://www.virustotal.com/gui/search/<value>',
    '  replacing <value> with any URL, domain, IP, or file hash above.',
    '  Search is performed by you — no data is submitted automatically.',
    '',
    '  Recommended intelligence feeds for further investigation:',
    '  • URLhaus           https://urlhaus.abuse.ch/',
    '  • PhishTank         https://www.phishtank.com/',
    '  • AbuseIPDB         https://www.abuseipdb.com/',
    '  • MXToolBox Headers https://mxtoolbox.com/EmailHeaders.aspx',
    '',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    'DISCLAIMER',
    '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
    '',
    '  PhishGuard is an educational triage tool. It identifies common',
    '  phishing warning signs but CANNOT definitively determine whether',
    '  an email is malicious. A low score does not guarantee an email is',
    '  safe. Always verify important communications independently through',
    '  official channels.',
    '',
    '  NEVER click suspicious links or open attachments to test them.',
    '',
    '  Generated by PhishGuard — 100% local browser analysis.',
    '  No data was uploaded, stored, or transmitted externally.',
  ].join('\n');

  const blob = new Blob([report], { type: 'text/plain;charset=utf-8' });
  const url  = URL.createObjectURL(blob);
  const a    = Object.assign(document.createElement('a'), {
    href: url,
    download: `PhishGuard_Report_${now.toISOString().replace(/[:.]/g,'-').slice(0,19)}.txt`
  });
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/* ════════════════════════════════════════════════════════════
   SECTION 8: UTILITY HELPERS
   ════════════════════════════════════════════════════════════ */

function esc(str) {
  return String(str)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;')
    .replace(/'/g,'&#39;');
}

function trunc(str, n) {
  return str.length > n ? str.slice(0, n) + '…' : str;
}

function clearAll() {
  document.getElementById('emailInput').value = '';
  document.getElementById('demoSelect').value = '';
  document.getElementById('charCount').textContent = '0 characters';
  document.getElementById('resultsSection').style.display = 'none';
  _lastResult = null;
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/* ════════════════════════════════════════════════════════════
   SECTION 9: EVENT LISTENERS
   ════════════════════════════════════════════════════════════ */

document.addEventListener('DOMContentLoaded', () => {

  // Load demo email when selected
  const demoSelect = document.getElementById('demoSelect');
  demoSelect.addEventListener('change', () => {
    const key = demoSelect.value;
    if (key && DEMOS[key]) {
      document.getElementById('emailInput').value = DEMOS[key];
      updateCharCount();
    }
  });

  // Live character counter
  document.getElementById('emailInput').addEventListener('input', updateCharCount);

  // Allow Ctrl+Enter to trigger analysis
  document.getElementById('emailInput').addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key === 'Enter') runAnalysis();
  });

});

function updateCharCount() {
  const len = document.getElementById('emailInput').value.length;
  document.getElementById('charCount').textContent =
    `${len.toLocaleString()} character${len !== 1 ? 's' : ''}`;
}
