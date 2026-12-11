# Penetration Testing Portfolio — Mohamed Hossam Elshamsi

Junior penetration tester focused on **web, API and Android** security.
This repository holds the assessment reports I wrote against intentionally vulnerable lab applications, plus the methodology I follow.
Every report includes root cause, proof of concept, CVSS v3.1 rating, remediation, and (where noted) retest criteria.

[LinkedIn](https://www.linkedin.com/in/mohamed-hossameldin) · [Medium write-ups](https://medium.com/@mohammed.hossam.elshamsi) · mohammed.hossam.elshamsi@gmail.com

---

## Reports

| Report | Target | Findings | Highest severity | Highlights |
|---|---|---:|---|---|
| [DVWA — Part 1](reports/web/dvwa-part-1/README.md) | Web | 6 | Critical (SQL injection) | CSRF, DOM / reflected / stored XSS, LFI, SQLi |
| [DVWA — Part 2](reports/web/dvwa-part-2/README.md) | Web & API | 11 | Critical (command injection, file upload) | API mass assignment, BOLA, ECB token tampering, CSP bypass, weak session IDs |
| [AllSafe](reports/mobile/allsafe/README.md) | Android | 18 | Critical | Frida hooking, smali patching, native library analysis, insecure deserialization, exported services |
| [AndroGoat](reports/mobile/androgoat/README.md) | Android | 12 | High | Insecure data storage, exported components, deep links, root & emulator detection bypass |

**47 documented findings** across 4 assessments.

## Methodology

My step-by-step approach for web/API, Android and network assessments is in [methodology/methodology.md](methodology/methodology.md).

## Tools used

**Web & API:** Burp Suite · **Android:** jadx, apktool, MobSF, Frida, Objection, ADB · **General:** Python, Linux, Nmap

## Scope and ethics

All testing was performed only against intentionally vulnerable applications running in my own local lab.
No production systems, real users or third-party assets were tested. The content is published for learning and defensive purposes.
