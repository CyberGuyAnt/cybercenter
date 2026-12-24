# CyberCenter 📡

Cybersecurity news, presented like a sports broadcast. A live-updating dashboard that turns security alerts into something anyone can follow: a breaking-news ticker, a scoreboard of flaws attackers are exploiting right now, plain-English explanations, and alert sounds when something big drops.

**Live:** https://cyberguyant.github.io/daily-cyber-brief/

## Why I built it

Security news is full of jargon that keeps most people out. I wanted to make it as easy to follow as checking scores: what's happening, how serious it is, and what the words mean.

## Features

- **Breaking-news ticker** with every headline color-coded by severity
- **Threat level meter** (Guarded → Elevated → High → Severe) based on today's alerts
- **Scoreboard** of the newest entries in CISA's Known Exploited Vulnerabilities (KEV) catalog, with fix-by dates and ransomware flags
- **Four-tier ranking:** BREAKING (act today), HIGH (act this week), WATCH (update when you can), FYI (good to know)
- **Jargon Decoder** that explains every technical term in today's headlines
- **Pop-up alerts with original synthesized sounds** (Web Audio API, no audio files): a siren-and-arpeggio for BREAKING, a two-tone sting for HIGH, a radar ping for WATCH
- **"New since your last visit"** badges and alerts, remembered in your browser

## How it works

1. A GitHub Actions workflow runs `build.py` every 3 hours.
2. The script pulls the CISA KEV JSON feed and RSS feeds from CISA, BleepingComputer, The Hacker News, Krebs on Security, and SANS ISC using only the Python standard library.
3. Each item is tiered by keyword rules, tagged with decoder terms, and written to `data.json`.
4. The page is deployed to GitHub Pages. While the page is open, it checks `data.json` every 10 minutes and pops up anything new.

No servers, no API keys, no cost.

## Tiering logic

| Tier | Triggered by |
|---|---|
| BREAKING | KEV entries added in the last 2 days or tied to ransomware; headlines with "zero-day," "actively exploited," "in the wild," "emergency directive" |
| HIGH | Other KEV entries; headlines about ransomware, breaches, stolen data, backdoors, supply-chain attacks |
| WATCH | New vulnerabilities, patches, malware, phishing, botnets, DDoS |
| FYI | Everything else |

This mirrors **risk-based vulnerability management**: confirmed exploitation outranks theoretical severity.

## Built by

Anthony Collier · Cybersecurity student · [LinkedIn](https://www.linkedin.com/in/anthony-collier-34188644b) · [Interactive resume](https://cyberguyant.github.io/Interactive-Resume/)
