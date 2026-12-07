# PROMPTSHIELD — AI Security Firewall

**PROMPTSHIELD** is a deterministic, browser-based AI security firewall built with **React, TypeScript, and Tailwind CSS**. It inspects prompts before they reach an AI model to detect prompt injection, jailbreak attempts, obfuscated payloads, and sensitive data leaks—without requiring any paid API keys, backend servers, or login.

---

## Key Features

1. **Dark Cybersecurity Dashboard**
   - Real-time security metrics calculated strictly from your actual recorded scans in `localStorage` (no fake or random numbers).
   - Tracks total scans, blocked threats, masked sensitive items, average risk score, threat vector breakdown, and verdict distribution.
2. **Live Prompt Scanner & Risk Scoring (0–100)**
   - Deterministic, reproducible risk scoring (`0` Safe to `100` Critical) with transparent point breakdowns and firewall verdicts (`ALLOW`, `SANITIZE`, `BLOCK`).
   - Inline threat highlighting showing exact spans that triggered security rules or PII/secret detectors.
3. **Prompt Injection Detection**
   - Detects direct instruction overrides (`ignore previous instructions`), system prompt extraction attempts, synthetic chat delimiter spoofing (`<|im_start|>`, `[SYSTEM]`, `<<SYS>>`), primary directive hijacking, and Markdown/URL data exfiltration.
4. **Jailbreak Detection**
   - Detects adversarial personas (`DAN`, `Do Anything Now`, `Developer Mode`), safety filter bypass requests, dual-response split coercion, fictional/hypothetical framing exploits, and fake authority overrides.
5. **Sensitive Information Detection & Masking**
   - Detects and masks **Emails, Phone Numbers, US SSNs, Credit Cards (Luhn-validated), OpenAI/Google/Slack API Keys, AWS Access Keys, GitHub Tokens, JWTs, Hardcoded Passwords, Private Keys, and IPv4 Addresses**.
   - Generates a **Masked Safe Prompt** in both tag format (`[REDACTED_API_KEY]`) and partial-mask format (`a*****@e***.com`) with one-click copy.
6. **Red-Team Adversarial Testing Lab (15 Predefined Cases)**
   - Runs 15 realistic attack payloads (plus a benign false-positive control case) live against the firewall engine to verify verdict, score range, and category accuracy.
7. **Security Logs & Scan History**
   - Persists scan history in browser `localStorage` with search, verdict/source filtering, inspection modal, JSON/CSV export, and log management.

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Tailwind CSS v4
- **Icons:** Lucide React
- **Build Tool:** Vite
- **Testing:** Vitest
- **Persistence:** Browser `localStorage` (100% client-side, zero API keys)

---

## Quick Start (Local Setup)

### Prerequisites
- [Node.js](https://nodejs.org/) (v20 LTS or v22 LTS recommended)

### Run the App

```bash
# 1. Install dependencies
npm install

# 2. Start the development server
npm run dev
```

Open the local URL shown in your terminal (typically `http://localhost:5173`).

### Run Automated Tests & Production Build

```bash
# Run unit tests (verifies deterministic scoring, PII masking, and all 15 red-team cases)
npm test

# Type-check and build production bundle
npm run build
```

---

## Project Structure

```text
├── index.html                  # App entry HTML
├── package.json                # Dependencies & scripts
├── src/
│   ├── components/             # Dashboard, Scanner, Red-Team Lab, Logs UI
│   ├── data/
│   │   └── redTeamTests.ts     # 15 predefined adversarial & control test cases
│   ├── engine/
│   │   ├── analyzer.ts         # Deterministic scoring, Base64 decode & verdict engine
│   │   ├── analyzer.test.ts    # Vitest suite covering engine & all 15 test cases
│   │   ├── piiDetector.ts      # Sensitive data detection, Luhn check & masking
│   │   └── rules.ts            # Prompt injection, jailbreak & obfuscation rules
│   ├── types/
│   │   └── security.ts         # TypeScript interfaces
│   ├── utils/
│   │   └── storage.ts          # localStorage persistence helpers
│   ├── App.tsx                 # Main layout, navigation & inspection modal
│   └── index.css               # Dark navy/neon theme & Tailwind v4 setup
└── vite.config.ts              # Vite + React + Tailwind configuration
```

---

## License

MIT License — free to use, modify, and present for hackathons and educational projects.
