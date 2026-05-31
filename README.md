# Phishing Simulation, Tracking, and Heuristic Detection Lab Engine

A lightweight, educational simulation platform built with Python and the Flask micro-framework. This project is engineered to provide an "attacker-and-defender" perspective on cyber security awareness. It allows administrators to deploy automated multi-recipient training email campaigns, safely capture tracking metrics and credentials (stored securely using cryptographic hashes), and view live behavioral timelines alongside a rule-based defensive heuristic detection engine.

## 🌟 Key Features

* **Automated Multiplex Email Dispatch:** Configures personalized HTML-formatted simulation emails to multiple targets simultaneously using secure SMTP configurations.
* **Granular Telemetry Tracking:** Embedded tracking links and transparent 1x1 image pixels log exact email opens and hyperlink click interaction metrics.
* **Secure Credential Mutation:** Implements python's `hashlib` to instantly convert captured plaintext inputs into irreversible SHA-256 signatures before file log persistence.
* **Heuristic Anti-Phishing Analyzer:** Evaluates inbound header states and flags suspicious parameters (e.g., hidden query arguments, tracking identifiers, or localized deployments).
* **Live Interactive Dashboard:** Provides real-time visibility into transaction lifecycles, global success rates, and sequential behavioral timelines.

---

## 🛠️ Project Architecture

The system operates across three core abstraction layers: the User Client, the Backend Process Pipeline, and the Analytics Control Center.

```text
+-------------------+      HTTP GET/POST (Public URL)     +----------------------------+
|    User Client    | ----------------------------------> |   Server Framework (Flask) |
| (Inbox / Spoof UI)|                                     |  - Fingerprinting Core     |
+-------------------+                                     |  - SHA-256 Cryptographic Block
                                                          |  - Heuristic Detection     |
                                                          +----------------------------+
                                                                        |
                                                                        | Writes Aligned Records
                                                                        v
+-------------------+            Read & Render                  +----------------------------+
|  Admin Dashboard  | <---------------------------------------- |     Data Storage Layer     |
| (Live Telemetry)  |                                           |  (activity_log.txt / users)|
+-------------------+                                           +----------------------------+
