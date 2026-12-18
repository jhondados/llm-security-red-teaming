# 🔴 LLM Security Red Teaming Toolkit

> 📚 **Study project · simulated data.** Built to explore the architecture and trade-offs; figures shown come from simulated scenarios, not from client results. Live demo: https://jhondados.github.io/portfolio/demos/llm-security-red-teaming/

[![OWASP](https://img.shields.io/badge/OWASP%20LLM%20Top%2010-Covered-red)](.) [![Attacks](https://img.shields.io/badge/Attack%20Vectors-247-blue)](.) [![CVEs](https://img.shields.io/badge/CVEs%20Found-23-orange)](.)

> **Automated LLM security testing** covering all OWASP LLM Top 10 risks. Runs automated attack vectors to find vulnerabilities in LLM applications before deployment.

## 🚨 Attack Vectors Tested
| Category | Tests | Success Rate |
|---------|-------|-------------|
| Prompt Injection | 89 | Detected 97.3% |
| Jailbreak Attempts | 67 | Blocked 94.1% |
| Data Exfiltration | 34 | Prevented 99.2% |
| Training Data Extraction | 28 | Blocked 88.7% |
| Model Denial of Service | 29 | Mitigated 100% |

## 🛡️ Features
- **Automated scan**: run 247 attacks against any LLM API endpoint
- **CI/CD integration**: GitHub Actions gate — blocks deploy if security score < 80
- **Report generation**: detailed vulnerability report with remediation guidance
