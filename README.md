# Cyber Security Portfolio & Interactive Lab Hub

> Welcome! Explore my threat detection labs, custom SIEM alert configurations, incident response write-ups, and security engineering vault:

👉 **[Launch Interactive Portfolio →](https://your-website-link-here.com)**

## Hello, I'm Jude

[![LinkedIn](https://img.shields.io/badge/LINKEDIN-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/chinaza-ibekwe-490883398)
[![Portfolio](https://img.shields.io/badge/PORTFOLIO-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://your-website-link-here.com)

If you asked me growing up if I would ever find my niche in tech, I wouldn't have believed you. My foundation is in Business Administration, where my focus was purely on the bottom line—maximizing profit and minimizing costs. Then I discovered cybersecurity, and everything clicked. Today, I bridge the gap between business strategy and technical security, understanding firsthand why executives often view security as a heavy cost center and how to align technical defense with business reality.

## Objective

As much as I love the technical thrill of threat detection and SOC analysis, I know that being an analyst is my foundation, not my final stop. My long-term vision as an African technologist is to step into the CISO role and co-found tech companies of my own. Right now, I am spending my time deeply embedded in the technical trenches—building SIEM labs, analyzing logs, and engineering alerts—so that as I protect and lead organizations, I can prove that security doesn't just take from the bottom line; it protects the entire business.

---

## Technical Skills

* **SIEM & Detection Engineering:** Splunk Enterprise (SPL), Custom Alert Configuration & Scheduling, Security Dashboard Engineering, Log Aggregation, Windows Security Event Logs (`4624`, `4625`, `4720`, `4946`, `4688`), Sysmon
* **Endpoint & Email Protection (EDR / SEG):** 
  * **EDR (Endpoint Detection & Response):** Host Isolation, Process & LOLBin Telemetry, LSASS Memory/Credential Dumping Detection (Mimikatz), Endpoint Reimaging & Triage
  * **SEG (Secure Email Gateway):** Phishing Header Analysis, SPF/DKIM/DMARC Verification, Malicious Attachment & URL Sandboxing, Inbox Search & Purge
* **Network & Infrastructure Security:** Wireshark, Nmap, Windows Defender Firewall Hardening, Active Directory Security, Linux (Kali / Ubuntu), Virtualization (VMware Workstation Pro)
* **Threat Intelligence & IR Frameworks:** MITRE ATT&CK, NIST SP 800-61 (Incident Response Lifecycle), Lockheed Martin Cyber Kill Chain, CIS Benchmarks, GSMA Telecom Security Baselines
* **Governance, Risk & Business Strategy:** Business Continuity (BCP) & Disaster Recovery (DRP), Risk Management (Acceptance, Transfer, Mitigation), Cost-Benefit Security Alignment, Principle of Least Privilege, Separation of Duties

---

## 📜 Professional Credentials & Certifications

<p align="left">
  <a href="YOUR_CREDLY_BADGE_URL" target="_blank">
    <img src="https://img.shields.io/badge/ISC2-Certified_in_Cybersecurity_(CC)-007A3D?style=for-the-badge&logo=shield&logoColor=white" alt="ISC2 CC" />
  </a>
  <a href="YOUR_COURSERA_CERTIFICATE_LINK" target="_blank">
    <img src="https://img.shields.io/badge/Google-Cybersecurity_Specialization-4285F4?style=for-the-badge&logo=google&logoColor=white" alt="Google Cybersecurity Certificate" />
  </a>
</p>

| Credential | Issuing Body | Status / Cycle | Verification |
| :--- | :--- | :--- | :--- |
| **Certified in Cybersecurity (CC)** | **(ISC)²** | Active (2026 – 2029) | [Verify via Credly / (ISC)² ↗](https://www.credly.com/badges/1ff0c4cb-e650-4ed7-87ba-5c7251a87241/public_url) |
| **Google Cybersecurity Professional** | **Google** | Active (2026) | [Verify Credential ↗](https://coursera.org/share/185869f35f33eb6e9c4898269f711004) |

## 📂 Featured SOC Investigations & Detection Labs

### 1. SIEM Alert Configuration & Dashboard Engineering
| Lab / Engineering Task | MITRE ATT&CK ID | Technical Scope & Configuration | Link |
| :--- | :--- | :--- | :--- |
| **SOC Dashboard: Windows Activity & Firewall Monitoring** | `T1562.004` (Defense Evasion) | Built a multi-panel Splunk dashboard tracking failed/successful logons (`LogonType`, `EventCode=4624/4625`) and critical Windows Firewall exception additions (`EventCode=4946`). | [View Dashboard Lab →](https://github.com/ibekwejude-alt/SIEM-Detection-Labs/tree/main/02-Windows-Activity-Firewall-Dashboard) |
| **Web Server & AWS VPC Security Monitoring** | `T1595.001` • `T1595.002` • `T1046` (Reconnaissance / Discovery) | Built a tabbed Splunk Dashboard Studio SIEM correlating `access_combined` web logs with `aws:cloudwatchlogs:vpcflow` telemetry, surfacing `4xx`/`5xx` error trends, blocked ports, and external host/port sweep aggregation with a Tier-1 triage playbook. | [View Dashboard Lab →](https://github.com/ibekwejude-alt/SIEM-Detection-Labs/tree/main/03-Web-Server-AWS-VPC-Dashboard/README.md) |

### 2. Threat Investigations & Incident Response

| Investigation Case Study | MITRE ATT&CK Mapping | Triage & IR Lifecycle Summary | Link |
| :--- | :--- | :--- | :--- |
| **FormBook Info-Stealer — C2 & Exfiltration Analysis** | `T1071.001` • `T1041` • `T1568` • `T1001` | Investigated an active FormBook infection on `DESKTOP-5NLV63K` (`172.16.8.49`); attributed the victim via Kerberos and UTF-16LE `strings`, isolated the active C2 (`38.182.168[.]246`) from 14 decoy domains using `tshark` HTTP response-code analysis, and verified zero lateral spread. | [View Report →](https://github.com/ibekwejude-alt/Security-Report/tree/main/01_Incident_FirstToLast_FormBook) |
| **NetSupport RAT — PCAP Forensics & Static Analysis** | `T1059.001` • `T1059.006` • `T1027.003` • `T1036.008` • `T1219` • `T1571` | Investigated a Wireshark PCAP to trace an 18-second NetSupport RAT infection on `DESKTOP-50MVI3L`; carved HTTP objects (`stage1.ps1`, `5555.mp4`) and decoded `worker.py` in REMnux to expose MP4 `uuid`-box steganography and cleartext HTTP C2 over `TCP/443`. | [View Report →](https://github.com/ibekwejude-alt/Security-Report/tree/main/02_Incident_TheLuckyTurkey_NetSupport_RAT) |
| **Incident CoCanDa — Threat Investigation** | **NIST IR Lifecycle** | End-to-end forensic investigation, indicator analysis, and executive remediation reporting. | [View Report →](https://github.com/ibekwejude-alt/Security-Report/tree/main/03_Incident_CoCanDa) |
| **KongTuke Node.js RAT & Native Loader** | `T1547.001` • `T1036.005` • `T1071.001` • `T1218.011` • `T1106` | Triaged a staged user-space intrusion via custom Cline playbooks (`pyghidra-mcp`, `webcrack`, `monodis`); linked `HKCU\...\Run` persistence (`node.exe` + masqueraded JS RAT `reader.pdf`) to 12 C2 indicators and `rundll32.exe` staging, flagged a suspicious x64 loader (`vclimg370.bpl` / `SUOMI_AGENT`), and cleared a benign `.NET` screen-capture utility (`screenCapture_1.3.2.exe`). | [View Report →](https://github.com/ibekwejude-alt/Security-Report/tree/main/04_Incident_KongTuke_NodeJS_RAT) |
