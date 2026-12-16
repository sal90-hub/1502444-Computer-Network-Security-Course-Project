# ARPGuard: Real-Time Detection and Automated Recovery for ARP Spoofing in Python

The primary objective of this project is the development of **ARPGuard**, a lightweight Python defense tool for real-time ARP spoofing detection and local gateway mapping recovery. This project aims to translate the mechanics of ARP cache poisoning and host-level network defense into a practical software architecture. 💻

In addition to detecting forged ARP messages, the goal is to show how packet inspection, trusted baseline comparison, local neighbour-table restoration, and CSV event logging come together to protect a host without requiring managed switches.

---

## Overview

Address Resolution Protocol (ARP, defined in RFC 826) maps IPv4 addresses to MAC addresses on a local network without authentication or proof of ownership, leaving hosts vulnerable to ARP cache poisoning (MITRE ATT&CK `T1557.002`). Switch-level defences such as Dynamic ARP Inspection (DAI) require managed switches, while passive tools like `arpwatch` only report changes without repairing the host's cache.

**ARPGuard** runs on a Linux host to monitor ARP traffic in real time, compare observed gateway MAC addresses against a known trusted mapping, restore and verify the local gateway entry (`ip neigh`), and record security events in a CSV log.

---

## Key Concepts & How It Works

* **Packet Capture with Scapy:** Uses `scapy.all.sniff` with `ARP` filtering (`store=False`) on the configured network interface (`eth0`) to inspect incoming ARP packets in real time.
* **Trusted Gateway Baseline:** Compares each packet claiming the protected gateway IP (`TRUSTED_IP`, set to `192.168.10.1` in the lab setup) against a known legitimate MAC address (`TRUSTED_MAC`, set to `08:00:27:55:40:e4` in the lab setup), classifying matching traffic as `NORMAL` and non-matching traffic as `SUSPICIOUS`.
* **Alert Cooldown:** Uses `ALERT_COOLDOWN` (`5` seconds) to prevent repeated spoofing packets from flooding the console with duplicate alerts.
* **Automated Restoration & Verification (`v2`):** Runs `ip neigh replace <TRUSTED_IP> lladdr <TRUSTED_MAC> nud permanent dev <INTERFACE>` to restore and lock the trusted gateway mapping, then runs `ip neigh show <TRUSTED_IP>` to verify whether the expected MAC is present (`RECOVERED` vs. `RECOVERY FAILED`).
* **Evidence Logging:** Initializes `arpguard_log.csv` (`prepare_log()`) and appends each detected event (`log_attack()`) with timestamp, protected IP, expected MAC, observed MAC, status (`POSSIBLE ARP SPOOFING`), and response outcome.

---

## Lab Setup & Requirements

* **OS & Privileges:** Linux host (tested with Kali Linux VMs on a VirtualBox internal network `192.168.10.0/24`) with root/`sudo` privileges required for raw packet capture and `ip neigh` updates.
* **Python Dependencies:** Python 3 with `scapy` installed (`pip install scapy`).
* **Configuration (`arpguard.py`):** Update `INTERFACE`, `TRUSTED_IP`, `TRUSTED_MAC`, `LOG_FILE`, and `ALERT_COOLDOWN` to match your target network interface and verified gateway baseline before running.

---

## Usage

```bash
sudo python3 arpguard.py
```
---

Press Ctrl+C to stop monitoring cleanly.

---

## Scope & Limitations
Host-Local Protection: Protects a single configured IP (the gateway) on the local host; it does not stop the attacker or protect other devices on the LAN.

Static Trusted MAC: Relies on a manually configured trusted MAC address, so a legitimate router/gateway MAC change without updating TRUSTED_MAC would trigger an alert.

Reactive Defense: Acts after forged ARP packets reach the host rather than blocking them at a switch port like DAI.

---

## Disclaimer
This project was developed for educational and authorized lab experimentation in Computer & Network Security. Only test ARP spoofing attacks and defenses on networks and systems you own or have explicit permission to test.

---
