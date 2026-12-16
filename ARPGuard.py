from scapy.all import sniff, ARP
from datetime import datetime
import csv
import os
import time
import subprocess

# ARPGUARD CONFIGURATION
INTERFACE = "eth0"
TRUSTED_IP = "192.168.10.1"
TRUSTED_MAC = "08:00:27:55:40:e4".lower()
LOG_FILE = "arpguard_log.csv"
ALERT_COOLDOWN = 5
last_alert_time = 0


# PREPARE LOG
def prepare_log():
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w", newline="") as file:
            writer = csv.writer(file)
            writer.writerow([
                "Time",
                "Protected IP",
                "Expected MAC",
                "Observed MAC",
                "Status",
                "Response",
            ])


# SAVE EVENT
def log_attack(time_now, sender_ip, sender_mac, response):
    with open(LOG_FILE, "a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            time_now,
            sender_ip,
            TRUSTED_MAC,
            sender_mac,
            "POSSIBLE ARP SPOOFING",
            response,
        ])


# DEFENSIVE RESPONSE
def restore_gateway_mapping():
    print()
    print("[RESPONSE] Restoring trusted gateway mapping...")
    try:
        subprocess.run(
            [
                "ip",
                "neigh",
                "replace",
                TRUSTED_IP,
                "lladdr",
                TRUSTED_MAC,
                "nud",
                "permanent",
                "dev",
                INTERFACE,
            ],
            check=True,
        )
        print("[RESPONSE] Trusted mapping restored.")
        return True
    except subprocess.CalledProcessError:
        print("[RESPONSE] Failed to restore mapping.")
        return False


# VERIFY RECOVERY
def verify_mapping():
    try:
        result = subprocess.run(
            ["ip", "neigh", "show", TRUSTED_IP],
            capture_output=True,
            text=True,
        )
        output = result.stdout.strip().lower()
        print()
        print("[VERIFY] Current ARP entry:")
        print(output)
        if TRUSTED_MAC in output:
            print("[VERIFY] RECOVERY SUCCESSFUL")
            return True
        else:
            print("[VERIFY] WARNING: mapping is still incorrect")
            return False
    except Exception as error:
        print("[VERIFY] Error:", error)
        return False


# PROCESS PACKETS
def check_packet(packet):
    global last_alert_time

    if not packet.haslayer(ARP):
        return

    sender_ip = packet[ARP].psrc
    sender_mac = packet[ARP].hwsrc.lower()

    if sender_ip != TRUSTED_IP:
        return

    time_now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # NORMAL
    if sender_mac == TRUSTED_MAC:
        print(f"[{time_now}] NORMAL | {sender_ip} -> {sender_mac}")

    # ATTACK DETECTED
    else:
        current_time = time.time()
        if current_time - last_alert_time < ALERT_COOLDOWN:
            return
        last_alert_time = current_time

        print()
        print("=" * 60)
        print("ARPGUARD SECURITY ALERT")
        print("Possible ARP Spoofing Detected!")
        print()
        print(f"Time         : {time_now}")
        print(f"Protected IP : {sender_ip}")
        print(f"Expected MAC : {TRUSTED_MAC}")
        print(f"Observed MAC : {sender_mac}")
        print("Status       : SUSPICIOUS")
        print("=" * 60)

        # RESPONSE
        restored = restore_gateway_mapping()

        # VERIFY
        verified = verify_mapping()

        if restored and verified:
            response_status = "RECOVERED"
            print()
            print("[RESULT] Defensive response successful.")
        else:
            response_status = "RECOVERY FAILED"
            print()
            print("[RESULT] Defensive response needs attention.")

        log_attack(time_now, sender_ip, sender_mac, response_status)


# START ARPGUARD
prepare_log()
print()
print("=" * 60)
print("ARPGUARD")
print("=" * 60)
print(f"Protected IP : {TRUSTED_IP}")
print(f"Trusted MAC  : {TRUSTED_MAC}")
print(f"Interface    : {INTERFACE}")
print()
print("Monitoring ARP traffic...")
print("Automatic recovery enabled.")
print("Press Ctrl+C to stop.")
print("=" * 60)
print()

try:
    sniff(
        iface=INTERFACE,
        lfilter=lambda packet: packet.haslayer(ARP),
        prn=check_packet,
        store=False,
    )
except KeyboardInterrupt:
    print()
    print("ARPGuard stopped.")
except Exception as error:
    print()
    print("ARPGuard error:")
    print(error)