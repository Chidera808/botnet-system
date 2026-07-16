from datetime import datetime, timedelta
from collections import defaultdict
from database import log_alert

DDOS_THRESHOLD      = 100
PORTSCAN_THRESHOLD  = 15
CNC_THRESHOLD       = 50
TIME_WINDOW         = 10

packet_counts     = defaultdict(list)
destination_map   = defaultdict(set)
connection_counts = defaultdict(list)
alerts = []


def clean_old_entries(timestamp_list, window_seconds=TIME_WINDOW):
    cutoff = datetime.now() - timedelta(seconds=window_seconds)
    return [t for t in timestamp_list if t > cutoff]


def detect_ddos(src_ip):
    now = datetime.now()
    packet_counts[src_ip].append(now)
    packet_counts[src_ip] = clean_old_entries(packet_counts[src_ip])
    count = len(packet_counts[src_ip])

    if count > DDOS_THRESHOLD:
        alert = {
            "time"    : now.strftime("%H:%M:%S"),
            "type"    : "DDoS DETECTED",
            "src_ip"  : src_ip,
            "details" : f"{count} packets in {TIME_WINDOW} seconds"
        }
        alerts.append(alert)
        log_alert(alert)
        print(f"\n🚨 ALERT! [{alert['time']}] DDoS DETECTED")
        print(f"   Source IP : {src_ip}")
        print(f"   Details   : {count} packets in {TIME_WINDOW} seconds\n")
        return True
    return False


def detect_port_scan(src_ip, dst_ip):
    destination_map[src_ip].add(dst_ip)
    count = len(destination_map[src_ip])

    if count > PORTSCAN_THRESHOLD:
        now = datetime.now()
        alert = {
            "time"    : now.strftime("%H:%M:%S"),
            "type"    : "PORT SCAN DETECTED",
            "src_ip"  : src_ip,
            "details" : f"Contacted {count} different IPs"
        }
        alerts.append(alert)
        log_alert(alert)
        print(f"\n🚨 ALERT! [{alert['time']}] PORT SCAN DETECTED")
        print(f"   Source IP : {src_ip}")
        print(f"   Details   : Contacted {count} different destination IPs\n")
        return True
    return False


def detect_cnc(src_ip, dst_ip):
    now = datetime.now()
    connection_counts[dst_ip].append(now)
    connection_counts[dst_ip] = clean_old_entries(connection_counts[dst_ip])
    count = len(connection_counts[dst_ip])

    if count > CNC_THRESHOLD:
        alert = {
            "time"    : now.strftime("%H:%M:%S"),
            "type"    : "C&C COMMUNICATION DETECTED",
            "src_ip"  : src_ip,
            "details" : f"{count} connections to {dst_ip} in {TIME_WINDOW} seconds"
        }
        alerts.append(alert)
        log_alert(alert)
        print(f"\n🚨 ALERT! [{alert['time']}] C&C COMMUNICATION DETECTED")
        print(f"   Source IP : {src_ip}")
        print(f"   Target IP : {dst_ip}")
        print(f"   Details   : {count} repeated connections\n")
        return True
    return False


def analyse_packet(packet_info):
    src_ip = packet_info["src_ip"]
    dst_ip = packet_info["dst_ip"]
    detect_ddos(src_ip)
    detect_port_scan(src_ip, dst_ip)
    detect_cnc(src_ip, dst_ip)


def get_alerts():
    return alerts