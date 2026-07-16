from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from detection import analyse_packet
from database import create_tables, log_packet

captured_packets = []

def process_packet(packet):
    if IP in packet:
        src_ip    = packet[IP].src
        dst_ip    = packet[IP].dst
        pkt_size  = len(packet)
        timestamp = datetime.now().strftime("%H:%M:%S")

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        else:
            protocol = "OTHER"

        packet_info = {
            "time"     : timestamp,
            "src_ip"   : src_ip,
            "dst_ip"   : dst_ip,
            "protocol" : protocol,
            "size"     : pkt_size
        }

        captured_packets.append(packet_info)

        # Save packet to database
        log_packet(packet_info)

        print(f"[{timestamp}] {protocol} | {src_ip} -> {dst_ip} | Size: {pkt_size} bytes")

        # Run detection on every packet
        analyse_packet(packet_info)


def start_capture(packet_count=100):
    # Initialize database tables first
    create_tables()
    print("=== Botnet Detection System - Started ===")
    print(f"Capturing {packet_count} packets...\n")
    sniff(prn=process_packet, count=packet_count, store=False)
    print(f"\n=== Capture Complete. {len(captured_packets)} packets recorded. ===")
    return captured_packets


if __name__ == "__main__":
    packets = start_capture(packet_count=100)
