print("Script started...")
from scapy.all import rdpcap, IP, TCP, UDP, ICMP
from datetime import datetime
from detection import analyse_packet
from database import create_tables, log_packet, get_summary

def read_pcap_file(filename="capture.pcap"):
    create_tables()
    print(f"=== Reading packets from {filename} ===\n")

    # Load the .pcap file
    packets = rdpcap(filename)
    count = 0

    for packet in packets:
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

            log_packet(packet_info)
            analyse_packet(packet_info)
            count += 1

            print(f"[{timestamp}] {protocol} | {src_ip} -> {dst_ip} | {pkt_size} bytes")

    summary = get_summary()
    print(f"\n=== Done! ===")
    print(f"Packets processed : {count}")
    print(f"Alerts generated  : {summary['total_alerts']}")
    print(f"Unique IPs        : {summary['unique_ips']}")

if __name__ == "__main__":
    read_pcap_file("capture.pcap")