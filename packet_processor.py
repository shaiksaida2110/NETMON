
from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNS, Raw, ARP
from datetime import datetime


def load_packets(file_path):
    try:
        packets = rdpcap(file_path)
        print(f"Successfully loaded {len(packets)} packets.")
        return packets

    except FileNotFoundError:
        print("Error: PCAP file not found.")
        return []

    except Exception as error:
        print(f"Error loading PCAP file: {error}")
        return []


def extract_packet_details(packet):
    details = {
        "timestamp": float(packet.time),
        "packet_size": len(packet),
        "source_ip": None,
        "destination_ip": None,
        "protocol": "Other",
        "source_port": None,
        "destination_port": None
    }

    if packet.haslayer(IP):
        details["source_ip"] = packet[IP].src
        details["destination_ip"] = packet[IP].dst

    if packet.haslayer(ARP):
        details["protocol"] = "ARP"
        details["source_ip"] = packet[ARP].psrc
        details["destination_ip"] = packet[ARP].pdst

    elif packet.haslayer(TCP):
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        details["source_port"] = source_port
        details["destination_port"] = destination_port

        ports = {source_port, destination_port}

        if packet.haslayer(DNS):
            details["protocol"] = "DNS"
        elif 445 in ports:
            details["protocol"] = "SMB"
        elif ports.intersection({25, 465, 587}):
            details["protocol"] = "SMTP"
        elif 3389 in ports:
            details["protocol"] = "RDP"
        elif 80 in ports:
            details["protocol"] = "HTTP"
        elif 443 in ports:
            details["protocol"] = "HTTPS"
        else:
            details["protocol"] = "TCP"

    elif packet.haslayer(UDP):
        details["source_port"] = packet[UDP].sport
        details["destination_port"] = packet[UDP].dport

        if packet.haslayer(DNS):
            details["protocol"] = "DNS"
        else:
            details["protocol"] = "UDP"

    elif packet.haslayer(ICMP):
        details["protocol"] = "ICMP"

    return details


def process_packets(file_path):
    packets = load_packets(file_path)
    processed_data = []

    for packet in packets:
        details = extract_packet_details(packet)
        processed_data.append(details)

    return processed_data


def calculate_statistics(processed_data):
    total_packets = len(processed_data)
    total_data = 0

    protocol_counts = {
        "TCP": 0,
        "UDP": 0,
        "ARP": 0,
        "ICMP": 0,
        "DNS": 0,
        "Other": 0
    }

    for packet in processed_data:
        total_data += packet.get("packet_size", 0) or 0

        protocol = packet.get("protocol", "Other").upper()

        if protocol not in protocol_counts:
            protocol = "Other"

        protocol_counts[protocol] += 1

    statistics = {
        "total_packets": total_packets,
        "total_data": total_data,
        "protocol_counts": protocol_counts
    }

    return statistics


def calculate_ip_statistics(processed_data):
    ip_statistics = {}

    for packet in processed_data:
        source_ip = packet.get("source_ip")
        packet_size = packet.get("packet_size", 0) or 0

        if source_ip is None:
            continue

        if source_ip not in ip_statistics:
            ip_statistics[source_ip] = {
                "packet_count": 0,
                "total_bytes": 0
            }

        ip_statistics[source_ip]["packet_count"] += 1
        ip_statistics[source_ip]["total_bytes"] += packet_size

    return ip_statistics


def filter_packets(processed_data, selected_protocol):
    filtered_data = []

    for packet in processed_data:
        if packet.get("protocol", "").upper() == selected_protocol.upper():
            filtered_data.append(packet)

    return filtered_data


def search_packets(
    processed_data,
    ip=None,
    protocol=None,
    port=None,
    start_time=None,
    end_time=None,
    min_size=None,
    max_size=None
):
    results = []

    for packet in processed_data:

        # Filter by source or destination IP
        if ip and ip not in (
            packet.get("source_ip"),
            packet.get("destination_ip")
        ):
            continue

        # Filter by protocol
        if protocol and packet.get("protocol", "").upper() != protocol.upper():
            continue

        # Filter by source or destination port
        if port is not None and port not in (
            packet.get("source_port"),
            packet.get("destination_port")
        ):
            continue

        timestamp = packet.get("timestamp")
        packet_size = packet.get("packet_size", 0)

        # Filter by start time
        if start_time is not None and timestamp < start_time:
            continue

        # Filter by end time
        if end_time is not None and timestamp > end_time:
            continue

        # Filter by minimum packet size
        if min_size is not None and packet_size < min_size:
            continue

        # Filter by maximum packet size
        if max_size is not None and packet_size > max_size:
            continue

        results.append(packet)

    return results
