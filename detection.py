def detect_repeated_activity(processed_data, threshold=10):
    ip_counts = {}
    suspicious_ips = []

    for packet in processed_data:
        source_ip = packet.get("source_ip")

        if source_ip:
            ip_counts[source_ip] = ip_counts.get(source_ip, 0) + 1

    for ip, count in ip_counts.items():
        if count > threshold:
            suspicious_ips.append({
                "source_ip": ip,
                "packet_count": count,
                "reason": "Unusually high packet activity"
            })

    return suspicious_ips

def detect_sensitive_ports(processed_data):
    sensitive_ports = {
        445: "SMB",
        3389: "RDP",
        23: "Telnet",
        21: "FTP"
    }

    alerts = []

    for packet in processed_data:
        destination_port = packet.get("destination_port")

        if destination_port in sensitive_ports:
            alerts.append({
                "source_ip": packet.get("source_ip"),
                "destination_ip": packet.get("destination_ip"),
                "destination_port": destination_port,
                "service": sensitive_ports[destination_port],
                "reason": "Connection to sensitive service port"
            })

    return alerts

def detect_high_traffic(processed_data, threshold=1000000):
    ip_traffic = {}
    alerts = []

    for packet in processed_data:
        source_ip = packet.get("source_ip")
        packet_size = packet.get("packet_size", 0) or 0

        if source_ip:
            ip_traffic[source_ip] = (
                ip_traffic.get(source_ip, 0) + packet_size
            )

    for ip, total_bytes in ip_traffic.items():
        if total_bytes > threshold:
            alerts.append({
                "source_ip": ip,
                "total_bytes": total_bytes,
                "reason": "Unusually high data transfer"
            })

    return alerts

def detect_high_traffic(processed_data, threshold=500):
    ip_traffic = {}

    for packet in processed_data:
        source_ip = packet.get("source_ip")
        packet_size = packet.get("packet_size", 0) or 0

        if source_ip:
            ip_traffic[source_ip] = (
                ip_traffic.get(source_ip, 0) + packet_size
            )

    alerts = []

    for ip, total_bytes in ip_traffic.items():
        if total_bytes > threshold:
            alerts.append({
                "source_ip": ip,
                "total_bytes": total_bytes,
                "reason": "Unusually high traffic volume"
            })

    return alerts