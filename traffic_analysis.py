from datetime import datetime
import json
import ipaddress
from urllib.request import urlopen
def analyse_traffic(processed_data):
    total_packets = len(processed_data)
    total_bytes = 0
    protocol_volume = {}
    ip_volume = {}

    for packet in processed_data:
        packet_size = packet.get("packet_size", 0) or 0
        protocol = packet.get("protocol", "Other")
        source_ip = packet.get("source_ip")

        total_bytes += packet_size

        # Count packets for each protocol
        protocol_volume[protocol] = protocol_volume.get(protocol, 0) + 1

        # Count traffic for each source IP
        if source_ip:
            ip_volume[source_ip] = ip_volume.get(source_ip, 0) + packet_size

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocol_volume": protocol_volume,
        "ip_volume": ip_volume
    }

def calculate_upload_download(processed_data, local_ip):
    upload_bytes = 0
    download_bytes = 0

    for packet in processed_data:
        packet_size = packet.get("packet_size", 0) or 0
        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")

        if source_ip == local_ip:
            upload_bytes += packet_size

        elif destination_ip == local_ip:
            download_bytes += packet_size

    return {
        "upload_bytes": upload_bytes,
        "download_bytes": download_bytes
    }

def calculate_protocol_bytes(processed_data):
    protocol_bytes = {}

    for packet in processed_data:
        protocol = packet.get("protocol") or "Other"
        packet_size = packet.get("packet_size", 0) or 0

        protocol_bytes[protocol] = (
            protocol_bytes.get(protocol, 0) + packet_size
        )

    return protocol_bytes

def calculate_destination_ip_volume(processed_data):
    destination_volume = {}

    for packet in processed_data:
        destination_ip = packet.get("destination_ip")
        packet_size = packet.get("packet_size", 0) or 0

        if destination_ip:
            destination_volume[destination_ip] = (
                destination_volume.get(destination_ip, 0) + packet_size
            )

    return destination_volume

def calculate_traffic_over_time(processed_data):
    traffic_over_time = {}

    for packet in processed_data:
        timestamp = packet.get("timestamp")
        packet_size = packet.get("packet_size", 0) or 0

        if timestamp is None:
            continue

        minute = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")

        traffic_over_time[minute] = (
            traffic_over_time.get(minute, 0) + packet_size
        )

    return traffic_over_time

def get_ip_geolocation(ip_address):
    try:
        ip = ipaddress.ip_address(ip_address)

        # Private IP addresses cannot be geolocated publicly
        if not ip.is_global:
            return {
                "ip": ip_address,
                "country": "Private/Unknown",
                "region": "Unknown",
                "city": "Unknown"
            }

        url = f"https://ipwho.is/{ip_address}"

        with urlopen(url, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))

        if data.get("success") is True:
            return {
                "ip": ip_address,
                "country": data.get("country"),
                "region": data.get("region"),
                "city": data.get("city")
            }

        return None

    except Exception as error:
        print(f"Geolocation error: {error}")
        return None

def analyse_ip_locations(processed_data):
    ip_locations = {}

    for packet in processed_data:
        source_ip = packet.get("source_ip")
        destination_ip = packet.get("destination_ip")

        for ip in [source_ip, destination_ip]:
            if ip and ip not in ip_locations:
                ip_locations[ip] = get_ip_geolocation(ip)

    return ip_locations
