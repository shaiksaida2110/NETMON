from scapy.all import sniff, wrpcap



def capture_packets(interface, packet_count, output_file):
    try:
        print(f"Starting packet capture on {interface}...")

        packets = sniff(
            iface=interface,
            count=packet_count
        )

        wrpcap(output_file, packets)

        print(f"Capture completed: {len(packets)} packets saved.")
        return packets

    except PermissionError:
        print("Error: Administrator permissions are required.")

    except Exception as error:
        print(f"Capture error: {error}")

    return []
