
import os


def validate_packet_count(packet_count):
    try:
        count = int(packet_count)

        if count <= 0:
            return False

        return True

    except (ValueError, TypeError):
        return False


def validate_file_path(file_path):
    return (
        isinstance(file_path, str)
        and file_path.lower().endswith(".pcap")
        and os.path.isfile(file_path)
    )


def validate_interface(interface, available_interfaces):
    return interface in available_interfaces
