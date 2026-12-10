
import os
from datetime import datetime
from getpass import getpass

from capture import capture_packets

from packet_processor import (
    process_packets,
    search_packets
)

from traffic_analysis import (
    analyse_traffic,
    calculate_upload_download,
    analyse_ip_locations
)

from authentication import login_user

from session_manager import (
    start_session,
    end_session,
    update_current_session,
    load_saved_sessions
)

from detection import (
    detect_repeated_activity,
    detect_sensitive_ports,
    detect_high_traffic
)

from permissions import check_permission
from storage import save_results
from activity_log import log_activity

from reporting import (
    export_csv,
    export_json,
    export_pdf
)


# --------------------------------------------------
# PERMISSION CHECK
# --------------------------------------------------

def require_permission(role, permission):

    if not check_permission(role, permission):
        print("Access denied. You do not have permission.")
        return False

    return True


# --------------------------------------------------
# ADMIN ACCESS CHECK
# --------------------------------------------------

def require_admin(role):

    if role != "admin":
        print("Access denied. Admin access required.")
        return False

    return True


# --------------------------------------------------
# DISPLAY SAVED SESSION DETAILS
# --------------------------------------------------

def display_session_details(session):

    print("\n===== SESSION DETAILS =====")

    print("Session ID:", session.get("session_id"))
    print("Username:", session.get("username"))
    print("Role:", session.get("role"))
    print("Login time:", session.get("login_time"))
    print("Logout time:", session.get("logout_time"))
    print("Status:", session.get("status"))
    print("PCAP file:", session.get("capture_file"))

    analysis = session.get("analysis_results", {})

    print("\n===== SAVED ANALYSIS RESULTS =====")

    if not analysis:
        print("No analysis results saved for this session.")
        return

    for section, results in analysis.items():

        print(f"\n{section.replace('_', ' ').title()}:")

        if isinstance(results, dict):

            for key, value in results.items():
                print(f"{key}: {value}")

        else:
            print(results)


# --------------------------------------------------
# MAIN CLI
# --------------------------------------------------

def run_cli():

    # USER LOGIN
    print("\n===== USER LOGIN =====")

    username = input("Username: ").strip()
    password = getpass("Password: ")

    role = login_user(username, password)

    if not role:

        print("Invalid username or password.")

        log_activity(
            "Failed login",
            "Invalid login attempt",
            username
        )

        return

    # START SESSION
    start_session(username, role)

    log_activity(
        "Login",
        "Successful login",
        username
    )

    print(f"\nWelcome, {username}!")
    print(f"Role: {role}")

    processed_data = []

    # MAIN MENU
    while True:

        print("\n===== NETWORK TRAFFIC MONITORING SYSTEM =====")
        print("1. Import PCAP file")
        print("2. Analyse network traffic")
        print("3. Detect suspicious activity")
        print("4. Save analysis results")
        print("5. Search packets")
        print("6. Live packet capture")
        print("7. Export reports")
        print("8. View saved sessions (Admin only)")
        print("9. Reopen previous session (Admin only)")
        print("10. Exit")

        choice = input("Enter your choice: ").strip()

        # ------------------------------------------
        # 1. IMPORT PCAP
        # ------------------------------------------

        if choice == "1":

            if not require_permission(role, "import"):
                continue

            file_path = input(
                "Enter PCAP file path: "
            ).strip()

            processed_data = process_packets(file_path)

            if processed_data:

                print(
                    f"Imported {len(processed_data)} packets."
                )

                update_current_session(
                    capture_file=file_path
                )

                log_activity(
                    "PCAP import",
                    file_path,
                    username
                )

            else:

                print("No packets were imported.")

        # ------------------------------------------
        # 2. TRAFFIC ANALYSIS AND GEOLOCATION
        # ------------------------------------------

        elif choice == "2":

            if not require_permission(role, "analyse"):
                continue

            if not processed_data:

                print("Please import a PCAP file first.")
                continue

            statistics = analyse_traffic(processed_data)

            print("\n===== TRAFFIC ANALYSIS =====")

            print(
                "Total packets:",
                statistics["total_packets"]
            )

            print(
                "Total data:",
                statistics["total_bytes"],
                "bytes"
            )

            print("\nProtocol volume:")

            for protocol, count in statistics["protocol_volume"].items():

                print(f"{protocol}: {count} packets")

            print("\nIP traffic volume:")

            for ip, volume in statistics["ip_volume"].items():

                print(f"{ip}: {volume} bytes")

            # UPLOAD AND DOWNLOAD
            local_ip = input(
                "\nEnter your local IP address: "
            ).strip()

            traffic = calculate_upload_download(
                processed_data,
                local_ip
            )

            print("\n===== UPLOAD AND DOWNLOAD =====")

            print(
                "Upload:",
                traffic["upload_bytes"],
                "bytes"
            )

            print(
                "Download:",
                traffic["download_bytes"],
                "bytes"
            )

            # IP GEOLOCATION
            print("\n===== IP GEOLOCATION =====")

            ip_locations = analyse_ip_locations(processed_data)

            for ip, location in ip_locations.items():

                print(f"\nIP Address: {ip}")

                if location:

                    print(
                        "Country:",
                        location.get("country")
                    )

                    print(
                        "Region:",
                        location.get("region")
                    )

                    print(
                        "City:",
                        location.get("city")
                    )

                else:

                    print("Location unavailable.")

            # SAVE ANALYSIS RESULTS IN CURRENT SESSION
            update_current_session(
                analysis_results={
                    "traffic_statistics": statistics,
                    "upload_download": traffic,
                    "ip_locations": ip_locations
                }
            )

            log_activity(
                "Traffic analysis",
                "Traffic statistics and IP locations reviewed",
                username
            )

        # ------------------------------------------
        # 3. SUSPICIOUS ACTIVITY DETECTION
        # ------------------------------------------

        elif choice == "3":

            if not require_permission(role, "detect"):
                continue

            if not processed_data:

                print("Please import a PCAP file first.")
                continue

            print(
                "\n===== SUSPICIOUS ACTIVITY DETECTION ====="
            )

            print("\nRepeated activity:")

            print(
                detect_repeated_activity(processed_data)
            )

            print("\nSensitive port activity:")

            print(
                detect_sensitive_ports(processed_data)
            )

            print("\nHigh traffic activity:")

            print(
                detect_high_traffic(processed_data)
            )

            log_activity(
                "Suspicious activity check",
                "Detection functions executed",
                username
            )

        # ------------------------------------------
        # 4. SAVE ANALYSIS RESULTS
        # ------------------------------------------

        elif choice == "4":

            if not require_permission(role, "export"):
                continue

            if not processed_data:

                print("Please import a PCAP file first.")
                continue

            statistics = analyse_traffic(processed_data)

            saved_file = save_results(statistics)

            print("Saved:", saved_file)

            log_activity(
                "Save results",
                str(saved_file),
                username
            )

        # ------------------------------------------
        # 5. SEARCH AND FILTER PACKETS
        # ------------------------------------------

        elif choice == "5":

            if not require_permission(role, "search"):
                continue

            if not processed_data:

                print("Please import a PCAP file first.")
                continue

            print(
                "\n===== SEARCH AND FILTER PACKETS ====="
            )

            ip = input(
                "Enter IP address (press Enter to skip): "
            ).strip()

            protocol = input(
                "Enter protocol (press Enter to skip): "
            ).strip()

            port_input = input(
                "Enter port number (press Enter to skip): "
            ).strip()

            min_size_input = input(
                "Minimum packet size in bytes (Enter to skip): "
            ).strip()

            max_size_input = input(
                "Maximum packet size in bytes (Enter to skip): "
            ).strip()

            start_input = input(
                "Start date/time YYYY-MM-DD HH:MM:SS (Enter to skip): "
            ).strip()

            end_input = input(
                "End date/time YYYY-MM-DD HH:MM:SS (Enter to skip): "
            ).strip()

            try:

                port = int(port_input) if port_input else None

                min_size = (
                    int(min_size_input)
                    if min_size_input else None
                )

                max_size = (
                    int(max_size_input)
                    if max_size_input else None
                )

                if port is not None and not 1 <= port <= 65535:

                    raise ValueError(
                        "Port must be between 1 and 65535."
                    )

                if min_size is not None and min_size < 0:

                    raise ValueError(
                        "Minimum size cannot be negative."
                    )

                if max_size is not None and max_size < 0:

                    raise ValueError(
                        "Maximum size cannot be negative."
                    )

                if (
                    min_size is not None
                    and max_size is not None
                    and min_size > max_size
                ):

                    raise ValueError(
                        "Minimum size cannot exceed maximum size."
                    )

                start_time = (
                    datetime.strptime(
                        start_input,
                        "%Y-%m-%d %H:%M:%S"
                    ).timestamp()
                    if start_input else None
                )

                end_time = (
                    datetime.strptime(
                        end_input,
                        "%Y-%m-%d %H:%M:%S"
                    ).timestamp()
                    if end_input else None
                )

                if (
                    start_time is not None
                    and end_time is not None
                    and start_time > end_time
                ):

                    raise ValueError(
                        "Start time cannot be later than end time."
                    )

            except ValueError as error:

                print("Invalid search input:", error)
                continue

            results = search_packets(
                processed_data,
                ip=ip or None,
                protocol=protocol or None,
                port=port,
                start_time=start_time,
                end_time=end_time,
                min_size=min_size,
                max_size=max_size
            )

            print(
                f"\nFound {len(results)} matching packets."
            )

            for packet in results:
                print(packet)

            log_activity(
                "Packet search",
                f"{len(results)} matching packets",
                username
            )

        # ------------------------------------------
        # 6. LIVE PACKET CAPTURE
        # ------------------------------------------

        elif choice == "6":

            if not require_permission(role, "capture"):
                continue

            print("\n===== LIVE PACKET CAPTURE =====")

            interface = input(
                "Enter network interface (default eth0): "
            ).strip()

            if not interface:
                interface = "eth0"

            try:

                packet_count = int(
                    input(
                        "Enter number of packets to capture: "
                    )
                )

                if packet_count <= 0:

                    print(
                        "Packet count must be greater than zero."
                    )

                    continue

            except ValueError:

                print("Please enter a valid packet count.")
                continue

            output_file = "packet-data/live_capture.pcap"

            captured_packets = capture_packets(
                interface,
                packet_count,
                output_file
            )

            if captured_packets:

                processed_data = process_packets(output_file)

                print(
                    f"Successfully loaded {len(processed_data)} "
                    "captured packets for analysis."
                )

                update_current_session(
                    capture_file=output_file
                )

                log_activity(
                    "Live packet capture",
                    f"{len(captured_packets)} packets captured",
                    username
                )

            else:

                print("Live packet capture failed.")

        # ------------------------------------------
        # 7. EXPORT REPORTS
        # ------------------------------------------

        elif choice == "7":

            if not require_permission(role, "export"):
                continue

            if not processed_data:

                print("Please import a PCAP file first.")
                continue

            print("\n===== EXPORT REPORTS =====")
            print("1. CSV")
            print("2. JSON")
            print("3. PDF")

            report_choice = input(
                "Choose report format: "
            ).strip()

            if report_choice == "1":

                success = export_csv(processed_data)

                file_path = "analysis-reports/packets.csv"

            elif report_choice == "2":

                statistics = analyse_traffic(processed_data)

                success = export_json(
                    statistics,
                    "analysis-reports/report.json"
                )

                file_path = "analysis-reports/report.json"

            elif report_choice == "3":

                statistics = analyse_traffic(processed_data)

                success = export_pdf(
                    statistics,
                    "analysis-reports/report.pdf"
                )

                file_path = "analysis-reports/report.pdf"

            else:

                print("Invalid report format.")
                continue

            if success:

                print(
                    "Report exported successfully:",
                    file_path
                )

                log_activity(
                    "Report export",
                    file_path,
                    username
                )

            else:

                print("Report export failed.")

        # ------------------------------------------
        # 8. VIEW SAVED SESSIONS - ADMIN ONLY
        # ------------------------------------------

        elif choice == "8":

            if not require_admin(role):
                continue

            sessions = load_saved_sessions()

            print("\n===== SAVED SESSIONS =====")

            if not sessions:

                print("No saved sessions found.")
                continue

            for index, session in enumerate(sessions, start=1):

                print(f"\nSession {index}")

                print(
                    "Session ID:",
                    session.get("session_id")
                )

                print(
                    "Username:",
                    session.get("username")
                )

                print(
                    "Role:",
                    session.get("role")
                )

                print(
                    "Login:",
                    session.get("login_time")
                )

                print(
                    "Logout:",
                    session.get("logout_time")
                )

                print(
                    "Status:",
                    session.get("status")
                )

                print(
                    "PCAP:",
                    session.get("capture_file")
                )

            log_activity(
                "View saved sessions",
                f"{len(sessions)} sessions reviewed",
                username
            )

        # ------------------------------------------
        # 9. REOPEN PREVIOUS SESSION - ADMIN ONLY
        # ------------------------------------------

        elif choice == "9":

            if not require_admin(role):
                continue

            sessions = load_saved_sessions()

            if not sessions:

                print("No saved sessions found.")
                continue

            print("\n===== REOPEN PREVIOUS SESSION =====")

            for index, session in enumerate(sessions, start=1):

                print(
                    f"{index}. "
                    f"{session.get('username')} | "
                    f"{session.get('login_time')} | "
                    f"{session.get('status')}"
                )

            try:

                selected = int(
                    input("\nEnter session number: ")
                )

                if not 1 <= selected <= len(sessions):

                    print("Invalid session selection.")
                    continue

            except ValueError:

                print("Please enter a valid number.")
                continue

            selected_session = sessions[selected - 1]

            display_session_details(selected_session)

            # HISTORICAL PCAP REVIEW
            capture_file = selected_session.get("capture_file")

            print("\n===== HISTORICAL PCAP REVIEW =====")

            if capture_file and os.path.isfile(capture_file):

                try:

                    historical_packets = process_packets(
                        capture_file
                    )

                    print("Capture file:", capture_file)

                    print(
                        "Historical packets:",
                        len(historical_packets)
                    )

                    if historical_packets:

                        print("\nFirst five historical packets:")

                        for packet in historical_packets[:5]:
                            print(packet)

                except Exception as error:

                    print(
                        "Unable to review historical capture:",
                        error
                    )

            else:

                print("Historical PCAP file is unavailable.")

            log_activity(
                "Historical session review",
                selected_session.get("session_id", ""),
                username
            )

        # ------------------------------------------
        # 10. EXIT
        # ------------------------------------------

        elif choice == "10":

            print(
                "\nExiting Network Traffic Monitoring System."
            )

            log_activity(
                "Logout",
                "User logged out",
                username
            )

            end_session()

            break

        # ------------------------------------------
        # INVALID OPTION
        # ------------------------------------------

        else:

            print(
                "Invalid choice. Please select 1-10."
            )
