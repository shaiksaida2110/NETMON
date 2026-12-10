
import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime

from authentication import login_user
from permissions import check_permission
from session_manager import (
    start_session,
    end_session,
    update_current_session,
    load_saved_sessions
)
from packet_processor import process_packets, search_packets
from traffic_analysis import (
    analyse_traffic,
    calculate_upload_download,
    analyse_ip_locations
)
from detection import (
    detect_repeated_activity,
    detect_sensitive_ports,
    detect_high_traffic
)
from capture import capture_packets
from storage import save_results
from reporting import export_csv, export_json, export_pdf
from activity_log import log_activity


# ==========================================================
# APPLICATION CONFIGURATION
# ==========================================================

BG = "#101820"
PANEL = "#1B2838"
INPUT = "#263747"
BLUE = "#1683D8"
BLUE_HOVER = "#126DB5"
WHITE = "#FFFFFF"
MUTED = "#AAB7C4"
GREEN = "#28B779"
RED = "#E05260"
ORANGE = "#E6A23C"

APP_TITLE = "Network Traffic Monitoring System"


class NetworkMonitorGUI:

    def __init__(self, root):

        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1250x780")
        self.root.minsize(1050, 650)
        self.root.configure(bg=BG)

        self.username = ""
        self.role = ""
        self.processed_data = []
        self.current_file = None
        self.analysis_results = {}
        self.dashboard_cards = {}
        self.active_page = None

        self.setup_styles()
        self.create_login_screen()

        self.root.protocol("WM_DELETE_WINDOW", self.close_application)

    # ======================================================
    # STYLES
    # ======================================================

    def setup_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background=PANEL,
            foreground=WHITE,
            fieldbackground=PANEL,
            rowheight=28,
            font=("Arial", 9)
        )

        style.configure(
            "Treeview.Heading",
            background=INPUT,
            foreground=WHITE,
            font=("Arial", 9, "bold")
        )

        style.map(
            "Treeview",
            background=[("selected", BLUE)],
            foreground=[("selected", WHITE)]
        )

        style.configure(
            "TCombobox",
            fieldbackground=INPUT,
            background=INPUT,
            foreground=WHITE
        )

    # ======================================================
    # GENERAL UI HELPERS
    # ======================================================

    def clear_window(self):

        for widget in self.root.winfo_children():
            widget.destroy()

    def make_button(self, parent, text, command,
                    color=BLUE, width=None):

        button = tk.Button(
            parent,
            text=text,
            command=command,
            bg=color,
            fg=WHITE,
            activebackground=BLUE_HOVER,
            activeforeground=WHITE,
            font=("Arial", 10, "bold"),
            relief="flat",
            cursor="hand2",
            padx=14,
            pady=9
        )

        if width:
            button.config(width=width)

        return button

    def make_label(self, parent, text, size=10,
                   color=WHITE, bold=False):

        return tk.Label(
            parent,
            text=text,
            font=(
                "Arial",
                size,
                "bold" if bold else "normal"
            ),
            fg=color,
            bg=parent.cget("bg")
        )

    def make_entry(self, parent, variable=None, width=25):

        return tk.Entry(
            parent,
            textvariable=variable,
            width=width,
            font=("Arial", 10),
            bg=INPUT,
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat"
        )

    def make_tree(self, parent, columns, headings):

        container = tk.Frame(parent, bg=BG)
        container.pack(fill="both", expand=True, padx=12, pady=10)

        tree = ttk.Treeview(
            container,
            columns=columns,
            show="headings"
        )

        for column, heading in zip(columns, headings):
            tree.heading(column, text=heading)
            tree.column(column, width=135, anchor="center")

        scrollbar = ttk.Scrollbar(
            container,
            orient="vertical",
            command=tree.yview
        )

        tree.configure(yscrollcommand=scrollbar.set)

        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        return tree

    def show_message(self, title, message):
        messagebox.showinfo(title, message)

    def has_permission(self, permission):

        if not check_permission(self.role, permission):

            messagebox.showerror(
                "Access denied",
                "You do not have permission to access this feature."
            )

            return False

        return True

    def require_packets(self):

        if not self.processed_data:

            messagebox.showwarning(
                "No packet data",
                "Please import a PCAP file or capture packets first."
            )

            return False

        return True

    # ======================================================
    # LOGIN SCREEN
    # ======================================================

    def create_login_screen(self):

        self.clear_window()

        frame = tk.Frame(
            self.root,
            bg=PANEL,
            padx=50,
            pady=40
        )

        frame.place(
            relx=0.5,
            rely=0.5,
            anchor="center"
        )

        tk.Label(
            frame,
            text="NETWORK MONITOR",
            font=("Arial", 25, "bold"),
            fg=WHITE,
            bg=PANEL
        ).pack(pady=(0, 8))

        tk.Label(
            frame,
            text="Network Traffic Monitoring and Analysis System",
            font=("Arial", 10),
            fg=MUTED,
            bg=PANEL
        ).pack(pady=(0, 30))

        self.login_username = tk.StringVar()
        self.login_password = tk.StringVar()

        tk.Label(
            frame,
            text="Username",
            fg=WHITE,
            bg=PANEL,
            font=("Arial", 10, "bold")
        ).pack(anchor="w")

        username_entry = self.make_entry(
            frame,
            self.login_username,
            35
        )

        username_entry.pack(pady=(7, 20), ipady=9)

        tk.Label(
            frame,
            text="Password",
            fg=WHITE,
            bg=PANEL,
            font=("Arial", 10, "bold")
        ).pack(anchor="w")

        password_entry = tk.Entry(
            frame,
            textvariable=self.login_password,
            show="*",
            width=35,
            font=("Arial", 10),
            bg=INPUT,
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat"
        )

        password_entry.pack(pady=(7, 25), ipady=9)

        self.make_button(
            frame,
            "LOGIN",
            self.login,
            width=30
        ).pack(fill="x")

        self.root.bind(
            "<Return>",
            lambda event: self.login()
        )

        username_entry.focus_set()

    def login(self):

        username = self.login_username.get().strip()
        password = self.login_password.get()

        if not username or not password:

            messagebox.showwarning(
                "Missing information",
                "Enter your username and password."
            )

            return

        role = login_user(username, password)

        if not role:

            log_activity(
                "Failed login",
                "Invalid login attempt",
                username
            )

            messagebox.showerror(
                "Login failed",
                "Invalid credentials or account locked."
            )

            self.login_password.set("")
            return

        self.username = username
        self.role = role

        start_session(username, role)

        log_activity(
            "Login",
            "Successful GUI login",
            username
        )

        self.create_main_layout()

    # ======================================================
    # MAIN APPLICATION LAYOUT
    # ======================================================

    def create_main_layout(self):

        self.clear_window()
        self.root.unbind("<Return>")

        self.main_container = tk.Frame(
            self.root,
            bg=BG
        )

        self.main_container.pack(fill="both", expand=True)

        self.sidebar = tk.Frame(
            self.main_container,
            bg=PANEL,
            width=225
        )

        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.content = tk.Frame(
            self.main_container,
            bg=BG
        )

        self.content.pack(
            side="right",
            fill="both",
            expand=True
        )

        self.create_sidebar()
        self.create_header()
        self.show_dashboard()

    def create_sidebar(self):

        tk.Label(
            self.sidebar,
            text="NETWORK\nMONITOR",
            font=("Arial", 19, "bold"),
            fg=WHITE,
            bg=PANEL,
            justify="left"
        ).pack(anchor="w", padx=22, pady=(25, 30))

        menu_items = [
            ("Dashboard", self.show_dashboard),
            ("Import PCAP", self.import_pcap),
            ("Live Capture", self.live_capture),
            ("Traffic Analysis", self.show_analysis),
            ("Packet Search", self.show_search),
            ("Security Monitoring", self.show_detection),
            ("Reports", self.show_reports)
        ]

        for text, command in menu_items:

            button = tk.Button(
                self.sidebar,
                text="  " + text,
                command=command,
                anchor="w",
                bg=PANEL,
                fg=WHITE,
                activebackground=BLUE,
                activeforeground=WHITE,
                font=("Arial", 10),
                relief="flat",
                padx=15,
                pady=12,
                cursor="hand2"
            )

            button.pack(fill="x", padx=8, pady=2)

        if self.role == "admin":

            tk.Label(
                self.sidebar,
                text="ADMINISTRATION",
                fg=MUTED,
                bg=PANEL,
                font=("Arial", 8, "bold")
            ).pack(anchor="w", padx=20, pady=(25, 8))

            admin_items = [
                ("Session History", self.show_sessions),
                ("Activity Logs", self.show_activity_logs)
            ]

            for text, command in admin_items:

                tk.Button(
                    self.sidebar,
                    text="  " + text,
                    command=command,
                    anchor="w",
                    bg=PANEL,
                    fg=WHITE,
                    activebackground=BLUE,
                    activeforeground=WHITE,
                    font=("Arial", 10),
                    relief="flat",
                    padx=15,
                    pady=12,
                    cursor="hand2"
                ).pack(fill="x", padx=8, pady=2)

        tk.Frame(
            self.sidebar,
            bg=PANEL
        ).pack(fill="both", expand=True)

        self.make_button(
            self.sidebar,
            "LOG OUT",
            self.logout,
            RED
        ).pack(fill="x", padx=15, pady=20)

    def create_header(self):

        header = tk.Frame(
            self.content,
            bg=PANEL,
            height=70
        )

        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="NETWORK TRAFFIC MONITORING SYSTEM",
            font=("Arial", 14, "bold"),
            fg=WHITE,
            bg=PANEL
        ).pack(side="left", padx=22)

        tk.Label(
            header,
            text=f"{self.username}  |  {self.role.upper()}",
            font=("Arial", 10),
            fg="#45B6FE",
            bg=PANEL
        ).pack(side="right", padx=22)

        self.page_area = tk.Frame(
            self.content,
            bg=BG
        )

        self.page_area.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=20
        )

    def clear_page(self, title):

        for widget in self.page_area.winfo_children():
            widget.destroy()

        self.active_page = title

        tk.Label(
            self.page_area,
            text=title,
            font=("Arial", 21, "bold"),
            fg=WHITE,
            bg=BG
        ).pack(anchor="w", pady=(0, 18))

    # ======================================================
    # DASHBOARD
    # ======================================================

    def show_dashboard(self):

        self.clear_page("Dashboard")

        cards_frame = tk.Frame(
            self.page_area,
            bg=BG
        )

        cards_frame.pack(fill="x", pady=10)

        cards = [
            ("TOTAL PACKETS", "0"),
            ("TOTAL DATA", "0 Bytes"),
            ("PROTOCOLS", "0"),
            ("CAPTURE STATUS", "No file loaded")
        ]

        self.dashboard_cards = {}

        for title, value in cards:

            card = tk.Frame(
                cards_frame,
                bg=PANEL,
                padx=15,
                pady=18
            )

            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=6
            )

            tk.Label(
                card,
                text=title,
                font=("Arial", 9, "bold"),
                fg=MUTED,
                bg=PANEL
            ).pack(anchor="w")

            value_label = tk.Label(
                card,
                text=value,
                font=("Arial", 19, "bold"),
                fg=WHITE,
                bg=PANEL
            )

            value_label.pack(anchor="w", pady=(12, 0))

            self.dashboard_cards[title] = value_label

        quick = tk.LabelFrame(
            self.page_area,
            text="Quick Actions",
            bg=BG,
            fg=WHITE,
            font=("Arial", 11, "bold"),
            padx=15,
            pady=15
        )

        quick.pack(fill="x", pady=25)

        actions = [
            ("Import PCAP", self.import_pcap),
            ("Analyse Traffic", self.show_analysis),
            ("Search Packets", self.show_search),
            ("Generate Reports", self.show_reports)
        ]

        for text, command in actions:

            self.make_button(
                quick,
                text,
                command
            ).pack(side="left", padx=7, pady=8)

        info = tk.Frame(
            self.page_area,
            bg=PANEL,
            padx=20,
            pady=20
        )

        info.pack(fill="both", expand=True, pady=10)

        tk.Label(
            info,
            text="Current Capture",
            font=("Arial", 13, "bold"),
            fg=WHITE,
            bg=PANEL
        ).pack(anchor="w")

        self.capture_info = tk.Label(
            info,
            text="No PCAP file has been loaded.",
            font=("Arial", 10),
            fg=MUTED,
            bg=PANEL
        )

        self.capture_info.pack(anchor="w", pady=15)

        self.refresh_dashboard()

    def refresh_dashboard(self):
        if not self.processed_data:
            return

        try:
            statistics = analyse_traffic(self.processed_data)

            # Check that dashboard widgets still exist
            for card in self.dashboard_cards.values():
                if not card.winfo_exists():
                    return

            if not self.capture_info.winfo_exists():
                return

            self.dashboard_cards["TOTAL PACKETS"].config(
                text=str(statistics["total_packets"])
            )

            self.dashboard_cards["TOTAL DATA"].config(
                text=f'{statistics["total_bytes"]:,} Bytes'
            )

            self.dashboard_cards["PROTOCOLS"].config(
                text=str(len(statistics["protocol_volume"]))
            )

            self.dashboard_cards["CAPTURE STATUS"].config(
                text="Loaded"
            )

            self.capture_info.config(
                text=(
                    f"File: {self.current_file or 'Current capture'}\n"
                    f"Packets loaded: {len(self.processed_data)}"
                )
            )

        except tk.TclError:
            return

    # ======================================================
    # IMPORT PCAP
    # ======================================================

    def import_pcap(self):

        if not self.has_permission("import"):
            return

        file_path = filedialog.askopenfilename(
            title="Select PCAP file",
            filetypes=[
                ("PCAP files", "*.pcap"),
                ("All files", "*.*")
            ]
        )

        if not file_path:
            return

        data = process_packets(file_path)

        if not data:

            messagebox.showerror(
                "Import failed",
                "No packets could be loaded from this file."
            )

            return

        self.processed_data = data
        self.current_file = file_path
        self.analysis_results = {}

        update_current_session(capture_file=file_path)

        log_activity(
            "PCAP import",
            file_path,
            self.username
        )

        self.refresh_dashboard()

        messagebox.showinfo(
            "Import successful",
            f"Successfully imported {len(data)} packets."
        )

    # ======================================================
    # LIVE CAPTURE
    # ======================================================

    def live_capture(self):

        if not self.has_permission("capture"):
            return

        self.clear_page("Live Packet Capture")

        frame = tk.Frame(
            self.page_area,
            bg=PANEL,
            padx=25,
            pady=25
        )

        frame.pack(anchor="nw", fill="x")

        interface_var = tk.StringVar(value="eth0")
        count_var = tk.StringVar(value="20")

        tk.Label(
            frame,
            text="Network interface",
            bg=PANEL,
            fg=WHITE
        ).pack(anchor="w")

        self.make_entry(
            frame,
            interface_var
        ).pack(anchor="w", pady=8)

        tk.Label(
            frame,
            text="Number of packets",
            bg=PANEL,
            fg=WHITE
        ).pack(anchor="w", pady=(12, 0))

        self.make_entry(
            frame,
            count_var
        ).pack(anchor="w", pady=8)

        self.capture_status = tk.Label(
            frame,
            text="Ready to capture.",
            bg=PANEL,
            fg=MUTED
        )

        self.capture_status.pack(anchor="w", pady=15)

        def start_capture():

            interface = interface_var.get().strip()

            try:
                count = int(count_var.get())

                if count <= 0:
                    raise ValueError

            except ValueError:

                messagebox.showerror(
                    "Invalid packet count",
                    "Enter a positive whole number."
                )

                return

            output_file = filedialog.asksaveasfilename(
                title="Save captured packets",
                initialdir="packet-data",
                initialfile="gui_capture.pcap",
                defaultextension=".pcap",
                filetypes=[("PCAP files", "*.pcap")]
            )

            if not output_file:
                return

            self.capture_status.config(
                text="Capturing packets. Please wait...",
                fg=ORANGE
            )

            def worker():

                packets = capture_packets(
                    interface,
                    count,
                    output_file
                )

                def finish():

                    if not packets:
                        self.capture_status.config(
                            text="Capture failed or returned no packets.",
                            fg=RED
                        )

                        return

                    data = process_packets(output_file)

                    if not data:
                        self.capture_status.config(
                            text="Capture saved, but packet processing failed.",
                            fg=RED
                        )
                        return

                    self.processed_data = data
                    self.current_file = output_file

                    update_current_session(
                        capture_file=output_file
                    )

                    log_activity(
                        "Live packet capture",
                        output_file,
                        self.username
                    )

                    self.capture_status.config(
                        text=f"Captured {len(data)} packets successfully.",
                        fg=GREEN
                    )

                    self.refresh_dashboard()

                    messagebox.showinfo(
                        "Capture completed",
                        f"{len(data)} packets captured and processed."
                    )

                self.root.after(0, finish)

            threading.Thread(
                target=worker,
                daemon=True
            ).start()

        self.make_button(
            frame,
            "START CAPTURE",
            start_capture
        ).pack(anchor="w", pady=10)

        tk.Label(
            self.page_area,
            text="Note: Live packet capture may require administrator/root privileges.",
            fg=ORANGE,
            bg=BG
        ).pack(anchor="w", pady=15)

    # ======================================================
    # TRAFFIC ANALYSIS
    # ======================================================

    def show_analysis(self):

        if not self.has_permission("analyse"):
            return

        if not self.require_packets():
            return

        self.clear_page("Traffic Analysis")

        statistics = analyse_traffic(self.processed_data)

        self.analysis_results = {
            "traffic_statistics": statistics
        }

        summary = tk.Frame(
            self.page_area,
            bg=PANEL,
            padx=20,
            pady=15
        )

        summary.pack(fill="x")

        tk.Label(
            summary,
            text=f'Total packets: {statistics["total_packets"]}',
            bg=PANEL,
            fg=WHITE,
            font=("Arial", 13, "bold")
        ).pack(anchor="w", pady=5)

        tk.Label(
            summary,
            text=f'Total data: {statistics["total_bytes"]:,} bytes',
            bg=PANEL,
            fg=WHITE,
            font=("Arial", 13, "bold")
        ).pack(anchor="w", pady=5)

        tk.Label(
            self.page_area,
            text="Protocol Volume",
            bg=BG,
            fg=WHITE,
            font=("Arial", 12, "bold")
        ).pack(anchor="w", pady=(20, 5))

        protocol_tree = self.make_tree(
            self.page_area,
            ("protocol", "count"),
            ("Protocol", "Packet Count")
        )

        for protocol, count in statistics["protocol_volume"].items():
            protocol_tree.insert(
                "",
                "end",
                values=(protocol, count)
            )

        tk.Label(
            self.page_area,
            text="IP Traffic Volume",
            bg=BG,
            fg=WHITE,
            font=("Arial", 12, "bold")
        ).pack(anchor="w", pady=(15, 5))

        ip_tree = self.make_tree(
            self.page_area,
            ("ip", "volume"),
            ("IP Address", "Traffic Volume (Bytes)")
        )

        for ip, volume in statistics["ip_volume"].items():
            ip_tree.insert(
                "",
                "end",
                values=(ip, volume)
            )

        bottom = tk.Frame(
            self.page_area,
            bg=BG
        )

        bottom.pack(fill="x", pady=10)

        local_ip_var = tk.StringVar()

        tk.Label(
            bottom,
            text="Local IP address:",
            bg=BG,
            fg=WHITE
        ).pack(side="left")

        self.make_entry(
            bottom,
            local_ip_var,
            20
        ).pack(side="left", padx=8)

        def calculate_traffic():

            local_ip = local_ip_var.get().strip()

            if not local_ip:
                messagebox.showwarning(
                    "Missing IP",
                    "Enter your local IP address."
                )
                return

            traffic = calculate_upload_download(
                self.processed_data,
                local_ip
            )

            self.analysis_results["upload_download"] = traffic

            update_current_session(
                analysis_results=self.analysis_results
            )

            messagebox.showinfo(
                "Upload and Download",
                f'Upload: {traffic["upload_bytes"]} bytes\n'
                f'Download: {traffic["download_bytes"]} bytes'
            )

            log_activity(
                "Traffic analysis",
                "Upload/download statistics calculated",
                self.username
            )

        self.make_button(
            bottom,
            "CALCULATE",
            calculate_traffic
        ).pack(side="left")

        def run_geolocation():

            self.page_area.update_idletasks()

            locations = analyse_ip_locations(
                self.processed_data
            )

            self.analysis_results["ip_locations"] = locations

            update_current_session(
                analysis_results=self.analysis_results
            )

            self.show_locations(locations)

            log_activity(
                "IP geolocation",
                "IP locations reviewed",
                self.username
            )

        self.make_button(
            bottom,
            "LOOK UP IP LOCATIONS",
            run_geolocation
            ).pack(side="left", padx=10)
        update_current_session(
            analysis_results=self.analysis_results
        )

    def show_locations(self, locations):

        window = tk.Toplevel(self.root)
        window.title("IP Geolocation")
        window.geometry("750x400")
        window.configure(bg=BG)

        tk.Label(
            window,
            text="IP Geolocation Results",
            font=("Arial", 16, "bold"),
            fg=WHITE,
            bg=BG
        ).pack(pady=15)

        tree = self.make_tree(
            window,
            ("ip", "country", "region", "city"),
            ("IP Address", "Country", "Region", "City")
        )

        for ip, location in locations.items():

            if location:

                tree.insert(
                    "",
                    "end",
                    values=(
                        ip,
                        location.get("country"),
                        location.get("region"),
                        location.get("city")
                    )
                )

            else:

                tree.insert(
                    "",
                    "end",
                    values=(ip, "Unavailable", "", "")
                )

    # ======================================================
    # PACKET SEARCH
    # ======================================================

    def show_search(self):

        if not self.has_permission("search"):
            return

        if not self.require_packets():
            return

        self.clear_page("Packet Search and Filtering")

        form = tk.Frame(
            self.page_area,
            bg=PANEL,
            padx=18,
            pady=15
        )

        form.pack(fill="x")

        variables = {
            "ip": tk.StringVar(),
            "protocol": tk.StringVar(),
            "port": tk.StringVar(),
            "min_size": tk.StringVar(),
            "max_size": tk.StringVar(),
            "start": tk.StringVar(),
            "end": tk.StringVar()
        }

        fields = [
            ("IP address", "ip"),
            ("Protocol", "protocol"),
            ("Port", "port"),
            ("Minimum packet size", "min_size"),
            ("Maximum packet size", "max_size"),
            ("Start date/time", "start"),
            ("End date/time", "end")
        ]

        for index, (label, key) in enumerate(fields):

            row = index // 2
            column = (index % 2) * 2

            tk.Label(
                form,
                text=label,
                fg=WHITE,
                bg=PANEL
            ).grid(
                row=row,
                column=column,
                sticky="w",
                padx=8,
                pady=8
            )

            entry = self.make_entry(
                form,
                variables[key],
                24
            )

            entry.grid(
                row=row,
                column=column + 1,
                padx=8,
                pady=8
            )

        tree = self.make_tree(
            self.page_area,
            (
                "timestamp",
                "size",
                "source",
                "destination",
                "protocol",
                "source_port",
                "destination_port"
            ),
            (
                "Timestamp",
                "Size",
                "Source IP",
                "Destination IP",
                "Protocol",
                "Source Port",
                "Destination Port"
            )
        )

        def run_search():

            try:

                port = (
                    int(variables["port"].get())
                    if variables["port"].get().strip()
                    else None
                )

                min_size = (
                    int(variables["min_size"].get())
                    if variables["min_size"].get().strip()
                    else None
                )

                max_size = (
                    int(variables["max_size"].get())
                    if variables["max_size"].get().strip()
                    else None
                )

                start_time = (
                    datetime.strptime(
                        variables["start"].get().strip(),
                        "%Y-%m-%d %H:%M:%S"
                    ).timestamp()
                    if variables["start"].get().strip()
                    else None
                )

                end_time = (
                    datetime.strptime(
                        variables["end"].get().strip(),
                        "%Y-%m-%d %H:%M:%S"
                    ).timestamp()
                    if variables["end"].get().strip()
                    else None
                )

                if min_size is not None and min_size < 0:
                    raise ValueError("Minimum size cannot be negative.")

                if max_size is not None and max_size < 0:
                    raise ValueError("Maximum size cannot be negative.")

                if port is not None and not 1 <= port <= 65535:
                    raise ValueError("Port must be between 0 and 65535.")

                if (
                    min_size is not None
                    and max_size is not None
                    and min_size > max_size
                ):
                    raise ValueError(
                        "Minimum size cannot exceed maximum size."
                    )

                if (
                    start_time is not None
                    and end_time is not None
                    and start_time > end_time
                ):
                    raise ValueError(
                        "Start time cannot be after end time."
                    )

            except ValueError as error:

                messagebox.showerror(
                    "Invalid search input",
                    str(error) or "Check your date, port and size values."
                )

                return

            results = search_packets(
                self.processed_data,
                ip=variables["ip"].get().strip() or None,
                protocol=variables["protocol"].get().strip() or None,
                port=port,
                start_time=start_time,
                end_time=end_time,
                min_size=min_size,
                max_size=max_size
            )

            for item in tree.get_children():
                tree.delete(item)

            for packet in results:

                timestamp = datetime.fromtimestamp(
                    packet["timestamp"]
                ).strftime("%Y-%m-%d %H:%M:%S")

                tree.insert(
                    "",
                    "end",
                    values=(
                        timestamp,
                        packet.get("packet_size"),
                        packet.get("source_ip"),
                        packet.get("destination_ip"),
                        packet.get("protocol"),
                        packet.get("source_port"),
                        packet.get("destination_port")
                    )
                )

            log_activity(
                "Packet search",
                f"{len(results)} matching packets",
                self.username
            )

            messagebox.showinfo(
                "Search completed",
                f"Found {len(results)} matching packets."
            )

        self.make_button(
            form,
            "SEARCH PACKETS",
            run_search
        ).grid(
            row=4,
            column=0,
            columnspan=4,
            pady=12
        )

    # ======================================================
    # SUSPICIOUS ACTIVITY DETECTION
    # ======================================================

    def show_detection(self):

        if not self.has_permission("detect"):
            return

        if not self.require_packets():
            return

        self.clear_page("Security Monitoring")

        results = {
            "Repeated activity": detect_repeated_activity(
                self.processed_data
            ),
            "Sensitive port activity": detect_sensitive_ports(
                self.processed_data
            ),
            "High traffic activity": detect_high_traffic(
                self.processed_data
            )
        }

        for section, alerts in results.items():

            frame = tk.LabelFrame(
                self.page_area,
                text=section,
                bg=BG,
                fg=WHITE,
                font=("Arial", 11, "bold"),
                padx=10,
                pady=10
            )

            frame.pack(fill="x", pady=8)

            if not alerts:

                tk.Label(
                    frame,
                    text="No findings.",
                    bg=BG,
                    fg=GREEN
                ).pack(anchor="w")

            else:

                for alert in alerts:

                    tk.Label(
                        frame,
                        text=str(alert),
                        bg=BG,
                        fg=ORANGE,
                        wraplength=850,
                        justify="left"
                    ).pack(anchor="w", pady=3)

        log_activity(
            "Suspicious activity check",
            "Detection functions executed",
            self.username
        )

    # ======================================================
    # SAVE ANALYSIS
    # ======================================================

    def save_analysis(self):

        if not self.has_permission("export"):
            return

        if not self.require_packets():
            return

        statistics = analyse_traffic(
            self.processed_data
        )

        result = save_results(statistics)

        if result:

            log_activity(
                "Save results",
                "Analysis results saved",
                self.username
            )

            messagebox.showinfo(
                "Saved",
                "Analysis results saved successfully."
            )

        else:

            messagebox.showerror(
                "Save failed",
                "Unable to save analysis results."
            )

    # ======================================================
    # REPORT GENERATION
    # ======================================================

    def show_reports(self):

        if not self.has_permission("export"):
            return

        if not self.require_packets():
            return

        self.clear_page("Report Generation")

        frame = tk.Frame(
            self.page_area,
            bg=PANEL,
            padx=25,
            pady=25
        )

        frame.pack(fill="x", anchor="nw")

        tk.Label(
            frame,
            text="Export network traffic reports",
            font=("Arial", 13, "bold"),
            fg=WHITE,
            bg=PANEL
        ).pack(anchor="w", pady=(0, 15))

        report_options = [
            ("Export CSV", self.export_csv_report),
            ("Export JSON", self.export_json_report),
            ("Export PDF", self.export_pdf_report),
            ("Save Analysis Results", self.save_analysis)
        ]

        for text, command in report_options:

            self.make_button(
                frame,
                text,
                command
            ).pack(anchor="w", fill="x", pady=7)

    def export_csv_report(self):

        if not self.require_packets():
            return

        path = filedialog.asksaveasfilename(
            initialdir="analysis-reports",
            initialfile="packets.csv",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )

        if not path:
            return

        result = export_csv(
            self.processed_data,
            path
        )

        self.report_result(result, path, "CSV")

    def export_json_report(self):

        if not self.require_packets():
            return

        path = filedialog.asksaveasfilename(
            initialdir="analysis-reports",
            initialfile="report.json",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")]
        )

        if not path:
            return

        data = {
            "traffic_statistics": analyse_traffic(
                self.processed_data
            ),
            "packets": self.processed_data
        }

        result = export_json(data, path)

        self.report_result(result, path, "JSON")

    def export_pdf_report(self):

        if not self.require_packets():
            return

        path = filedialog.asksaveasfilename(
            initialdir="analysis-reports",
            initialfile="report.pdf",
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")]
        )

        if not path:
            return

        data = analyse_traffic(
            self.processed_data
        )

        result = export_pdf(data, path)

        self.report_result(result, path, "PDF")

    def report_result(self, result, path, file_type):

        if result:

            log_activity(
                "Report export",
                f"{file_type}: {path}",
                self.username
            )

            messagebox.showinfo(
                "Export successful",
                f"{file_type} report saved:\n{path}"
            )

        else:

            messagebox.showerror(
                "Export failed",
                f"Unable to export {file_type} report."
            )

    # ======================================================
    # ADMIN: SESSION HISTORY
    # ======================================================

    def show_sessions(self):

        if self.role != "admin":
            messagebox.showerror(
                "Access denied",
                "Admin access required."
            )
            return

        self.clear_page("Session History")

        sessions = load_saved_sessions()

        tree = self.make_tree(
            self.page_area,
            (
                "username",
                "role",
                "login",
                "logout",
                "status",
                "capture"
            ),
            (
                "Username",
                "Role",
                "Login",
                "Logout",
                "Status",
                "PCAP File"
            )
        )

        for session in sessions:

            tree.insert(
                "",
                "end",
                values=(
                    session.get("username"),
                    session.get("role"),
                    session.get("login_time"),
                    session.get("logout_time"),
                    session.get("status"),
                    session.get("capture_file")
                )
            )

        log_activity(
            "View saved sessions",
            f"{len(sessions)} sessions reviewed",
            self.username
        )

    # ======================================================
    # ADMIN: ACTIVITY LOGS
    # ======================================================

    def show_activity_logs(self):

        if self.role != "admin":
            messagebox.showerror(
                "Access denied",
                "Admin access required."
            )
            return

        self.clear_page("Activity Logs")

        import csv

        log_file = "analysis-reports/activity_log.csv"

        tree = self.make_tree(
            self.page_area,
            ("timestamp", "username", "action", "details"),
            ("Timestamp", "Username", "Action", "Details")
        )

        if not os.path.isfile(log_file):

            messagebox.showinfo(
                "No logs",
                "No activity log file was found."
            )

            return

        try:

            with open(log_file, "r", newline="") as file:

                reader = csv.DictReader(file)

                for row in reader:

                    tree.insert(
                        "",
                        "end",
                        values=(
                            row.get("Timestamp"),
                            row.get("Username"),
                            row.get("Action"),
                            row.get("Details")
                        )
                    )

        except Exception as error:

            messagebox.showerror(
                "Log error",
                str(error)
            )

    # ======================================================
    # LOGOUT AND APPLICATION CLOSURE
    # ======================================================

    def logout(self):

        if not messagebox.askyesno(
            "Logout",
            "Are you sure you want to log out?"
        ):
            return

        self.finish_session()

        self.username = ""
        self.role = ""
        self.processed_data = []
        self.current_file = None
        self.analysis_results = {}

        self.create_login_screen()

    def finish_session(self):

        end_session()

        log_activity(
            "Logout",
            "User logged out of GUI",
            self.username
        )

    def close_application(self):

        if messagebox.askyesno(
            "Exit",
            "Close the Network Traffic Monitoring System?"
        ):

            self.finish_session()
            self.root.destroy()


# ==========================================================
# START APPLICATION
# ==========================================================

if __name__ == "__main__":

    root = tk.Tk()

    app = NetworkMonitorGUI(root)

    root.mainloop()
