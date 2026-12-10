# NETMON – Network Traffic Monitoring and Analysis System

## 1. Project Overview

NETMON is a Python-based Network Traffic Monitoring and Analysis System designed to capture, process, monitor and analyse network traffic.

The application provides two interfaces:
- **Command-Line Interface (CLI):** A text-based interface for interacting with the network monitoring system.
- **Graphical User Interface (GUI):** A graphical interface designed to provide a more accessible way to interact with the application's functionality.

NETMON supports the analysis of network packet capture files (PCAP), traffic statistics, IP address monitoring, suspicious activity detection and report generation.

## 2. Project Objectives

The main objectives of NETMON are to:

- Monitor and analyse network traffic.
- Process packets from imported PCAP files.
- Identify network protocols and IP address activity.
- Generate traffic statistics and analysis reports.
- Detect potentially suspicious network activity.
- Provide user authentication and role-based access control.
- Support both CLI and GUI interfaces.

## 3. Key Features

### 3.1 Packet Capture and Processing
- Import and analyse existing PCAP files.
- Capture live network traffic.
- Extract relevant packet information.
- Process network packets for further analysis.

### 3.2 Network Traffic Analysis
- Monitor source and destination IP addresses.
- Identify network protocols.
- Analyse packet sizes and traffic volumes.
- Calculate upload and download traffic.
- Analyse IP address locations.

### 3.3 Suspicious Activity Detection
- Detect repeated network activity.
- Identify connections involving sensitive ports.
- Detect unusually high traffic activity.
- Highlight potentially suspicious network behaviour.

### 3.4 Search and Filtering
- Search and inspect processed network packets.
- Filter packet information for investigation.

### 3.5 Reporting and Data Export
- Export analysis results.
- Generate CSV and JSON reports.
- Generate PDF reports.

### 3.6 Authentication and Access Control
- User login and authentication.
- Password hashing.
- Role-based permissions.
- Session management.
- Activity logging.

### 3.7 User Interfaces
- Command-Line Interface (CLI).
- Graphical User Interface (GUI).
- Separate interface implementations using shared application modules.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Scapy | Network packet processing |
| Tkinter | Graphical user interface |
| TShark | Network traffic capture and analysis support |
| bcrypt | Password hashing |
| ReportLab | PDF report generation |
| Pillow | Image processing |
| Git | Version control |
| GitHub | Source code hosting |

## 5. Project Structure

```text
NETMON/
│
├── main.py
├── gui.py
├── cli.py
│
├── capture.py
├── packet_processor.py
├── traffic_analysis.py
├── detection.py
│
├── authentication.py
├── permissions.py
├── session_manager.py
├── activity_log.py
├── validation.py
│
├── storage.py
├── reporting.py
│
├── tests/
├── packet-data/
├── analysis-reports/
│
├── requirements.txt
├── README.md
└── .gitignore
```

**Note:** The `packet-data/` and `analysis-reports/` directories are used for local application data and are excluded from the public GitHub repository.

## 6. Installation and Setup

### Prerequisites

- Python 3
- Git
- Visual Studio Code (recommended)
- Ubuntu/Linux environment (recommended for development)

### Step 1: Clone the repository

```bash
git clone https://github.com/shaiksaida2110/NETMON.git
```

### Step 2: Navigate to the project directory

```bash
cd NETMON
```

### Step 3: Create a virtual environment

```bash
python3 -m venv virenv
```

### Step 4: Activate the virtual environment

```bash
source virenv/bin/activate
```

### Step 5: Install dependencies

```bash
pip install -r requirements.txt
```

## 7. Running the Application

Make sure the virtual environment is activated before running either version.

### 7.1 Command-Line Interface

Run:

```bash
python main.py
```

The CLI provides a menu-driven interface for accessing the network monitoring and analysis functionality.

### 7.2 Graphical User Interface

Run:

```bash
python gui.py
```

The GUI launches the graphical application window.

## 8. Dependencies

The project dependencies are maintained in `requirements.txt`.

Current dependencies:

- bcrypt
- charset-normalizer
- Pillow
- ReportLab
- Scapy

Install all dependencies using:

```bash
pip install -r requirements.txt
```

## 9. Security and Data Handling

NETMON includes authentication, password hashing, access permissions and session management.

The `.gitignore` configuration excludes:
- Python virtual environments.
- Python cache files.
- Local packet capture data.
- Generated analysis reports.
- Environment configuration files.

Users should not upload passwords, API keys, private network captures or personal information to the public repository.

## 10. Version Control and Development

This project is maintained using Git and GitHub.

The repository supports:
- Version-controlled source code.
- Commit history.
- Feature development through branches.
- Pull requests and code integration.
- Project documentation.

Repository: https://github.com/shaiksaida2110/NETMON

## 11. GenAI Acknowledgement

ChatGPT (OpenAI, https://chatgpt.com/) was used to assist with Git and GitHub setup, README documentation and understanding version-control procedures for Assessment 2.

The application source code is the student's own Assessment 1 work. The stricter Assessment 1 restrictions on GenAI use for application code and the technical report remain applicable.

## 12. Project Status

NETMON is an academic software development project demonstrating network traffic monitoring, packet analysis, suspicious activity detection, authentication and reporting through CLI and GUI interfaces.

Further development and improvements may be made as part of the project lifecycle.

## 13. Development Workflow

NETMON uses Git and GitHub for version control and project development.

The development workflow includes:

- Creating feature branches for individual improvements.
- Committing changes with descriptive messages.
- Pushing feature branches to GitHub.
- Reviewing changes through pull requests.
- Merging approved changes into the main branch.