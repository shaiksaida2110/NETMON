
import csv
import json
import os

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def export_json(data, file_path="analysis-reports/report.json"):
    try:
        os.makedirs(os.path.dirname(file_path) or ".", exist_ok=True)

        with open(file_path, "w") as file:
            json.dump(data, file, indent=4, default=str)

        return True

    except Exception as error:
        print(f"JSON export error: {error}")
        return False


def export_csv(data, file_path="analysis-reports/packets.csv"):
    try:
        if not data:
            print("No packet data available.")
            return False

        os.makedirs(os.path.dirname(file_path) or ".", exist_ok=True)

        # Convert a dictionary into rows for CSV export
        if isinstance(data, dict):
            data = [
                {"Metric": key, "Value": str(value)}
                for key, value in data.items()
            ]

        if not isinstance(data, list) or not isinstance(data[0], dict):
            print("Invalid data format for CSV export.")
            return False

        fieldnames = list(dict.fromkeys(
            key for row in data for key in row.keys()
        ))

        with open(file_path, "w", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
                extrasaction="ignore"
            )

            writer.writeheader()
            writer.writerows(data)

        return True

    except Exception as error:
        print(f"CSV export error: {error}")
        return False


def export_pdf(data, file_path="analysis-reports/report.pdf"):
    try:
        if not data:
            print("No data available for PDF export.")
            return False

        os.makedirs(os.path.dirname(file_path) or ".", exist_ok=True)

        document = SimpleDocTemplate(
            file_path,
            pagesize=landscape(A4)
        )

        styles = getSampleStyleSheet()
        content = []

        content.append(
            Paragraph("Network Traffic Monitoring Report", styles["Title"])
        )

        content.append(Spacer(1, 20))

        content.append(
            Paragraph("Analysis Results", styles["Heading2"])
        )

        content.append(Spacer(1, 10))

        if isinstance(data, dict):
            table_data = [["Metric", "Value"]]

            for key, value in data.items():
                table_data.append([str(key), str(value)])

        elif isinstance(data, list) and data:

            if isinstance(data[0], dict):
                headers = list(dict.fromkeys(
                    key for row in data for key in row.keys()
                ))

                table_data = [headers]

                for row in data:
                    table_data.append([
                        str(row.get(header, ""))
                        for header in headers
                    ])
            else:
                table_data = [["Value"]]
                for item in data:
                    table_data.append([str(item)])

        else:
            table_data = [["Value"], [str(data)]]

        table = Table(table_data, repeatRows=1)

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
        ]))

        content.append(table)

        document.build(content)

        return True

    except Exception as error:
        print(f"PDF export error: {error}")
        return False
