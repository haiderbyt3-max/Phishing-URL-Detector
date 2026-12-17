
import sys
import csv
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QColor
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QFrame,
    QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QLineEdit, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox, QProgressBar,
    QFileDialog, QStackedWidget, QGraphicsDropShadowEffect
)

from phishing_detector import PhishingURLDetector


# ==========================================================
#                       THEME
# ==========================================================

STYLE = """
* {
    font-family: 'Segoe UI';
}

QMainWindow, QWidget#central {
    background-color: #0b1120;
    color: #e2e8f0;
}

QFrame#sidebar {
    background-color: #101a2d;
    border-right: 1px solid #1e293b;
}

QFrame#topbar {
    background-color: #0f192b;
    border-bottom: 1px solid #1e293b;
}

QFrame#panel {
    background-color: #111c30;
    border: 1px solid #24334c;
    border-radius: 12px;
}

QLabel {
    color: #e2e8f0;
}

QLabel#muted {
    color: #8fa2bd;
}

QLabel#heading {
    font-size: 23px;
    font-weight: 700;
    color: #f1f5f9;
}

QLabel#subheading {
    font-size: 12px;
    color: #8fa2bd;
}

QLineEdit {
    background-color: #0b1527;
    border: 1px solid #30425f;
    border-radius: 8px;
    padding: 13px;
    color: #f8fafc;
    font-size: 13px;
    selection-background-color: #087fbb;
}

QLineEdit:focus {
    border: 1px solid #06b6d4;
}

QPushButton {
    background-color: #087fbb;
    border: none;
    border-radius: 8px;
    color: white;
    padding: 11px 16px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #0891b2;
}

QPushButton#secondary {
    background-color: #1e2c43;
    border: 1px solid #344763;
    color: #cbd5e1;
}

QPushButton#secondary:hover {
    background-color: #293c58;
}

QPushButton#nav {
    text-align: left;
    background-color: transparent;
    color: #9aabc3;
    padding: 13px;
    border-radius: 7px;
}

QPushButton#nav:hover {
    background-color: #1b2c45;
    color: white;
}

QPushButton#nav_active {
    text-align: left;
    background-color: #12334c;
    color: #38d8ee;
    padding: 13px;
    border-left: 3px solid #06b6d4;
    border-radius: 7px;
}

QTableWidget {
    background-color: #0e192b;
    alternate-background-color: #111f34;
    border: 1px solid #26364e;
    border-radius: 8px;
    gridline-color: #25334a;
    color: #dce7f5;
    selection-background-color: #17415c;
}

QHeaderView::section {
    background-color: #17263c;
    color: #91a9c6;
    padding: 11px;
    border: none;
    font-weight: 600;
}

QTableWidget::item {
    padding: 8px;
}

QProgressBar {
    background-color: #1c2b42;
    border: none;
    border-radius: 5px;
    height: 9px;
    text-align: center;
}

QProgressBar::chunk {
    background-color: #06b6d4;
    border-radius: 5px;
}

QScrollBar:vertical {
    background: #0b1120;
    width: 8px;
}

QScrollBar::handle:vertical {
    background: #344763;
    border-radius: 4px;
}
"""


# ==========================================================
#                  REUSABLE COMPONENTS
# ==========================================================

def make_label(text, object_name=None):
    label = QLabel(text)

    if object_name:
        label.setObjectName(object_name)

    return label


def make_panel():
    frame = QFrame()
    frame.setObjectName("panel")
    return frame


# ==========================================================
#                     MAIN WINDOW
# ==========================================================

class PhishingDetectorGUI(QMainWindow):

    def __init__(self):
        super().__init__()

        self.detector = PhishingURLDetector()
        self.scan_count = 0
        self.current_result = None

        self.setWindowTitle("Phishing URL Detector PRO")
        self.resize(1250, 800)
        self.setMinimumSize(1000, 680)

        self.build_interface()

    # ------------------------------------------------------
    #                    MAIN INTERFACE
    # ------------------------------------------------------

    def build_interface(self):

        central = QWidget()
        central.setObjectName("central")
        self.setCentralWidget(central)

        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self.create_sidebar())

        main_area = QWidget()
        main_layout = QVBoxLayout(main_area)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        main_layout.addWidget(self.create_topbar())

        self.pages = QStackedWidget()
        self.pages.addWidget(self.create_dashboard())
        self.pages.addWidget(self.create_history_page())

        main_layout.addWidget(self.pages)

        root.addWidget(main_area, 1)

    # ------------------------------------------------------
    #                       SIDEBAR
    # ------------------------------------------------------

    def create_sidebar(self):

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(225)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(15, 25, 15, 20)
        layout.setSpacing(12)

        logo = QLabel("◈  CYBERSEC")
        logo.setStyleSheet(
            "font-size:21px;font-weight:800;color:#22d3ee;"
        )

        layout.addWidget(logo)

        layout.addSpacing(20)

        layout.addWidget(
            make_label("MAIN MENU", "muted")
        )

        self.dashboard_btn = QPushButton("◉   Dashboard")
        self.dashboard_btn.setObjectName("nav_active")
        self.dashboard_btn.clicked.connect(
            lambda: self.change_page(0)
        )

        self.history_btn = QPushButton("▤   Scan History")
        self.history_btn.setObjectName("nav")
        self.history_btn.clicked.connect(
            lambda: self.change_page(1)
        )

        layout.addWidget(self.dashboard_btn)
        layout.addWidget(self.history_btn)

        layout.addSpacing(15)
        layout.addWidget(
            make_label("INFORMATION", "muted")
        )

        info = make_panel()
        info_layout = QVBoxLayout(info)

        info_layout.addWidget(
            QLabel("PHISHING DETECTOR")
        )

        info_layout.addWidget(
            make_label("Version 2.0", "muted")
        )

        info_layout.addWidget(
            make_label("Offline heuristic analysis", "muted")
        )

        layout.addWidget(info)
        layout.addStretch()

        footer = QLabel("PYTHON SECURITY TOOL\n© 2026")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet(
            "color:#64748b;font-size:10px;"
        )

        layout.addWidget(footer)

        return sidebar

    # ------------------------------------------------------
    #                       TOP BAR
    # ------------------------------------------------------

    def create_topbar(self):

        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar.setFixedHeight(68)

        layout = QHBoxLayout(topbar)
        layout.setContentsMargins(25, 0, 25, 0)

        layout.addWidget(
            make_label("Security Analysis Center")
        )

        layout.addStretch()

        status = QLabel("●  ENGINE READY")
        status.setStyleSheet(
            "color:#34d399;font-weight:700;font-size:11px;"
        )

        layout.addWidget(status)

        return topbar

    # ------------------------------------------------------
    #                     DASHBOARD
    # ------------------------------------------------------

    def create_dashboard(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(25, 22, 25, 20)
        layout.setSpacing(17)

        heading = make_label(
            "URL Security Scanner",
            "heading"
        )

        layout.addWidget(heading)

        layout.addWidget(
            make_label(
                "Analyze URLs and identify potentially suspicious indicators.",
                "subheading"
            )
        )

        # URL input panel
        scanner = make_panel()
        scan_layout = QVBoxLayout(scanner)
        scan_layout.setContentsMargins(20, 18, 20, 18)
        scan_layout.setSpacing(12)

        scan_layout.addWidget(
            QLabel("ENTER URL TO ANALYZE")
        )

        input_row = QHBoxLayout()

        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText(
            "https://example.com"
        )

        self.url_input.returnPressed.connect(
            self.analyze_url
        )

        self.scan_btn = QPushButton("⌕  Analyze URL")
        self.scan_btn.setMinimumWidth(145)
        self.scan_btn.clicked.connect(
            self.analyze_url
        )

        clear_btn = QPushButton("Clear")
        clear_btn.setObjectName("secondary")
        clear_btn.clicked.connect(
            self.clear_results
        )

        input_row.addWidget(self.url_input, 1)
        input_row.addWidget(self.scan_btn)
        input_row.addWidget(clear_btn)

        scan_layout.addLayout(input_row)

        layout.addWidget(scanner)

        # Statistics panels
        stats = QHBoxLayout()
        stats.setSpacing(14)

        self.total_card, self.total_value = self.create_stat_card(
            "TOTAL SCANS", "0", "#38bdf8"
        )

        self.high_card, self.high_value = self.create_stat_card(
            "HIGH RISK", "0", "#fb7185"
        )

        self.suspicious_card, self.suspicious_value = self.create_stat_card(
            "SUSPICIOUS", "0", "#fbbf24"
        )

        self.low_card, self.low_value = self.create_stat_card(
            "LOW RISK", "0", "#34d399"
        )

        for card in (
            self.total_card,
            self.high_card,
            self.suspicious_card,
            self.low_card
        ):
            stats.addWidget(card)

        layout.addLayout(stats)

        # Result section
        result_row = QHBoxLayout()
        result_row.setSpacing(14)

        # Risk panel
        risk_panel = make_panel()
        risk_layout = QVBoxLayout(risk_panel)
        risk_layout.setContentsMargins(20, 20, 20, 20)
        risk_layout.setSpacing(12)

        risk_layout.addWidget(
            QLabel("RISK ASSESSMENT")
        )

        self.risk_level = QLabel("NOT ANALYZED")
        self.risk_level.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )
        self.risk_level.setStyleSheet(
            "font-size:22px;font-weight:800;color:#94a3b8;"
        )

        risk_layout.addWidget(self.risk_level)

        self.score_label = QLabel("0 / 100")
        self.score_label.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )
        self.score_label.setStyleSheet(
            "font-size:30px;font-weight:800;color:#38bdf8;"
        )

        risk_layout.addWidget(self.score_label)

        self.risk_bar = QProgressBar()
        self.risk_bar.setRange(0, 100)
        self.risk_bar.setValue(0)
        self.risk_bar.setTextVisible(False)

        risk_layout.addWidget(self.risk_bar)

        self.domain_label = make_label(
            "Domain: --", "muted"
        )
        self.protocol_label = make_label(
            "Protocol: --", "muted"
        )

        risk_layout.addWidget(self.domain_label)
        risk_layout.addWidget(self.protocol_label)
        risk_layout.addStretch()

        result_row.addWidget(risk_panel, 1)

        # Findings panel
        findings_panel = make_panel()
        findings_layout = QVBoxLayout(findings_panel)
        findings_layout.setContentsMargins(16, 16, 16, 16)

        findings_layout.addWidget(
            QLabel("DETECTION FINDINGS")
        )

        self.findings_table = QTableWidget(0, 3)
        self.findings_table.setHorizontalHeaderLabels(
            ["INDICATOR", "SEVERITY", "POINTS"]
        )

        self.configure_table(self.findings_table)

        findings_layout.addWidget(self.findings_table)

        result_row.addWidget(findings_panel, 2)

        layout.addLayout(result_row, 1)

        # Bottom actions
        actions = QHBoxLayout()

        actions.addWidget(
            make_label(
                "Results are based on heuristic analysis.",
                "muted"
            )
        )

        actions.addStretch()

        export_btn = QPushButton("⇩  Export CSV")
        export_btn.setObjectName("secondary")
        export_btn.clicked.connect(
            self.export_report
        )

        actions.addWidget(export_btn)

        layout.addLayout(actions)

        return page

    # ------------------------------------------------------
    #                   STATISTIC CARDS
    # ------------------------------------------------------

    def create_stat_card(self, title, value, color):

        card = make_panel()
        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 13, 16, 13)

        heading = QLabel(title)
        heading.setStyleSheet(
            "color:#94a3b8;font-size:10px;font-weight:700;"
        )

        number = QLabel(value)
        number.setStyleSheet(
            f"color:{color};font-size:26px;font-weight:800;"
        )

        layout.addWidget(heading)
        layout.addWidget(number)

        return card, number

    # ------------------------------------------------------
    #                    TABLE SETTINGS
    # ------------------------------------------------------

    def configure_table(self, table):

        table.setAlternatingRowColors(True)
        table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )

        table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )

        table.verticalHeader().setVisible(False)

        table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )

        table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )

        table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )

    # ------------------------------------------------------
    #                     URL ANALYSIS
    # ------------------------------------------------------

    def analyze_url(self):

        url = self.url_input.text().strip()

        if not url:
            QMessageBox.warning(
                self,
                "Missing URL",
                "Please enter a URL to analyze."
            )
            return

        result = self.detector.analyze_url(url)

        self.current_result = result

        self.display_result(result)
        self.update_statistics()

        self.url_input.clear()

    # ------------------------------------------------------
    #                  DISPLAY ANALYSIS
    # ------------------------------------------------------

    def display_result(self, result):

        score = result["risk_score"]
        level = result["risk_level"]

        self.score_label.setText(
            f"{score} / 100"
        )

        self.risk_bar.setValue(score)

        self.risk_level.setText(level)

        colors = {
            "HIGH RISK": "#fb7185",
            "SUSPICIOUS": "#fbbf24",
            "LOW RISK": "#34d399",
            "INVALID": "#94a3b8"
        }

        color = colors.get(level, "#94a3b8")

        self.risk_level.setStyleSheet(
            f"font-size:22px;font-weight:800;color:{color};"
        )

        self.score_label.setStyleSheet(
            f"font-size:30px;font-weight:800;color:{color};"
        )

        self.risk_bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #1c2b42;
                border: none;
                border-radius: 5px;
                height: 9px;
            }}
            QProgressBar::chunk {{
                background-color: {color};
                border-radius: 5px;
            }}
        """)

        self.domain_label.setText(
            f"Domain: {result['domain']}"
        )

        self.protocol_label.setText(
            f"Protocol: {result['protocol']}"
        )

        findings = result["findings"]

        self.findings_table.setRowCount(0)

        for finding in findings:

            if isinstance(finding, str):
                issue = finding
                severity = "INFO"
                points = 0
            else:
                issue = finding["issue"]
                severity = finding["severity"]
                points = finding["points"]

            row = self.findings_table.rowCount()
            self.findings_table.insertRow(row)

            self.findings_table.setItem(
                row, 0, QTableWidgetItem(issue)
            )

            severity_item = QTableWidgetItem(severity)

            severity_colors = {
                "HIGH": "#fb7185",
                "MEDIUM": "#fbbf24",
                "LOW": "#38bdf8",
                "INFO": "#34d399"
            }

            severity_item.setForeground(
                QColor(severity_colors.get(severity, "#94a3b8"))
            )

            self.findings_table.setItem(
                row, 1, severity_item
            )

            self.findings_table.setItem(
                row, 2, QTableWidgetItem(str(points))
            )

        self.scan_count += 1

    # ------------------------------------------------------
    #                   UPDATE STATISTICS
    # ------------------------------------------------------

    def update_statistics(self):

        history = self.detector.history

        self.total_value.setText(str(len(history)))

        self.high_value.setText(
            str(sum(
                item["risk_level"] == "HIGH RISK"
                for item in history
            ))
        )

        self.suspicious_value.setText(
            str(sum(
                item["risk_level"] == "SUSPICIOUS"
                for item in history
            ))
        )

        self.low_value.setText(
            str(sum(
                item["risk_level"] == "LOW RISK"
                for item in history
            ))
        )

    # ------------------------------------------------------
    #                      HISTORY PAGE
    # ------------------------------------------------------

    def create_history_page(self):

        page = QWidget()
        layout = QVBoxLayout(page)

        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(18)

        layout.addWidget(
            make_label("Scan History", "heading")
        )

        layout.addWidget(
            make_label(
                "Review URLs analyzed during this session.",
                "subheading"
            )
        )

        self.history_table = QTableWidget(0, 4)

        self.history_table.setHorizontalHeaderLabels([
            "TIMESTAMP",
            "URL",
            "RISK SCORE",
            "RISK LEVEL"
        ])

        self.history_table.setAlternatingRowColors(True)
        self.history_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.history_table.verticalHeader().setVisible(False)

        self.history_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )

        self.history_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )

        self.history_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.ResizeToContents
        )

        self.history_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )

        layout.addWidget(self.history_table)

        return page

    def refresh_history(self):

        self.history_table.setRowCount(0)

        for item in reversed(self.detector.history):

            row = self.history_table.rowCount()
            self.history_table.insertRow(row)

            values = [
                item["timestamp"],
                item["url"],
                f"{item['risk_score']}/100",
                item["risk_level"]
            ]

            for column, value in enumerate(values):

                cell = QTableWidgetItem(str(value))

                if column == 3:

                    color = {
                        "HIGH RISK": "#fb7185",
                        "SUSPICIOUS": "#fbbf24",
                        "LOW RISK": "#34d399"
                    }.get(value, "#94a3b8")

                    cell.setForeground(QColor(color))

                self.history_table.setItem(
                    row, column, cell
                )

    # ------------------------------------------------------
    #                       NAVIGATION
    # ------------------------------------------------------

    def change_page(self, index):

        self.pages.setCurrentIndex(index)

        self.dashboard_btn.setObjectName(
            "nav_active" if index == 0 else "nav"
        )

        self.history_btn.setObjectName(
            "nav_active" if index == 1 else "nav"
        )

        self.dashboard_btn.style().unpolish(
            self.dashboard_btn
        )
        self.dashboard_btn.style().polish(
            self.dashboard_btn
        )

        self.history_btn.style().unpolish(
            self.history_btn
        )
        self.history_btn.style().polish(
            self.history_btn
        )

        if index == 1:
            self.refresh_history()

    # ------------------------------------------------------
    #                       CSV EXPORT
    # ------------------------------------------------------

    def export_report(self):

        if not self.detector.history:
            QMessageBox.information(
                self,
                "No Data",
                "Perform at least one scan before exporting."
            )
            return

        default_name = (
            "phishing_scan_" +
            datetime.now().strftime("%Y%m%d_%H%M%S") +
            ".csv"
        )

        filepath, _ = QFileDialog.getSaveFileName(
            self,
            "Export Scan Report",
            str(Path.home() / default_name),
            "CSV Files (*.csv)"
        )

        if not filepath:
            return

        try:

            with open(
                filepath,
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([
                    "Timestamp",
                    "URL",
                    "Domain",
                    "Protocol",
                    "Risk Score",
                    "Risk Level",
                    "Findings"
                ])

                for item in self.detector.history:

                    findings = []

                    for finding in item["findings"]:
                        if isinstance(finding, dict):
                            findings.append(finding["issue"])
                        else:
                            findings.append(finding)

                    writer.writerow([
                        item["timestamp"],
                        item["url"],
                        item["domain"],
                        item["protocol"],
                        item["risk_score"],
                        item["risk_level"],
                        "; ".join(findings)
                    ])

            QMessageBox.information(
                self,
                "Export Successful",
                f"Report saved successfully:\n{filepath}"
            )

        except OSError as error:

            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )

    # ------------------------------------------------------
    #                       CLEAR RESULTS
    # ------------------------------------------------------

    def clear_results(self):

        self.url_input.clear()
        self.findings_table.setRowCount(0)

        self.score_label.setText("0 / 100")
        self.risk_level.setText("NOT ANALYZED")
        self.risk_bar.setValue(0)

        self.risk_level.setStyleSheet(
            "font-size:22px;font-weight:800;color:#94a3b8;"
        )

        self.score_label.setStyleSheet(
            "font-size:30px;font-weight:800;color:#38bdf8;"
        )

        self.domain_label.setText("Domain: --")
        self.protocol_label.setText("Protocol: --")

        self.current_result = None


# ==========================================================
#                       APPLICATION
# ==========================================================

def main():

    app = QApplication(sys.argv)

    app.setApplicationName(
        "Phishing URL Detector PRO"
    )

    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)

    window = PhishingDetectorGUI()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
