import sys
import os
import json
import datetime
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QProgressBar, QTextEdit, QSplitter, QFrame,
    QStatusBar, QTabWidget, QMessageBox, QCheckBox, QComboBox,
    QInputDialog
)

from PySide6.QtCore import Qt, Slot, QUrl
from PySide6.QtGui import QFont, QColor, QDesktopServices

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.session_model import DiagnosticSession, SessionStatus
from models.timeline_model import DiagnosticTimelineEvent, EventType, EventSeverity
from models.delta_models import SessionComparison
from models.incident_models import IncidentAssessment, IncidentSeverity
from gui.worker import DiagnosticWorker
from engine.diagnostic_engine import DiagnosticEngine
from reports.report_manager import ReportManager
from utils.target_validator import TargetValidator
from utils.logger import logger

class MainWindow(QMainWindow):
    """
    Main PySide6 Desktop GUI for NetDiagPro (Phase 6 Production Incident-Ready Edition).
    Includes Phase 6C Live Incident Timeline, Sub-Phase 6D Historical Session Delta Analysis,
    Sub-Phase 6E Deep DNS Diagnostics & Resolver Comparison, and Sub-Phase 6F Cross-Layer Incident Correlation.
    """
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NetDiagPro — Advanced Network & Incident Diagnostics")
        self.resize(1280, 940)
        self.setMinimumSize(960, 720)

        self.current_results: list[TestResult] = []
        self.current_analysis: DiagnosticAnalysis | None = None
        self.current_session: DiagnosticSession | None = None
        self.current_comparison: SessionComparison | None = None
        self.current_incident: IncidentAssessment | None = None
        self.current_rci = None
        self.current_investigation = None
        self.current_case = None
        self.timeline_events: list[DiagnosticTimelineEvent] = []
        self.current_similar_matches = []
        self.current_knowledge_recommendations = []




        self.worker: DiagnosticWorker | None = None
        self.engine = DiagnosticEngine()

        self.timeline_filter_mode = "ALL"
        self.timeline_search_query = ""

        self._init_ui()
        self._new_session()

    def _init_ui(self):
        central_widget = QWidget(self)
        central_widget.setStyleSheet("background-color: #0F172A;")
        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(24, 20, 24, 20)
        main_layout.setSpacing(14)

        # -------------------------------------------------------------
        # Header & Session Controls Section
        # -------------------------------------------------------------
        header_frame = QFrame()
        header_layout = QHBoxLayout(header_frame)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(12)

        header_title_box = QVBoxLayout()
        header_title_box.setSpacing(2)

        title_label = QLabel("NetDiagPro")
        title_label.setFont(QFont("Segoe UI", 22, QFont.Weight.Bold))
        title_label.setStyleSheet("color: #F8FAFC;")

        subtitle_label = QLabel("Production Hardened Network & Incident Diagnostic Toolkit")
        subtitle_label.setFont(QFont("Segoe UI", 11))
        subtitle_label.setStyleSheet("color: #38BDF8;")

        header_title_box.addWidget(title_label)
        header_title_box.addWidget(subtitle_label)
        header_layout.addLayout(header_title_box, 1)

        # Session Action Buttons
        session_btn_style = """
            QPushButton {
                background-color: #1E293B;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: bold;
                font-size: 10pt;
            }
            QPushButton:hover {
                background-color: #334155;
                color: #38BDF8;
                border: 1px solid #38BDF8;
            }
        """

        self.session_id_lbl = QLabel("Session: --")
        self.session_id_lbl.setFont(QFont("Consolas", 10, QFont.Weight.Bold))
        self.session_id_lbl.setStyleSheet("color: #38BDF8; background-color: #1E293B; padding: 6px 12px; border-radius: 6px; border: 1px solid #334155;")

        self.new_session_btn = QPushButton("New Session")
        self.new_session_btn.setStyleSheet(session_btn_style)
        self.new_session_btn.clicked.connect(self._new_session)

        self.clear_session_btn = QPushButton("Clear Session")
        self.clear_session_btn.setStyleSheet(session_btn_style)
        self.clear_session_btn.clicked.connect(self._clear_session)

        self.export_session_btn = QPushButton("Export Session JSON")
        self.export_session_btn.setStyleSheet(session_btn_style)
        self.export_session_btn.clicked.connect(self._export_session_json)

        header_layout.addWidget(self.session_id_lbl)
        header_layout.addWidget(self.new_session_btn)
        header_layout.addWidget(self.clear_session_btn)
        header_layout.addWidget(self.export_session_btn)

        main_layout.addWidget(header_frame)

        # -------------------------------------------------------------
        # Target Input & Profile Controls Section
        # -------------------------------------------------------------
        input_card = QFrame()
        input_card.setStyleSheet("""
            QFrame {
                background-color: #1E293B;
                border: 1px solid #334155;
                border-radius: 8px;
            }
        """)
        card_vlayout = QVBoxLayout(input_card)
        card_vlayout.setContentsMargins(16, 12, 16, 12)
        card_vlayout.setSpacing(10)

        # Top row: Target & Profile & Run Button & Cancel Button
        top_row = QHBoxLayout()
        top_row.setSpacing(10)

        target_lbl = QLabel("Target:")
        target_lbl.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        target_lbl.setStyleSheet("color: #94A3B8; border: none;")

        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Enter Domain, IP, or URL (e.g., https://example.com/master.m3u8)")
        self.target_input.setText("google.com")
        self.target_input.setFont(QFont("Segoe UI", 11))
        self.target_input.setStyleSheet("""
            QLineEdit {
                background-color: #0F172A;
                color: #F8FAFC;
                border: 1px solid #475569;
                border-radius: 6px;
                padding: 6px 12px;
            }
            QLineEdit:focus {
                border: 1px solid #38BDF8;
            }
        """)
        self.target_input.returnPressed.connect(self._start_diagnostic)

        profile_lbl = QLabel("Profile:")
        profile_lbl.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        profile_lbl.setStyleSheet("color: #94A3B8; border: none;")

        self.profile_combo = QComboBox()
        self.profile_combo.addItems(["Standard", "Advanced", "WEB/CDN", "OTT", "SECURITY", "Custom"])
        self.profile_combo.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.profile_combo.setStyleSheet("""
            QComboBox {
                background-color: #0F172A;
                color: #38BDF8;
                border: 1px solid #475569;
                border-radius: 6px;
                padding: 5px 10px;
                min-width: 110px;
            }
            QComboBox::drop-down {
                border: none;
            }
        """)
        self.profile_combo.currentIndexChanged.connect(self._on_profile_changed)

        self.run_btn = QPushButton("Run Diagnostic")
        self.run_btn.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.run_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.run_btn.setStyleSheet("""
            QPushButton {
                background-color: #0284C7;
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 8px 18px;
            }
            QPushButton:hover {
                background-color: #0369A1;
            }
            QPushButton:disabled {
                background-color: #334155;
                color: #64748B;
            }
        """)
        self.run_btn.clicked.connect(self._start_diagnostic)

        self.cancel_btn = QPushButton("Cancel Diagnostic")
        self.cancel_btn.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.setStyleSheet("""
            QPushButton {
                background-color: #EF4444;
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 8px 16px;
            }
            QPushButton:hover {
                background-color: #DC2626;
            }
            QPushButton:disabled {
                background-color: #334155;
                color: #64748B;
            }
        """)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_diagnostic)

        top_row.addWidget(target_lbl)
        top_row.addWidget(self.target_input, 1)
        top_row.addWidget(profile_lbl)
        top_row.addWidget(self.profile_combo)
        top_row.addWidget(self.run_btn)
        top_row.addWidget(self.cancel_btn)
        card_vlayout.addLayout(top_row)

        # Test Options Checkboxes
        self.options_layout = QHBoxLayout()
        self.options_layout.setSpacing(14)

        opt_lbl = QLabel("Options:")
        opt_lbl.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        opt_lbl.setStyleSheet("color: #64748B; border: none;")
        self.options_layout.addWidget(opt_lbl)

        self.chk_deep_dns = QCheckBox("Deep DNS")
        self.chk_dns_comp = QCheckBox("Compare DNS Resolvers")
        self.chk_tcp_ports = QCheckBox("TCP Ports")
        self.chk_tls = QCheckBox("TLS Security")
        self.chk_adv_http = QCheckBox("Advanced HTTP")
        self.chk_mtu = QCheckBox("Path MTU")
        self.chk_route = QCheckBox("Route Quality")
        self.chk_proxy = QCheckBox("Proxy/Interface")
        self.chk_cdn = QCheckBox("CDN Detection")
        self.chk_cache = QCheckBox("Cache Analysis")
        self.chk_waf = QCheckBox("WAF Indicators")
        self.chk_ott = QCheckBox("OTT Manifest")
        self.chk_sampler = QCheckBox("Segment Sampler")

        self.checkboxes = [
            ("deep_dns", self.chk_deep_dns),
            ("dns_resolver_comparison", self.chk_dns_comp),
            ("tcp_services", self.chk_tcp_ports),
            ("tls_security", self.chk_tls),
            ("advanced_http", self.chk_adv_http),
            ("mtu", self.chk_mtu),
            ("route_quality", self.chk_route),
            ("proxy", self.chk_proxy),
            ("cdn_detection", self.chk_cdn),
            ("cache_analysis", self.chk_cache),
            ("waf_indicators", self.chk_waf),
            ("ott_manifest", self.chk_ott),
            ("segment_sampling", self.chk_sampler)
        ]

        chk_style = """
            QCheckBox {
                color: #94A3B8;
                border: none;
                font-size: 10pt;
            }
            QCheckBox::indicator {
                width: 14px;
                height: 14px;
            }
            QCheckBox:checked {
                color: #38BDF8;
            }
        """

        for _, chk in self.checkboxes:
            chk.setStyleSheet(chk_style)
            chk.setEnabled(False)
            self.options_layout.addWidget(chk)

        self.options_layout.addStretch()
        card_vlayout.addLayout(self.options_layout)

        main_layout.addWidget(input_card)

        # -------------------------------------------------------------
        # Live Progress Section (Phase 6C Enhanced)
        # -------------------------------------------------------------
        self.progress_frame = QFrame()
        self.progress_frame.setVisible(False)
        prog_layout = QVBoxLayout(self.progress_frame)
        prog_layout.setContentsMargins(0, 0, 0, 0)
        prog_layout.setSpacing(6)

        prog_top_row = QHBoxLayout()
        self.status_label = QLabel("Initializing engine...")
        self.status_label.setFont(QFont("Segoe UI", 10))
        self.status_label.setStyleSheet("color: #38BDF8;")

        self.progress_counter_lbl = QLabel("Diagnostic Progress: 0 / 0")
        self.progress_counter_lbl.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.progress_counter_lbl.setStyleSheet("color: #94A3B8;")

        prog_top_row.addWidget(self.status_label)
        prog_top_row.addStretch()
        prog_top_row.addWidget(self.progress_counter_lbl)
        prog_layout.addLayout(prog_top_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 15)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(6)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                background-color: #1E293B;
                border-radius: 3px;
            }
            QProgressBar::chunk {
                background-color: #38BDF8;
                border-radius: 3px;
            }
        """)

        prog_layout.addWidget(self.progress_bar)
        main_layout.addWidget(self.progress_frame)

        # -------------------------------------------------------------
        # Analysis Summary Card & Multi-Category Health Sub-Scores
        # -------------------------------------------------------------
        self.analysis_card = QFrame()
        self.analysis_card.setStyleSheet("""
            QFrame {
                background-color: #1E293B;
                border: 1px solid #334155;
                border-radius: 8px;
            }
        """)
        analysis_vlayout = QVBoxLayout(self.analysis_card)
        analysis_vlayout.setContentsMargins(16, 12, 16, 12)
        analysis_vlayout.setSpacing(10)

        # Top row: Health Score & Status Badge
        top_analysis_row = QHBoxLayout()
        self.health_score_lbl = QLabel("HEALTH SCORES — Network: -- | CDN: -- | OTT: --")
        self.health_score_lbl.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        self.health_score_lbl.setStyleSheet("color: #94A3B8; border: none;")

        self.status_badge_lbl = QLabel("[ READY ]")
        self.status_badge_lbl.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.status_badge_lbl.setStyleSheet("color: #94A3B8; background-color: #334155; padding: 4px 10px; border-radius: 4px; border: none;")

        top_analysis_row.addWidget(self.health_score_lbl)
        top_analysis_row.addStretch()
        top_analysis_row.addWidget(self.status_badge_lbl)
        analysis_vlayout.addLayout(top_analysis_row)

        # Middle: Primary Finding Summary
        self.primary_finding_lbl = QLabel("Run a diagnostic test to generate correlated findings and root-cause analysis.")
        self.primary_finding_lbl.setFont(QFont("Segoe UI", 10))
        self.primary_finding_lbl.setStyleSheet("color: #CBD5E1; border: none;")
        self.primary_finding_lbl.setWordWrap(True)
        analysis_vlayout.addWidget(self.primary_finding_lbl)

        # Bottom row: Phase 3 Export Action Bar
        export_row = QHBoxLayout()
        export_row.setSpacing(10)

        self.redact_chk = QCheckBox("Redact Local Sensitive Data (IP / MAC / Hostname)")
        self.redact_chk.setChecked(True)
        self.redact_chk.setFont(QFont("Segoe UI", 10))
        self.redact_chk.setStyleSheet("color: #94A3B8; border: none;")

        export_lbl = QLabel("Export Report:")
        export_lbl.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        export_lbl.setStyleSheet("color: #38BDF8; border: none;")

        btn_style = """
            QPushButton {
                background-color: #0F172A;
                color: #F8FAFC;
                border: 1px solid #475569;
                border-radius: 4px;
                padding: 5px 12px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1E293B;
                border: 1px solid #38BDF8;
                color: #38BDF8;
            }
            QPushButton:disabled {
                color: #475569;
                border: 1px solid #334155;
            }
        """

        self.export_html_btn = QPushButton("Export HTML")
        self.export_html_btn.setStyleSheet(btn_style)
        self.export_html_btn.setEnabled(False)
        self.export_html_btn.clicked.connect(lambda: self._export_report("html"))

        self.export_pdf_btn = QPushButton("Export PDF")
        self.export_pdf_btn.setStyleSheet(btn_style)
        self.export_pdf_btn.setEnabled(False)
        self.export_pdf_btn.clicked.connect(lambda: self._export_report("pdf"))

        self.export_json_btn = QPushButton("Export JSON")
        self.export_json_btn.setStyleSheet(btn_style)
        self.export_json_btn.setEnabled(False)
        self.export_json_btn.clicked.connect(lambda: self._export_report("json"))

        self.open_folder_btn = QPushButton("Open Output Folder")
        self.open_folder_btn.setStyleSheet(btn_style)
        self.open_folder_btn.setEnabled(False)
        self.open_folder_btn.clicked.connect(self._open_output_folder)

        export_row.addWidget(self.redact_chk)
        export_row.addStretch()
        export_row.addWidget(export_lbl)
        export_row.addWidget(self.export_html_btn)
        export_row.addWidget(self.export_pdf_btn)
        export_row.addWidget(self.export_json_btn)
        export_row.addWidget(self.open_folder_btn)

        analysis_vlayout.addLayout(export_row)
        main_layout.addWidget(self.analysis_card)

        # -------------------------------------------------------------
        # Splitter Layout: Left Results Table, Right Detailed Inspector Tabs
        # -------------------------------------------------------------
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setStyleSheet("""
            QSplitter::handle {
                background-color: #334155;
                width: 2px;
            }
        """)

        # Left: Results Table
        table_frame = QFrame()
        table_layout = QVBoxLayout(table_frame)
        table_layout.setContentsMargins(0, 0, 0, 0)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Test Module", "Status", "Duration", "Summary"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 200)
        self.table.setColumnWidth(1, 90)
        self.table.setColumnWidth(2, 90)

        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setStyleSheet("""
            QTableWidget {
                background-color: #1E293B;
                color: #F8FAFC;
                gridline-color: #334155;
                border: 1px solid #334155;
                border-radius: 6px;
            }
            QHeaderView::section {
                background-color: #0F172A;
                color: #94A3B8;
                padding: 6px;
                border: none;
                font-weight: bold;
            }
            QTableWidget::item:selected {
                background-color: #334155;
            }
        """)
        self.table.itemSelectionChanged.connect(self._on_table_selection_changed)
        table_layout.addWidget(self.table)
        splitter.addWidget(table_frame)

        # Right: Detail Inspector Tabs
        tabs_frame = QFrame()
        tabs_layout = QVBoxLayout(tabs_frame)
        tabs_layout.setContentsMargins(0, 0, 0, 0)

        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #334155;
                border-radius: 6px;
                background-color: #1E293B;
            }
            QTabBar::tab {
                background-color: #0F172A;
                color: #94A3B8;
                padding: 8px 16px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: #1E293B;
                color: #38BDF8;
                font-weight: bold;
            }
        """)

        # Tab 0: Incident Overview (Sub-Phase 6F First-Level Inspector)
        self.incident_overview_text = QTextEdit()
        self.incident_overview_text.setReadOnly(True)
        self.incident_overview_text.setFont(QFont("Consolas", 10))
        self.incident_overview_text.setStyleSheet("background-color: #1E293B; color: #F8FAFC; border: none; padding: 10px;")

        # Tab 1: Incident Execution Timeline (Phase 6C)
        timeline_widget = QWidget()
        timeline_layout = QVBoxLayout(timeline_widget)
        timeline_layout.setContentsMargins(8, 8, 8, 8)

        tl_filter_row = QHBoxLayout()
        tl_filter_row.setSpacing(8)

        flt_lbl = QLabel("Filter:")
        flt_lbl.setStyleSheet("color: #94A3B8; font-weight: bold;")

        filter_btn_style = """
            QPushButton {
                background-color: #0F172A;
                color: #94A3B8;
                border: 1px solid #334155;
                border-radius: 4px;
                padding: 4px 10px;
                font-size: 9pt;
            }
            QPushButton:hover {
                color: #38BDF8;
                border-color: #38BDF8;
            }
        """

        self.btn_filter_all = QPushButton("All")
        self.btn_filter_all.setStyleSheet(filter_btn_style)
        self.btn_filter_all.clicked.connect(lambda: self._set_timeline_filter("ALL"))

        self.btn_filter_err = QPushButton("Errors")
        self.btn_filter_err.setStyleSheet(filter_btn_style)
        self.btn_filter_err.clicked.connect(lambda: self._set_timeline_filter("ERRORS"))

        self.btn_filter_warn = QPushButton("Warnings")
        self.btn_filter_warn.setStyleSheet(filter_btn_style)
        self.btn_filter_warn.clicked.connect(lambda: self._set_timeline_filter("WARNINGS"))

        self.timeline_search = QLineEdit()
        self.timeline_search.setPlaceholderText("Search timeline events...")
        self.timeline_search.setStyleSheet("""
            QLineEdit {
                background-color: #0F172A;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 4px;
                padding: 4px 8px;
            }
        """)
        self.timeline_search.textChanged.connect(self._on_timeline_search_changed)

        tl_filter_row.addWidget(flt_lbl)
        tl_filter_row.addWidget(self.btn_filter_all)
        tl_filter_row.addWidget(self.btn_filter_err)
        tl_filter_row.addWidget(self.btn_filter_warn)
        tl_filter_row.addWidget(self.timeline_search, 1)
        timeline_layout.addLayout(tl_filter_row)

        self.timeline_table = QTableWidget(0, 5)
        self.timeline_table.setHorizontalHeaderLabels(["Timestamp", "Severity", "Event Type", "Module / Target", "Details / Message"])
        self.timeline_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.timeline_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.timeline_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.timeline_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.timeline_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.setColumnWidth(0, 140)
        self.timeline_table.setColumnWidth(1, 80)
        self.timeline_table.setColumnWidth(2, 140)
        self.timeline_table.setColumnWidth(3, 140)

        self.timeline_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.timeline_table.setStyleSheet("""
            QTableWidget {
                background-color: #1E293B;
                color: #F8FAFC;
                gridline-color: #334155;
                border: 1px solid #334155;
                border-radius: 4px;
            }
            QHeaderView::section {
                background-color: #0F172A;
                color: #94A3B8;
                padding: 4px 6px;
                border: none;
                font-weight: bold;
                font-size: 9pt;
            }
        """)
        timeline_layout.addWidget(self.timeline_table)

        # Tab 2: Deep DNS Analysis (Sub-Phase 6E)
        self.deep_dns_text = QTextEdit()
        self.deep_dns_text.setReadOnly(True)
        self.deep_dns_text.setFont(QFont("Consolas", 10))
        self.deep_dns_text.setStyleSheet("background-color: #1E293B; color: #38BDF8; border: none; padding: 10px;")

        # Tab 3: Historical Session Delta Comparison (Sub-Phase 6D)
        self.historical_text = QTextEdit()
        self.historical_text.setReadOnly(True)
        self.historical_text.setFont(QFont("Consolas", 10))
        self.historical_text.setStyleSheet("background-color: #1E293B; color: #F8FAFC; border: none; padding: 10px;")

        # Tab 4: Findings & Recommendations
        self.findings_text = QTextEdit()
        self.findings_text.setReadOnly(True)
        self.findings_text.setFont(QFont("Consolas", 10))
        self.findings_text.setStyleSheet("background-color: #1E293B; color: #F8FAFC; border: none; padding: 10px;")

        # Tab 5: Structured Metrics Inspector
        self.metrics_text = QTextEdit()
        self.metrics_text.setReadOnly(True)
        self.metrics_text.setFont(QFont("Consolas", 10))
        self.metrics_text.setStyleSheet("background-color: #1E293B; color: #38BDF8; border: none; padding: 10px;")

        # Sub-Phase 6H: Incident Investigation Workspace Tab
        investigation_widget = QWidget()
        inv_layout = QVBoxLayout(investigation_widget)
        inv_layout.setContentsMargins(8, 8, 8, 8)

        inv_action_row = QHBoxLayout()
        inv_action_row.setSpacing(6)

        act_btn_style = """
            QPushButton {
                background-color: #0F172A;
                color: #F8FAFC;
                border: 1px solid #334155;
                border-radius: 4px;
                padding: 4px 8px;
                font-size: 8.5pt;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1E293B;
                border-color: #38BDF8;
                color: #38BDF8;
            }
            QPushButton:disabled {
                color: #475569;
                border-color: #1E293B;
            }
        """

        self.btn_inv_start = QPushButton("Start Inv.")
        self.btn_inv_start.setStyleSheet(act_btn_style)
        self.btn_inv_start.clicked.connect(self._on_start_investigation_clicked)

        self.btn_inv_next = QPushButton("Next Check")
        self.btn_inv_next.setStyleSheet(act_btn_style)
        self.btn_inv_next.clicked.connect(self._on_next_check_clicked)

        self.btn_inv_complete = QPushButton("Mark Step Done")
        self.btn_inv_complete.setStyleSheet(act_btn_style)
        self.btn_inv_complete.clicked.connect(self._on_mark_step_complete_clicked)

        self.btn_inv_confirm = QPushButton("Confirm Cause")
        self.btn_inv_confirm.setStyleSheet(act_btn_style)
        self.btn_inv_confirm.clicked.connect(self._on_confirm_root_cause_clicked)

        self.btn_inv_refute = QPushButton("Refute Cause")
        self.btn_inv_refute.setStyleSheet(act_btn_style)
        self.btn_inv_refute.clicked.connect(self._on_refute_root_cause_clicked)

        self.btn_inv_verify = QPushButton("Verify Fix")
        self.btn_inv_verify.setStyleSheet(act_btn_style)
        self.btn_inv_verify.clicked.connect(self._on_start_verification_clicked)

        self.btn_inv_close = QPushButton("Close Inv.")
        self.btn_inv_close.setStyleSheet(act_btn_style)
        self.btn_inv_close.clicked.connect(self._on_close_investigation_clicked)

        case_action_row = QHBoxLayout()
        case_action_row.setSpacing(6)

        self.btn_case_new = QPushButton("New Case")
        self.btn_case_new.setStyleSheet(act_btn_style)
        self.btn_case_new.clicked.connect(self._on_new_case_clicked)

        self.btn_case_open = QPushButton("Open Case")
        self.btn_case_open.setStyleSheet(act_btn_style)
        self.btn_case_open.clicked.connect(self._on_open_case_clicked)

        self.btn_case_save = QPushButton("Save Case")
        self.btn_case_save.setStyleSheet(act_btn_style)
        self.btn_case_save.clicked.connect(self._on_save_case_clicked)

        self.btn_case_attach = QPushButton("Attach Session")
        self.btn_case_attach.setStyleSheet(act_btn_style)
        self.btn_case_attach.clicked.connect(self._on_attach_session_clicked)

        self.btn_case_add_ev = QPushButton("Add Evidence")
        self.btn_case_add_ev.setStyleSheet(act_btn_style)
        self.btn_case_add_ev.clicked.connect(self._on_add_evidence_clicked)

        self.btn_case_add_note = QPushButton("Add Note")
        self.btn_case_add_note.setStyleSheet(act_btn_style)
        self.btn_case_add_note.clicked.connect(self._on_add_note_clicked)

        self.btn_case_export = QPushButton("Export Case")
        self.btn_case_export.setStyleSheet(act_btn_style)
        self.btn_case_export.clicked.connect(self._on_export_case_clicked)

        case_action_row.addWidget(self.btn_case_new)
        case_action_row.addWidget(self.btn_case_open)
        case_action_row.addWidget(self.btn_case_save)
        case_action_row.addWidget(self.btn_case_attach)
        case_action_row.addWidget(self.btn_case_add_ev)
        case_action_row.addWidget(self.btn_case_add_note)
        case_action_row.addWidget(self.btn_case_export)

        inv_layout.addLayout(case_action_row)

        inv_action_row.addWidget(self.btn_inv_start)
        inv_action_row.addWidget(self.btn_inv_next)
        inv_action_row.addWidget(self.btn_inv_complete)
        inv_action_row.addWidget(self.btn_inv_confirm)
        inv_action_row.addWidget(self.btn_inv_refute)
        inv_action_row.addWidget(self.btn_inv_verify)
        inv_action_row.addWidget(self.btn_inv_close)

        inv_layout.addLayout(inv_action_row)


        self.investigation_text = QTextEdit()
        self.investigation_text.setReadOnly(True)
        self.investigation_text.setFont(QFont("Consolas", 10))
        self.investigation_text.setStyleSheet("background-color: #0F172A; color: #F8FAFC; border: 1px solid #334155; padding: 10px;")
        inv_layout.addWidget(self.investigation_text, 1)

        # Tab 6: Raw Output Console
        self.raw_output_text = QTextEdit()
        self.raw_output_text.setReadOnly(True)
        self.raw_output_text.setFont(QFont("Consolas", 10))
        self.raw_output_text.setStyleSheet("background-color: #0F172A; color: #E2E8F0; border: none; padding: 10px;")

        # Tab 7: Incident Knowledge & Remediation Intelligence (Sub-Phase 6J)
        knowledge_widget = QWidget()
        kn_layout = QVBoxLayout(knowledge_widget)
        kn_layout.setContentsMargins(8, 8, 8, 8)
        kn_layout.setSpacing(6)

        kn_action_row = QHBoxLayout()
        kn_action_row.setSpacing(6)

        self.btn_kn_search = QPushButton("Search Knowledge")
        self.btn_kn_search.setStyleSheet(act_btn_style)
        self.btn_kn_search.clicked.connect(self._on_search_knowledge_clicked)

        self.btn_kn_capture = QPushButton("Capture Case as Knowledge")
        self.btn_kn_capture.setStyleSheet(act_btn_style)
        self.btn_kn_capture.clicked.connect(self._on_capture_case_knowledge_clicked)

        self.btn_kn_view = QPushButton("View Pattern")
        self.btn_kn_view.setStyleSheet(act_btn_style)
        self.btn_kn_view.clicked.connect(self._on_view_pattern_clicked)

        self.btn_kn_import = QPushButton("Import Knowledge")
        self.btn_kn_import.setStyleSheet(act_btn_style)
        self.btn_kn_import.clicked.connect(self._on_import_knowledge_clicked)

        self.btn_kn_export = QPushButton("Export Knowledge")
        self.btn_kn_export.setStyleSheet(act_btn_style)
        self.btn_kn_export.clicked.connect(self._on_export_knowledge_clicked)

        kn_action_row.addWidget(self.btn_kn_search)
        kn_action_row.addWidget(self.btn_kn_capture)
        kn_action_row.addWidget(self.btn_kn_view)
        kn_action_row.addWidget(self.btn_kn_import)
        kn_action_row.addWidget(self.btn_kn_export)
        kn_layout.addLayout(kn_action_row)

        self.knowledge_text = QTextEdit()
        self.knowledge_text.setReadOnly(True)
        self.knowledge_text.setFont(QFont("Consolas", 10))
        self.knowledge_text.setStyleSheet("background-color: #0F172A; color: #F8FAFC; border: 1px solid #334155; padding: 10px;")
        kn_layout.addWidget(self.knowledge_text, 1)

        # Tab 2.5: Curl-Style HTTP Diagnostic
        self.curl_http_text = QTextEdit()
        self.curl_http_text.setReadOnly(True)
        self.curl_http_text.setFont(QFont("Consolas", 10))
        self.curl_http_text.setStyleSheet("background-color: #0F172A; color: #F8FAFC; border: 1px solid #334155; padding: 10px;")

        self.tabs.addTab(self.incident_overview_text, "Incident Overview")
        self.tabs.addTab(investigation_widget, "Incident Investigation")
        self.tabs.addTab(knowledge_widget, "Incident Knowledge")
        self.tabs.addTab(self.curl_http_text, "HTTP Diagnostic")
        self.tabs.addTab(timeline_widget, "Incident Timeline")
        self.tabs.addTab(self.deep_dns_text, "DNS Deep Analysis")
        self.tabs.addTab(self.historical_text, "Historical Comparison")
        self.tabs.addTab(self.findings_text, "Findings & Recommendations")
        self.tabs.addTab(self.metrics_text, "Structured Metrics")
        self.tabs.addTab(self.raw_output_text, "Raw Output")




        tabs_layout.addWidget(self.tabs)
        splitter.addWidget(tabs_frame)

        splitter.setSizes([540, 580])
        main_layout.addWidget(splitter, 1)

        # -------------------------------------------------------------
        # Status Bar & Developer Branding
        # -------------------------------------------------------------
        self.statusBar().setStyleSheet("color: #64748B; background-color: #0F172A;")
        self.statusBar().showMessage("NetDiagPro Phase 6 Incident Diagnostic Engine — Ready")

        dev_branding_lbl = QLabel("Developed by: Vivek Nigam")
        dev_branding_lbl.setFont(QFont("Segoe UI", 9))
        dev_branding_lbl.setStyleSheet("color: #94A3B8; padding-right: 10px; border: none;")
        self.statusBar().addPermanentWidget(dev_branding_lbl)


    def _new_session(self):
        target_in = self.target_input.text().strip() if hasattr(self, 'target_input') else ""
        profile = self.profile_combo.currentText() if hasattr(self, 'profile_combo') else "Standard"
        self.current_session = self.engine.create_session(target_in, profile=profile)
        self.current_comparison = None
        self.current_incident = None
        self.session_id_lbl.setText(f"Session: {self.current_session.session_id[:8]}...")
        self.session_id_lbl.setToolTip(f"Session ID: {self.current_session.session_id}\nCreated: {self.current_session.created_at}")
        self._clear_ui_results()
        self.statusBar().showMessage(f"Created new diagnostic session: {self.current_session.session_id}")

    def _clear_session(self):
        self._new_session()
        self.statusBar().showMessage("Diagnostic session cleared.")

    def _clear_ui_results(self):
        self.current_results.clear()
        self.current_analysis = None
        self.current_comparison = None
        self.current_incident = None
        self.timeline_events.clear()
        self.table.setRowCount(0)
        self.timeline_table.setRowCount(0)
        self.incident_overview_text.setText("Run a diagnostic session to generate cross-layer incident correlation & root-cause analysis.")
        self.deep_dns_text.setText("Run a diagnostic profile with Deep DNS enabled to view resolver comparison & DNSSEC evidence.")
        self.findings_text.clear()
        self.metrics_text.clear()
        self.raw_output_text.clear()
        self.historical_text.setText("No previous comparable session available.")

        self.health_score_lbl.setText("HEALTH SCORES — Network: -- | CDN: -- | OTT: --")
        self.health_score_lbl.setStyleSheet("color: #94A3B8;")
        self.status_badge_lbl.setText("[ READY ]")
        self.status_badge_lbl.setStyleSheet("color: #94A3B8; background-color: #334155; padding: 4px 10px; border-radius: 4px;")
        self.primary_finding_lbl.setText("Run a diagnostic test to generate correlated findings and root-cause analysis.")
        self.progress_counter_lbl.setText("Diagnostic Progress: 0 / 0")

        for btn in (self.export_html_btn, self.export_pdf_btn, self.export_json_btn, self.open_folder_btn):
            btn.setEnabled(False)

    @Slot(int)
    def _on_profile_changed(self, index: int):
        profile = self.profile_combo.currentText()
        if self.current_session:
            self.current_session.profile = profile

        if profile == "Standard":
            for _, chk in self.checkboxes:
                chk.setChecked(False)
                chk.setEnabled(False)
        elif profile == "Advanced":
            for name, chk in self.checkboxes:
                if name == "segment_sampling":
                    chk.setChecked(False)
                else:
                    chk.setChecked(True)
                chk.setEnabled(False)
        elif profile in ["WEB/CDN", "Web/CDN"]:
            for name, chk in self.checkboxes:
                chk.setChecked(name in ["deep_dns", "dns_resolver_comparison", "advanced_http", "cdn_detection", "cache_analysis", "route_quality"])
                chk.setEnabled(False)
        elif profile == "OTT":
            for name, chk in self.checkboxes:
                chk.setChecked(name in ["deep_dns", "dns_resolver_comparison", "cdn_detection", "ott_manifest"])
                chk.setEnabled(False)
        elif profile == "SECURITY":
            for name, chk in self.checkboxes:
                chk.setChecked(name in ["deep_dns", "dns_resolver_comparison", "tls_security", "advanced_http", "waf_indicators", "proxy"])
                chk.setEnabled(False)
        elif profile == "Custom":
            for _, chk in self.checkboxes:
                chk.setEnabled(True)

    @Slot()
    def _start_diagnostic(self):
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Invalid Input", "Please enter a target IP address, domain name, or URL.")
            return

        if not self.current_session or self.current_session.status not in [SessionStatus.CREATED, SessionStatus.COMPLETED, SessionStatus.CANCELLED, SessionStatus.FAILED]:
            self._new_session()
        elif self.current_session.status != SessionStatus.CREATED:
            self._new_session()

        profile = self.profile_combo.currentText()
        custom_flags = {key: chk.isChecked() for key, chk in self.checkboxes} if profile == "Custom" else None

        self.current_session.target_input = target
        self.current_session.profile = profile
        self.current_session.start()

        self._clear_ui_results()

        self.run_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.target_input.setEnabled(False)
        self.new_session_btn.setEnabled(False)
        self.clear_session_btn.setEnabled(False)
        self.progress_frame.setVisible(True)
        self.progress_bar.setValue(0)
        self.status_label.setText(f"Starting diagnostics for '{target}' ({profile} Profile)...")

        self.worker = DiagnosticWorker(target, profile=profile, custom_tests=custom_flags)
        self.worker.step_started.connect(self._on_step_started)
        self.worker.step_completed.connect(self._on_step_completed)
        self.worker.diagnostic_finished.connect(self._on_diagnostic_finished)
        self.worker.error_occurred.connect(self._on_worker_error)
        self.worker.timeline_event.connect(self._on_timeline_event)
        self.worker.start()

    @Slot()
    def _cancel_diagnostic(self):
        if self.worker and self.worker.isRunning():
            logger.info("User clicked Cancel Diagnostic button. Requesting safe abort...")
            self.cancel_btn.setEnabled(False)
            self.status_label.setText("Cancellation requested... Aborting active diagnostic tasks cleanly.")
            self.statusBar().showMessage("Cancellation requested by user...")
            self.worker.cancel()
            c_evt = DiagnosticTimelineEvent(
                session_id=self.current_session.session_id if self.current_session else "",
                event_type=EventType.CANCELLATION_REQUESTED,
                severity=EventSeverity.WARNING,
                message="User triggered diagnostic session cancellation request."
            )
            self._on_timeline_event(c_evt)

    @Slot(object)
    def _on_timeline_event(self, evt: DiagnosticTimelineEvent):
        if not isinstance(evt, DiagnosticTimelineEvent):
            return

        if self.current_session:
            self.current_session.add_timeline_event(evt)

        self.timeline_events.append(evt)
        self._add_event_to_timeline_table(evt)

    def _add_event_to_timeline_table(self, evt: DiagnosticTimelineEvent):
        sev_str = evt.severity.value if isinstance(evt.severity, EventSeverity) else str(evt.severity)
        if self.timeline_filter_mode == "ERRORS" and sev_str != "ERROR":
            return
        if self.timeline_filter_mode == "WARNINGS" and sev_str not in ["WARNING", "ERROR"]:
            return

        if self.timeline_search_query:
            query = self.timeline_search_query.lower()
            combined_txt = f"{evt.timestamp} {sev_str} {evt.event_type} {evt.test_name} {evt.message}".lower()
            if query not in combined_txt:
                return

        row = self.timeline_table.rowCount()
        self.timeline_table.insertRow(row)

        item_ts = QTableWidgetItem(evt.timestamp)
        item_ts.setForeground(QColor("#94A3B8"))

        item_sev = QTableWidgetItem(sev_str)
        item_sev.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        if sev_str == "SUCCESS":
            item_sev.setForeground(QColor("#10B981"))
        elif sev_str == "WARNING":
            item_sev.setForeground(QColor("#F59E0B"))
        elif sev_str == "ERROR":
            item_sev.setForeground(QColor("#EF4444"))
        else:
            item_sev.setForeground(QColor("#38BDF8"))

        e_type_str = evt.event_type.value if isinstance(evt.event_type, EventType) else str(evt.event_type)
        item_type = QTableWidgetItem(e_type_str)
        item_type.setForeground(QColor("#E2E8F0"))

        item_name = QTableWidgetItem(evt.test_name or "System")
        item_name.setForeground(QColor("#F8FAFC"))

        dur_txt = f" ({evt.duration:.2f}s)" if evt.duration > 0 else ""
        item_msg = QTableWidgetItem(f"{evt.message}{dur_txt}")
        item_msg.setForeground(QColor("#CBD5E1"))

        self.timeline_table.setItem(row, 0, item_ts)
        self.timeline_table.setItem(row, 1, item_sev)
        self.timeline_table.setItem(row, 2, item_type)
        self.timeline_table.setItem(row, 3, item_name)
        self.timeline_table.setItem(row, 4, item_msg)

        self.timeline_table.scrollToBottom()

    def _refresh_timeline_table(self):
        self.timeline_table.setRowCount(0)
        for evt in self.timeline_events:
            self._add_event_to_timeline_table(evt)

    def _set_timeline_filter(self, mode: str):
        self.timeline_filter_mode = mode
        self.btn_filter_all.setStyleSheet("QPushButton { background-color: " + ("#0284C7" if mode == "ALL" else "#0F172A") + "; color: #FFFFFF; border: 1px solid #38BDF8; border-radius: 4px; padding: 4px 10px; font-size: 9pt; }")
        self.btn_filter_err.setStyleSheet("QPushButton { background-color: " + ("#EF4444" if mode == "ERRORS" else "#0F172A") + "; color: #FFFFFF; border: 1px solid #EF4444; border-radius: 4px; padding: 4px 10px; font-size: 9pt; }")
        self.btn_filter_warn.setStyleSheet("QPushButton { background-color: " + ("#F59E0B" if mode == "WARNINGS" else "#0F172A") + "; color: #FFFFFF; border: 1px solid #F59E0B; border-radius: 4px; padding: 4px 10px; font-size: 9pt; }")
        self._refresh_timeline_table()

    def _on_timeline_search_changed(self, text: str):
        self.timeline_search_query = text.strip()
        self._refresh_timeline_table()

    @Slot(str)
    def _on_step_started(self, test_name: str):
        self.status_label.setText(f"Running {test_name}...")
        self.statusBar().showMessage(f"Executing diagnostic module: {test_name}")

    @Slot(object)
    def _on_step_completed(self, result: TestResult):
        self.current_results.append(result)

        row = self.table.rowCount()
        self.table.insertRow(row)

        item_name = QTableWidgetItem(result.test_name)
        item_name.setForeground(QColor("#F8FAFC"))

        item_status = QTableWidgetItem(result.status.value)
        item_status.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        if result.status == TestStatus.PASS:
            item_status.setForeground(QColor("#10B981"))
        elif result.status == TestStatus.WARNING:
            item_status.setForeground(QColor("#F59E0B"))
        elif result.status == TestStatus.FAILED:
            item_status.setForeground(QColor("#EF4444"))
        else:
            item_status.setForeground(QColor("#9CA3AF"))

        item_dur = QTableWidgetItem(f"{result.duration:.2f} s")
        item_dur.setForeground(QColor("#94A3B8"))

        item_sum = QTableWidgetItem(result.summary)
        item_sum.setForeground(QColor("#E2E8F0"))

        self.table.setItem(row, 0, item_name)
        self.table.setItem(row, 1, item_status)
        self.table.setItem(row, 2, item_dur)
        self.table.setItem(row, 3, item_sum)

        completed_cnt = len(self.current_results)
        self.progress_bar.setValue(completed_cnt)
        self.progress_counter_lbl.setText(f"Diagnostic Progress: {completed_cnt} Completed")

    @Slot(list)
    def _on_diagnostic_finished(self, results: list):
        self.run_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.target_input.setEnabled(True)
        self.new_session_btn.setEnabled(True)
        self.clear_session_btn.setEnabled(True)

        was_cancelled = self.worker and self.worker.cancel_event.is_set()
        self.status_label.setText("Diagnostic suite finished. Running Intelligent Incident Correlation...")

        self.current_analysis = self.engine.analyze_results(self.current_results)

        if self.current_session:
            if was_cancelled:
                self.current_session.cancel()
                self.current_session.test_results = self.current_results
                self.current_session.analysis = self.current_analysis
            else:
                self.current_session.complete(self.current_results, self.current_analysis)

            try:
                self.current_comparison = self.engine.compare_historical_session(
                    self.current_session,
                    event_callback=self._on_timeline_event
                )
            except Exception as comp_err:
                logger.warning(f"Historical comparison error: {comp_err}")
                self.current_comparison = None

        # Sub-Phase 6F Incident Correlation Engine Call
        try:
            self.current_incident = self.engine.analyze_incident(
                results=self.current_results,
                analysis=self.current_analysis,
                historical_comparison=self.current_comparison,
                timeline_events=self.timeline_events,
                event_callback=self._on_timeline_event
            )
        except Exception as inc_err:
            logger.warning(f"Incident correlation error: {inc_err}")
            self.current_incident = None

        # Sub-Phase 6G Root Cause Intelligence Engine Call
        try:
            self.current_rci = self.engine.analyze_root_cause_intelligence(
                assessment=self.current_incident,
                analysis=self.current_analysis,
                results=self.current_results,
                historical_comparison=self.current_comparison,
                timeline_events=self.timeline_events,
                event_callback=self._on_timeline_event
            )
        except Exception as rci_err:
            logger.warning(f"Root cause intelligence error: {rci_err}")
            self.current_rci = None


        # Update Analysis Summary Card
        score = self.current_analysis.health_score
        status_str = self.current_analysis.overall_status
        sub = self.current_analysis.sub_scores or {}

        net_s = sub.get("network_health_score", score)
        cdn_s = sub.get("cdn_delivery_score", 100)
        ott_s = sub.get("ott_manifest_score", 100)

        self.health_score_lbl.setText(f"HEALTH SCORES — Network: {net_s} | CDN: {cdn_s} | OTT: {ott_s}")

        if was_cancelled:
            self.status_badge_lbl.setText("[ CANCELLED ]")
            self.status_badge_lbl.setStyleSheet("color: #F59E0B; background-color: #78350F; padding: 4px 10px; border-radius: 4px;")
            self.primary_finding_lbl.setText("PRIMARY FINDING: Diagnostic session was cancelled by user before all test modules completed.")
        elif score >= 90:
            self.health_score_lbl.setStyleSheet("color: #10B981;")
            self.status_badge_lbl.setText("[ HEALTHY ]")
            self.status_badge_lbl.setStyleSheet("color: #10B981; background-color: #064E3B; padding: 4px 10px; border-radius: 4px;")
        elif score >= 70:
            self.health_score_lbl.setStyleSheet("color: #F59E0B;")
            self.status_badge_lbl.setText("[ DEGRADED ]")
            self.status_badge_lbl.setStyleSheet("color: #F59E0B; background-color: #78350F; padding: 4px 10px; border-radius: 4px;")
        else:
            self.health_score_lbl.setStyleSheet("color: #EF4444;")
            self.status_badge_lbl.setText("[ FAULTY ]")
            self.status_badge_lbl.setStyleSheet("color: #EF4444; background-color: #7F1D1D; padding: 4px 10px; border-radius: 4px;")

        if not was_cancelled:
            if self.current_incident and self.current_incident.title:
                inc_title = self.current_incident.title
                inc_sev = self.current_incident.severity.value
                self.primary_finding_lbl.setText(f"INCIDENT ASSESSMENT: {inc_title} ({inc_sev} Severity)\n{self.current_incident.primary_root_cause.explanation if self.current_incident.primary_root_cause else ''}")
            elif self.current_analysis.primary_finding:
                pf = self.current_analysis.primary_finding
                self.primary_finding_lbl.setText(f"PRIMARY FINDING: {pf.title} ({pf.severity.value} Severity)\n{pf.inference.statement if pf.inference else ''}")
            else:
                self.primary_finding_lbl.setText("PRIMARY FINDING: None — All diagnostic tests passed cleanly with optimal network reachability.")

        # Sub-Phase 6H Production Incident Investigation Call
        try:
            sess_id = self.current_session.session_id if self.current_session else "STANDALONE"
            self.current_investigation = self.engine.create_incident_investigation(
                session_id=sess_id,
                results=self.current_results,
                analysis=self.current_analysis,
                historical_comparison=self.current_comparison,
                incident=self.current_incident,
                rci=self.current_rci
            )
        except Exception as inv_err:
            logger.warning(f"Incident investigation creation error: {inv_err}")
            self.current_investigation = None

        self._render_incident_overview_tab()
        self._render_investigation_tab()
        self._render_findings_tab()
        self._render_deep_dns_tab()
        self._render_historical_tab()

        # Sub-Phase 6J Knowledge Base similarity search & recommendation generation
        try:
            self.current_similar_matches = self.engine.find_similar_incidents(
                results=self.current_results,
                analysis=self.current_analysis,
                incident=self.current_incident,
                rci=self.current_rci
            )
            self.current_knowledge_recommendations = self.engine.generate_knowledge_recommendations(
                results=self.current_results,
                analysis=self.current_analysis,
                incident=self.current_incident,
                rci=self.current_rci,
                similar_matches=self.current_similar_matches
            )
        except Exception as k_err:
            logger.warning(f"Knowledge intelligence error: {k_err}")
            self.current_similar_matches = []
            self.current_knowledge_recommendations = []

        self._render_knowledge_tab()
        self._render_curl_http_tab()

        for btn in (self.export_html_btn, self.export_pdf_btn, self.export_json_btn, self.open_folder_btn):
            btn.setEnabled(True)


        self.progress_frame.setVisible(False)
        if was_cancelled:
            self.statusBar().showMessage(f"Diagnostic session {self.current_session.session_id[:8]} CANCELLED by user.")
        else:
            self.statusBar().showMessage(f"Session {self.current_session.session_id[:8]} completed: Health Score {score}/100 ({status_str})")

    @Slot(str)
    def _on_worker_error(self, error_msg: str):
        self.run_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.target_input.setEnabled(True)
        self.new_session_btn.setEnabled(True)
        self.clear_session_btn.setEnabled(True)
        self.progress_frame.setVisible(False)
        if self.current_session:
            self.current_session.fail(error_msg)
        QMessageBox.critical(self, "Execution Error", f"Diagnostic engine encountered an unhandled error:\n{error_msg}")
        self.statusBar().showMessage("Diagnostic execution error")

    def _render_incident_overview_tab(self):
        if not self.current_incident:
            self.incident_overview_text.setText("Run a diagnostic profile to generate cross-layer incident correlation & root-cause intelligence.")
            return

        inc = self.current_incident
        rci = self.current_rci

        lines = ["=== SUB-PHASE 6G ADVANCED ROOT-CAUSE & EXPLAINABLE INTELLIGENCE ==="]
        lines.append(f"Incident ID: {inc.incident_id}")
        lines.append(f"Timestamp: {inc.timestamp}")
        lines.append(f"Severity: {inc.severity.value}")
        lines.append(f"Health Score: {inc.health_score}/100")
        lines.append(f"Primary Category: {inc.primary_category.value}")
        lines.append(f"Primary Root Cause: {inc.title}")
        lines.append(f"Confidence Level: {rci.primary_confidence if rci else inc.confidence}")
        lines.append(f"Affected Layers: {', '.join(inc.affected_layers)}\n")

        if rci and rci.explanation:
            expl = rci.explanation
            lines.append("--- WHY THIS ROOT CAUSE WAS SELECTED ---")
            lines.append(f"{expl.get('why_selected', '')}\n")

            if expl.get("confidence_factors"):
                lines.append("--- CONFIDENCE FACTORS ---")
                for f in expl.get("confidence_factors", []):
                    lines.append(f"  {f}")
                lines.append("")

            if expl.get("supporting_evidence"):
                lines.append(f"--- SUPPORTING EVIDENCE ({len(expl['supporting_evidence'])} items) ---")
                for e in expl["supporting_evidence"]:
                    lines.append(f"  ✔ [{e.get('source_test', 'Module')}] {e.get('observed_value', e.get('summary', ''))}")
                lines.append("")

            if expl.get("contradicting_evidence"):
                lines.append(f"--- CONTRADICTING EVIDENCE ({len(expl['contradicting_evidence'])} items) ---")
                for e in expl["contradicting_evidence"]:
                    lines.append(f"  ✖ [{e.get('source_test', 'Module')}] {e.get('observed_value', e.get('summary', ''))}")
                lines.append("  (Note: Contradiction engine evaluated conflicting evidence to prevent overclaiming.)\n")

        # Causal Chain Visualization
        if rci and rci.causal_edges:
            lines.append("--- CAUSAL DEPENDENCY CHAIN ---")
            for edge in rci.causal_edges:
                rel = edge.get("relationship", "CORRELATES_WITH")
                exp = edge.get("explanation", "")
                lines.append(f"  [{edge.get('source_node')}]  ──({rel})──→  [{edge.get('target_node')}]")
                if exp:
                    lines.append(f"     Reason: {exp}")
            lines.append("")

        # Prioritized Remediation Plan
        if rci and rci.remediation_plan:
            lines.append("--- PRIORITIZED REMEDIATION PLAN ---")
            for step in rci.remediation_plan:
                lines.append(f"[{step.get('priority', 'P2')}] {step.get('action', '')}")
                lines.append(f"     Reason: {step.get('reason', '')}")
                lines.append(f"     Expected Effect: {step.get('expected_effect', '')}")
                lines.append(f"     Verification: {step.get('verification_step', '')}\n")

        # Incident Narrative
        if rci and rci.incident_narrative:
            lines.append("--- EXPLAINABLE INCIDENT NARRATIVE ---")
            lines.append(rci.incident_narrative)
            lines.append("")

        if rci and rci.limitations:
            lines.append("--- DIAGNOSTIC LIMITATIONS & BOUNDARIES ---")
            for lim in rci.limitations:
                lines.append(f" • {lim}")

        self.incident_overview_text.setText("\n".join(lines))

    def _render_investigation_tab(self):
        if not self.current_investigation:
            self.investigation_text.setText("Run a diagnostic session to initialize the Production Incident Investigation Workspace.")
            return

        inv = self.current_investigation
        st_val = inv.state.value if hasattr(inv.state, "value") else str(inv.state)

        lines = ["=== PRODUCTION INCIDENT INVESTIGATION WORKSPACE ==="]
        lines.append(f"Investigation ID : {inv.investigation_id}")
        lines.append(f"Session ID       : {inv.session_id}")
        lines.append(f"State            : [ {st_val} ]")
        lines.append(f"Confidence Level : {inv.confidence}")
        lines.append(f"Verification     : {inv.verification_status}")
        lines.append(f"Started At       : {inv.started_at}")
        lines.append(f"Last Updated     : {inv.updated_at}\n")

        # Primary Cause Box
        if inv.primary_root_cause:
            prc = inv.primary_root_cause
            title_str = prc.get("title", "Unknown Cause") if isinstance(prc, dict) else str(prc)
            cat_str = prc.get("category", "GENERAL") if isinstance(prc, dict) else "GENERAL"
            lines.append("--- PRIMARY ROOT CAUSE HYPOTHESIS ---")
            lines.append(f"Title   : {title_str}")
            lines.append(f"Category: {cat_str}\n")

        # Evidence Chain
        if inv.evidence:
            lines.append(f"--- EVIDENCE CHAIN ({len(inv.evidence)} Items Collected) ---")
            for idx, ev in enumerate(inv.evidence, 1):
                ev_type = ev.evidence_type.value if hasattr(ev.evidence_type, "value") else str(ev.evidence_type)
                lines.append(f" {idx}. [{ev_type}] ({ev.source_test}) {ev.observation}")
                if ev.supports:
                    lines.append(f"    Supports   : {', '.join(ev.supports)}")
                if ev.contradicts:
                    lines.append(f"    Contradicts: {', '.join(ev.contradicts)}")
            lines.append("")

        # Recommended Investigation Checklist
        if inv.investigation_steps:
            lines.append("--- RECOMMENDED INVESTIGATION CHECKLIST ---")
            for step in inv.investigation_steps:
                st_icon = "✔" if step.status == "COMPLETED" else ("▶" if step.status == "IN_PROGRESS" else "⏳")
                lines.append(f" {st_icon} [{step.priority}] Step {step.sequence}: {step.title} [{step.status}]")
                lines.append(f"     Description : {step.description}")
                lines.append(f"     Reason      : {step.reason}")
                lines.append(f"     Verification: {step.verification_method}\n")

        # Case Management Section if active case exists
        if self.current_case:
            c = self.current_case
            c_st = c.state.value if hasattr(c.state, "value") else str(c.state)
            lines.append("\n=== ACTIVE INCIDENT CASE MANAGEMENT ===")
            lines.append(f"Case Title   : {c.title}")
            lines.append(f"Case ID      : {c.case_id}")
            lines.append(f"Target       : {c.target}")
            lines.append(f"Severity     : {c.severity}")
            lines.append(f"State        : [{c_st}]")
            lines.append(f"Owner        : {c.owner}")
            lines.append(f"Created At   : {c.created_at}")
            lines.append(f"Updated At   : {c.updated_at}\n")

            if c.evidence_items:
                lines.append(f"--- CASE EVIDENCE REGISTRY ({len(c.evidence_items)} Items Registered) ---")
                for idx, ev in enumerate(c.evidence_items, 1):
                    e_type = ev.evidence_type.value if hasattr(ev.evidence_type, "value") else str(ev.evidence_type)
                    lines.append(f" {idx}. [{ev.timestamp}] [{e_type}] ({ev.source}) {ev.title} - {ev.description}")
                lines.append("")

            if c.audit_events:
                lines.append(f"--- IMMUTABLE AUDIT TRAIL ({len(c.audit_events)} Events Logged) ---")
                for idx, a in enumerate(c.audit_events, 1):
                    a_type = a.event_type.value if hasattr(a.event_type, "value") else str(a.event_type)
                    lines.append(f" {idx}. [{a.timestamp}] [{a_type}] Actor: {a.actor} -> {a.message}")
                lines.append(f"Created At   : {c.created_at}")

        self.investigation_text.setText("\n".join(lines))

    def _render_curl_http_tab(self):
        curl_res_item = None
        for r in self.current_results:
            r_metrics = getattr(r, "metrics", {}) or {}
            r_data = getattr(r, "data", {}) or {}
            if r.test_name == "Curl-Style HTTP Diagnostic" or "http_diagnostic" in r_metrics or "http_diagnostic" in r_data:
                curl_res_item = r
                break

        if not curl_res_item:
            self.curl_http_text.setText("Run a diagnostic session to view Curl-Style HTTP Diagnostic trace & timing breakdown.\n\nNote: Ensure a profile containing HTTP Diagnostic (e.g. Advanced, WEB/CDN, SECURITY, or Custom) is selected.")
            return

        metrics_dict = getattr(curl_res_item, "metrics", {}) or {}
        data_dict = getattr(curl_res_item, "data", {}) or {}
        diag = metrics_dict.get("http_diagnostic") or data_dict.get("http_diagnostic") or metrics_dict or data_dict

        lines = ["=== CURL-STYLE HTTP DIAGNOSTIC TELEMETRY ==="]
        lines.append(f"Request URL:  {diag.get('request_url', 'N/A')}")
        lines.append(f"Final URL:    {diag.get('final_url', 'N/A')}")
        lines.append(f"Method:       {diag.get('method', 'GET')}")
        lines.append(f"Status Code:  {diag.get('status_code', 0)} {diag.get('reason', '')}")
        lines.append(f"HTTP Version: {diag.get('http_version', 'HTTP/1.1')}")
        lines.append(f"IP Version:   {diag.get('ip_version', 'N/A')} (Resolved: {diag.get('resolved_ip', 'N/A')})")
        lines.append(f"Result:       {'SUCCESS' if diag.get('is_success') else 'FAILED'}\n")

        timing = diag.get("timing", {})
        if isinstance(timing, dict):
            lines.append("--- MILLISECOND TIMING BREAKDOWN (curl -w) ---")
            lines.append(f"  DNS Lookup:       {timing.get('dns_ms', 'N/A')} ms" if timing.get('dns_ms') is not None else "  DNS Lookup:       N/A")
            lines.append(f"  TCP Connect:      {timing.get('tcp_ms', 'N/A')} ms" if timing.get('tcp_ms') is not None else "  TCP Connect:      N/A")
            lines.append(f"  TLS Handshake:    {timing.get('tls_ms', 'N/A')} ms" if timing.get('tls_ms') is not None else "  TLS Handshake:    N/A")
            lines.append(f"  TTFB:             {timing.get('ttfb_ms', 'N/A')} ms" if timing.get('ttfb_ms') is not None else "  TTFB:             N/A")
            lines.append(f"  Transfer:         {timing.get('transfer_ms', 'N/A')} ms" if timing.get('transfer_ms') is not None else "  Transfer:         N/A")
            lines.append(f"  Total Duration:   {timing.get('total_ms', 0.0)} ms\n")

        redirs = diag.get("redirect_chain", [])
        if redirs:
            lines.append(f"--- REDIRECT CHAIN ({len(redirs)} redirects) ---")
            for rstep in redirs:
                if isinstance(rstep, dict):
                    lines.append(f"  Redirect #{rstep.get('step_index')}: [{rstep.get('status_code')}] {rstep.get('from_url')} --> {rstep.get('to_url')} ({rstep.get('latency_ms')} ms)")
            lines.append("")

        req_hdrs = diag.get("request_headers", {})
        if req_hdrs:
            lines.append("--- REQUEST HEADERS ---")
            for hk, hv in req_hdrs.items():
                lines.append(f"  {hk}: {hv}")
            lines.append("")

        resp_hdrs = diag.get("response_headers", {})
        if resp_hdrs:
            lines.append("--- RESPONSE HEADERS ---")
            for hk, hv in resp_hdrs.items():
                lines.append(f"  {hk}: {hv}")
            lines.append("")

        lines.append("--- VERBOSE CONNECTION TRACE (curl -v) ---")
        trace_logs = diag.get("trace_log", [])
        if trace_logs:
            for tr_line in trace_logs:
                lines.append(tr_line)
        elif curl_res_item.raw_output:
            lines.append(curl_res_item.raw_output)

        self.curl_http_text.setText("\n".join(lines))



    def _on_start_investigation_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        try:
            self.engine.advance_investigation(self.current_investigation, InvestigationState.INVESTIGATING, "Operator started investigation.")
            if self.current_case:
                from models.audit_models import AuditEventType
                self.engine.case_repo.add_audit_event(self.current_case, AuditEventType.INVESTIGATION_STARTED, "Started investigation.")
            self._render_investigation_tab()
            self.statusBar().showMessage(f"Investigation {self.current_investigation.investigation_id} state advanced to INVESTIGATING.")
        except ValueError as err:
            QMessageBox.warning(self, "Invalid Transition", str(err))

    def _on_next_check_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        from analyzers.investigation_engine import InvestigationDecisionEngine
        step = InvestigationDecisionEngine.get_next_recommended_step(self.current_investigation)
        if step:
            step.status = "IN_PROGRESS"
            if self.current_investigation.state == InvestigationState.INVESTIGATING:
                try:
                    self.engine.advance_investigation(self.current_investigation, InvestigationState.EVIDENCE_COLLECTED, f"Next check selected: {step.title}")
                except Exception:
                    pass
            self._render_investigation_tab()
            self.statusBar().showMessage(f"Next recommended check selected: [{step.priority}] {step.title}")
        else:
            QMessageBox.information(self, "All Steps In Progress/Complete", "All recommended investigation steps have been initiated or completed.")

    def _on_mark_step_complete_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        completed_any = False
        step_title = ""
        for step in self.current_investigation.investigation_steps:
            if step.status in ["IN_PROGRESS", "PENDING"]:
                step.status = "COMPLETED"
                step_title = step.title
                completed_any = True
                break
        if completed_any:
            if self.current_investigation.state in [InvestigationState.INVESTIGATING, InvestigationState.EVIDENCE_COLLECTED]:
                try:
                    self.engine.advance_investigation(self.current_investigation, InvestigationState.ROOT_CAUSE_IDENTIFIED, "Step marked complete.")
                except Exception:
                    pass
            if self.current_case:
                from models.audit_models import AuditEventType
                self.engine.case_repo.add_audit_event(self.current_case, AuditEventType.INVESTIGATION_STEP_COMPLETED, f"Completed step: {step_title}")
            self._render_investigation_tab()
            self.statusBar().showMessage("Investigation step marked COMPLETED.")
        else:
            QMessageBox.information(self, "No Active Step", "No pending or in-progress investigation step to mark complete.")

    def _on_confirm_root_cause_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        try:
            self.engine.advance_investigation(self.current_investigation, InvestigationState.REMEDIATION_IN_PROGRESS, "Operator confirmed primary root-cause hypothesis.")
            if self.current_case:
                from models.audit_models import AuditEventType
                self.current_case.state = InvestigationState.REMEDIATION_IN_PROGRESS
                self.engine.case_repo.add_audit_event(self.current_case, AuditEventType.ROOT_CAUSE_CONFIRMED, "Confirmed root cause hypothesis.")
            self._render_investigation_tab()
            self.statusBar().showMessage("Root cause confirmed! State advanced to REMEDIATION_IN_PROGRESS.")
        except ValueError as err:
            QMessageBox.warning(self, "Invalid Transition", str(err))

    def _on_refute_root_cause_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        try:
            self.engine.advance_investigation(self.current_investigation, InvestigationState.CLOSED, "Operator refuted primary root-cause hypothesis.")
            self.current_investigation.verification_status = "REFUTED"
            if self.current_case:
                from models.audit_models import AuditEventType
                self.current_case.state = InvestigationState.CLOSED
                self.engine.case_repo.add_audit_event(self.current_case, AuditEventType.ROOT_CAUSE_REFUTED, "Refuted root cause hypothesis.")
            self._render_investigation_tab()
            self.statusBar().showMessage("Root cause refuted. Investigation CLOSED.")
        except ValueError as err:
            QMessageBox.warning(self, "Invalid Transition", str(err))

    def _on_start_verification_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        try:
            if self.current_investigation.state in [InvestigationState.REMEDIATION_IN_PROGRESS, InvestigationState.ROOT_CAUSE_IDENTIFIED, InvestigationState.EVIDENCE_COLLECTED, InvestigationState.INVESTIGATING]:
                try:
                    self.engine.advance_investigation(self.current_investigation, InvestigationState.VERIFICATION_REQUIRED, "Operator requested post-remediation verification.")
                except Exception:
                    pass
            ver_res = self.engine.verify_investigation(
                investigation=self.current_investigation,
                post_results=self.current_results,
                post_analysis=self.current_analysis,
                post_comparison=self.current_comparison
            )
            if self.current_case:
                from models.audit_models import AuditEventType
                st_ev = AuditEventType.CASE_VERIFIED if ver_res.get("is_confirmed") else AuditEventType.VERIFICATION_COMPLETED
                self.engine.case_repo.add_audit_event(self.current_case, st_ev, f"Verification result: {ver_res['verification_status']}")
            self._render_investigation_tab()
            self.statusBar().showMessage(f"Verification complete: {ver_res['verification_status']}.")
        except Exception as err:
            QMessageBox.warning(self, "Verification Error", str(err))

    def _on_close_investigation_clicked(self):
        if not self.current_investigation:
            return
        from models.investigation_models import InvestigationState
        try:
            self.engine.advance_investigation(self.current_investigation, InvestigationState.CLOSED, "Operator closed investigation workspace.")
            if self.current_case:
                from models.audit_models import AuditEventType
                self.current_case.state = InvestigationState.CLOSED
                self.engine.case_repo.add_audit_event(self.current_case, AuditEventType.CASE_CLOSED, "Case closed by operator.")
            self._render_investigation_tab()
            self.statusBar().showMessage(f"Investigation {self.current_investigation.investigation_id} CLOSED.")
        except ValueError as err:
            QMessageBox.warning(self, "Invalid Transition", str(err))

    def _on_new_case_clicked(self):
        target_str = self.target_input.text().strip() or "target"
        sess_id = self.current_session.session_id if self.current_session else ""
        title, ok = QInputDialog.getText(self, "New Incident Case", "Enter Incident Case Title:", QLineEdit.EchoMode.Normal, f"Incident for {target_str}")
        if ok and title:
            self.current_case = self.engine.create_incident_case(
                title=title,
                target=target_str,
                session_id=sess_id,
                severity="HIGH" if (self.current_analysis and self.current_analysis.health_score < 70) else "MEDIUM"
            )
            if self.current_results:
                self.engine.populate_case_evidence(
                    case=self.current_case,
                    results=self.current_results,
                    analysis=self.current_analysis,
                    historical_comparison=self.current_comparison,
                    incident=self.current_incident,
                    rci=self.current_rci,
                    timeline_events=self.timeline_events
                )
            self._render_investigation_tab()
            self.statusBar().showMessage(f"Created Incident Case {self.current_case.case_id[:8]}.")

    def _on_open_case_clicked(self):
        cases = self.engine.list_incident_cases()
        if not cases:
            QMessageBox.information(self, "No Saved Cases", "No saved incident cases found in repository.")
            return

        case_options = [f"[{c['state']}] {c['title']} ({c['target']}) - ID: {c['case_id'][:8]}" for c in cases]
        item_str, ok = QInputDialog.getItem(self, "Open Incident Case", "Select Incident Case to Open:", case_options, 0, False)
        if ok and item_str:
            idx = case_options.index(item_str)
            selected_id = cases[idx]["case_id"]
            loaded_case = self.engine.load_incident_case(selected_id)
            if loaded_case:
                self.current_case = loaded_case
                self._render_investigation_tab()
                self.statusBar().showMessage(f"Opened Incident Case {loaded_case.case_id[:8]}.")

    def _on_save_case_clicked(self):
        if not self.current_case:
            QMessageBox.warning(self, "No Active Case", "No active incident case. Click 'New Case' first.")
            return

        success = self.engine.save_incident_case(self.current_case, redact=self.redact_chk.isChecked())
        if success:
            QMessageBox.information(self, "Case Saved", f"Incident Case '{self.current_case.title}' saved to disk repository.")
            self.statusBar().showMessage(f"Saved Incident Case {self.current_case.case_id[:8]}.")
        else:
            QMessageBox.critical(self, "Save Failed", "Failed to save incident case to disk.")

    def _on_attach_session_clicked(self):
        if not self.current_case:
            QMessageBox.warning(self, "No Active Case", "No active incident case. Click 'New Case' first.")
            return
        if not self.current_session:
            QMessageBox.warning(self, "No Active Session", "No diagnostic session active to attach.")
            return

        self.engine.case_repo.attach_session(self.current_case, self.current_session.session_id)
        if self.current_results:
            self.engine.populate_case_evidence(
                case=self.current_case,
                results=self.current_results,
                analysis=self.current_analysis,
                historical_comparison=self.current_comparison,
                incident=self.current_incident,
                rci=self.current_rci,
                timeline_events=self.timeline_events
            )
        self._render_investigation_tab()
        self.statusBar().showMessage(f"Attached session {self.current_session.session_id[:8]} to case.")

    def _on_add_evidence_clicked(self):
        if not self.current_case:
            QMessageBox.warning(self, "No Active Case", "No active incident case. Click 'New Case' first.")
            return

        ev_title, ok1 = QInputDialog.getText(self, "Add Evidence Item", "Evidence Title:")
        if not ok1 or not ev_title:
            return
        ev_desc, ok2 = QInputDialog.getText(self, "Add Evidence Item", "Evidence Description / Telemetry:")
        if not ok2 or not ev_desc:
            return

        from models.evidence_models import EvidenceItem, EvidenceType
        item = EvidenceItem(
            case_id=self.current_case.case_id,
            evidence_type=EvidenceType.USER_NOTE,
            title=ev_title,
            description=ev_desc,
            source="Manual Operator Entry",
            severity="INFO",
            confidence="HIGH"
        )
        self.engine.case_repo.add_evidence(self.current_case, item)
        self._render_investigation_tab()
        self.statusBar().showMessage("Manual evidence item recorded.")

    def _on_add_note_clicked(self):
        if not self.current_case:
            QMessageBox.warning(self, "No Active Case", "No active incident case. Click 'New Case' first.")
            return

        note_txt, ok = QInputDialog.getText(self, "Add Operator Note", "Enter Note:")
        if ok and note_txt:
            from models.audit_models import AuditEventType
            self.engine.case_repo.add_audit_event(
                case=self.current_case,
                event_type=AuditEventType.NOTE_ADDED,
                message=f"Operator Note: {note_txt}"
            )
            self._render_investigation_tab()
            self.statusBar().showMessage("Operator note added to audit trail.")

    def _on_export_case_clicked(self):
        if not self.current_case:
            QMessageBox.warning(self, "No Active Case", "No active incident case. Click 'New Case' first.")
            return

        from reports.case_report import CaseReportGenerator
        redact = self.redact_chk.isChecked()
        statuses = CaseReportGenerator.generate_all_case_reports(self.current_case, include_sensitive_data=not redact)
        msg_lines = [f"Incident Case '{self.current_case.title}' exported successfully:"]
        for fmt, (ok, val) in statuses.items():
            if ok:
                msg_lines.append(f" • {fmt.upper()}: {os.path.basename(val)}")
            else:
                msg_lines.append(f" • {fmt.upper()} Failed: {val}")

        QMessageBox.information(self, "Case Export Package", "\n".join(msg_lines))
        self.statusBar().showMessage(f"Case package exported for {self.current_case.case_id[:8]}.")

    def _render_knowledge_tab(self):
        lines = []
        lines.append("=== INCIDENT KNOWLEDGE BASE & REMEDIATION INTELLIGENCE ===")
        lines.append("Deterministic, offline, evidence-based remediation guidance & historical pattern matching.\n")

        if self.current_knowledge_recommendations:
            lines.append(f"--- EVIDENCE-BASED REMEDIATION RECOMMENDATIONS ({len(self.current_knowledge_recommendations)} Actions) ---")
            for idx, rec in enumerate(self.current_knowledge_recommendations, 1):
                prio = rec.priority.value if hasattr(rec.priority, "value") else str(rec.priority)
                lines.append(f" {idx}. [{prio}] {rec.title}")
                lines.append(f"     Category        : {rec.category}")
                lines.append(f"     Description     : {rec.description}")
                lines.append(f"     Expected Effect : {rec.expected_effect}")
                lines.append(f"     Verification    : {rec.verification_command}")
                lines.append(f"     Risk / Rollback : Risk={rec.risk} | Rollback: {rec.rollback}")
                if rec.source_patterns:
                    lines.append(f"     Source Patterns : {', '.join(rec.source_patterns)}")
                lines.append("")

        if self.current_similar_matches:
            lines.append(f"--- SIMILAR HISTORICAL INCIDENT PATTERNS ({len(self.current_similar_matches)} Matches Found) ---")
            for idx, match in enumerate(self.current_similar_matches, 1):
                pat = match.pattern
                lines.append(f" {idx}. Pattern: '{pat.title}' — Match Score: {match.similarity_score}%")
                lines.append(f"     Root Cause : {pat.root_cause}")
                lines.append(f"     Category   : {pat.category}")
                lines.append(f"     Record     : Successes: {pat.success_count} | Failures: {pat.failure_count}")
                if match.matched_evidence:
                    lines.append(f"     Matched Evidence: {', '.join(match.matched_evidence)}")
                lines.append("")

        all_patterns = self.engine.list_knowledge_patterns()
        lines.append(f"--- STORED KNOWLEDGE PATTERNS REPOSITORY ({len(all_patterns)} Patterns) ---")
        if all_patterns:
            for idx, p in enumerate(all_patterns, 1):
                lines.append(f" {idx}. [{p.category}] {p.title} (ID: {p.pattern_id[:8]}) — Success/Fail: {p.success_count}/{p.failure_count}")
                lines.append(f"     Root Cause : {p.root_cause}")
                lines.append(f"     Symptoms   : {', '.join(p.symptoms)}")
        else:
            lines.append(" No knowledge patterns registered in local repository yet. Close or verify an incident case to capture knowledge patterns.")

        self.knowledge_text.setText("\n".join(lines))

    def _on_search_knowledge_clicked(self):
        query, ok = QInputDialog.getText(self, "Search Knowledge Repository", "Enter Search Query (Symptom, Root Cause, Category):")
        if ok and query:
            results = self.engine.search_knowledge(query)
            lines = [f"=== KNOWLEDGE SEARCH RESULTS FOR '{query}' ({len(results)} Matches Found) ==="]
            for idx, p in enumerate(results, 1):
                lines.append(f" {idx}. [{p.category}] {p.title} (ID: {p.pattern_id[:8]})")
                lines.append(f"     Root Cause : {p.root_cause}")
                lines.append(f"     Symptoms   : {', '.join(p.symptoms)}")
                lines.append(f"     Record     : Successes: {p.success_count} | Failures: {p.failure_count}\n")
            QMessageBox.information(self, "Search Results", "\n".join(lines))

    def _on_capture_case_knowledge_clicked(self):
        if not self.current_case:
            QMessageBox.warning(self, "No Active Case", "No active incident case. Click 'New Case' first.")
            return

        from models.investigation_models import InvestigationState
        if self.current_case.state not in [InvestigationState.VERIFIED, InvestigationState.CLOSED]:
            QMessageBox.warning(self, "Case Not Ready", f"Incident case must be in state 'VERIFIED' or 'CLOSED' to capture knowledge. Current state: [{self.current_case.state.value if hasattr(self.current_case.state, 'value') else str(self.current_case.state)}].")
            return

        reply = QMessageBox.question(self, "Confirm Knowledge Capture", f"Capture reusable troubleshooting knowledge pattern from case '{self.current_case.title}'?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            pattern = self.engine.capture_case_knowledge(self.current_case)
            if pattern:
                QMessageBox.information(self, "Knowledge Captured", f"Knowledge pattern '{pattern.title}' (ID: {pattern.pattern_id[:8]}) captured and saved to repository.")
                self._render_knowledge_tab()
                self._render_investigation_tab()
            else:
                QMessageBox.critical(self, "Capture Failed", "Failed to capture knowledge pattern from active case.")

    def _on_view_pattern_clicked(self):
        patterns = self.engine.list_knowledge_patterns()
        if not patterns:
            QMessageBox.information(self, "No Patterns", "No knowledge patterns available in repository.")
            return

        options = [f"[{p.category}] {p.title} - ID: {p.pattern_id[:8]}" for p in patterns]
        item_str, ok = QInputDialog.getItem(self, "View Knowledge Pattern", "Select Pattern to View:", options, 0, False)
        if ok and item_str:
            idx = options.index(item_str)
            p = patterns[idx]
            rem_list = [f"[{step.get('priority', 'P2')}] {step.get('title', '')}: {step.get('description', '')}" for step in p.remediation_steps]
            ver_list = [f"{v.get('step_title', '')}: {v.get('verification_method', '')}" for v in p.verification_steps if isinstance(v, dict)]
            details = [
                f"Pattern Title : {p.title}",
                f"Pattern ID    : {p.pattern_id}",
                f"Category      : {p.category}",
                f"Severity      : {p.severity}",
                f"Confidence    : {p.confidence}",
                f"Root Cause    : {p.root_cause}",
                f"Success/Fail  : {p.success_count} / {p.failure_count}",
                "Symptoms      :\n  • " + ("\n  • ".join(p.symptoms) if p.symptoms else "None"),
                "Remediation   :\n  • " + ("\n  • ".join(rem_list) if rem_list else "None"),
                "Verification  :\n  • " + ("\n  • ".join(ver_list) if ver_list else "None"),
                "Limitations   :\n  • " + ("\n  • ".join(p.limitations) if p.limitations else "None")
            ]
            QMessageBox.information(self, f"Pattern Details — {p.pattern_id[:8]}", "\n\n".join(details))

    def _on_import_knowledge_clicked(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Import Knowledge Patterns JSON", "", "JSON Files (*.json);;All Files (*)")
        if file_path:
            cnt = self.engine.knowledge_repo.import_patterns(file_path)
            QMessageBox.information(self, "Import Complete", f"Successfully imported {cnt} knowledge patterns from {os.path.basename(file_path)}.")
            self._render_knowledge_tab()

    def _on_export_knowledge_clicked(self):
        file_path, _ = QFileDialog.getSaveFileName(self, "Export Knowledge Patterns JSON", "knowledge_export.json", "JSON Files (*.json);;All Files (*)")
        if file_path:
            ok = self.engine.knowledge_repo.export_patterns(file_path, redact=self.redact_chk.isChecked())
            if ok:
                QMessageBox.information(self, "Export Complete", f"Knowledge patterns exported successfully to {os.path.basename(file_path)}.")
            else:
                QMessageBox.critical(self, "Export Failed", "Failed to export knowledge patterns.")


    def _render_findings_tab(self):


        if not self.current_analysis:
            return

        lines = [f"=== INTELLIGENT DIAGNOSTIC ANALYSIS REPORT ==="]
        if self.current_session:
            lines.append(f"Session ID: {self.current_session.session_id}")
            lines.append(f"Session Status: {self.current_session.status.value}")
        lines.append(f"Timestamp: {self.current_analysis.timestamp}")
        lines.append(f"Overall Status: {self.current_analysis.overall_status} (Score: {self.current_analysis.health_score}/100)")
        lines.append(f"Confidence Level: {self.current_analysis.confidence.value}\n")

        lines.append("--- CORRELATED FINDINGS ---")
        if self.current_analysis.findings:
            for idx, f in enumerate(self.current_analysis.findings, 1):
                lines.append(f"{idx}. [{f.severity.value}] {f.title}")
                lines.append(f"   Category: {f.category.value}")
                lines.append(f"   Inference: {f.inference.statement}")
                lines.append("   Possible Causes:")
                for cause in f.possible_causes:
                    lines.append(f"     - {cause}")
                lines.append("")
        else:
            lines.append("No anomalous network findings detected.\n")

        lines.append("--- PRIORITIZED RECOMMENDATIONS ---")
        if self.current_analysis.recommendations:
            for idx, rec in enumerate(self.current_analysis.recommendations, 1):
                lines.append(f"{idx}. [{rec.priority.value}] {rec.action}")
                lines.append(f"   Reason: {rec.reason}")
                lines.append(f"   Evidence: {rec.evidence}\n")
        else:
            lines.append("No corrective action required.\n")

        lines.append("--- FACTUAL OBSERVATIONS ---")
        for obs in self.current_analysis.observations:
            flag = "[ANOMALY]" if obs.is_anomaly else "[NORMAL]"
            lines.append(f" - {flag} [{obs.category}] {obs.statement}")

        self.findings_text.setText("\n".join(lines))

    def _render_deep_dns_tab(self):
        ddns_res = next((r for r in self.current_results if r.test_name == "Deep DNS Diagnostics"), None)
        if not ddns_res or not ddns_res.metrics:
            self.deep_dns_text.setText("Deep DNS Diagnostics module was not executed in this run.\nSelect 'Advanced', 'WEB/CDN', 'OTT', or 'SECURITY' profile, or check 'Deep DNS' in Custom profile.")
            return

        m = ddns_res.metrics
        lines = ["=== DEEP DNS DIAGNOSTICS & RESOLVER COMPARISON ==="]
        lines.append(f"Target: {m.get('target', '')}")
        lines.append(f"System DNS Server: {m.get('system_resolver', '')}")
        lines.append(f"Consistency Status: {m.get('consistency_status', 'UNKNOWN')}")
        lines.append(f"CNAME Chain: {' -> '.join(m.get('cname_chain', [])) if m.get('cname_chain') else 'Direct / No CNAME'}\n")

        # Public Resolver Comparison Table
        comparisons = m.get("resolver_comparisons", [])
        if comparisons:
            lines.append("--- PUBLIC RESOLVER COMPARISON ---")
            for comp in comparisons:
                lines.append(f"Query: {comp.get('query_name')} (Type {comp.get('record_type')})")
                lines.append(f"{'Resolver':<14} {'Address':<16} {'Status':<10} {'Latency':<10} {'Answers'}")
                lines.append("-" * 75)
                for r in comp.get("resolver_results", []):
                    r_name = r.get("resolver_name", "")
                    r_addr = r.get("resolver_address", "")
                    r_stat = r.get("status", "")
                    r_lat = f"{r.get('response_time_ms', 0):.0f} ms"
                    r_ans = ", ".join(r.get("answers", []))
                    lines.append(f"{r_name:<14} {r_addr:<16} {r_stat:<10} {r_lat:<10} {r_ans}")
                lines.append(f"\nSummary: {comp.get('summary', '')}\n")

        # DNSSEC Evidence
        dnssec = m.get("dnssec_results", {})
        if dnssec:
            lines.append("--- DNSSEC EVIDENCE ---")
            lines.append(f"Status: {dnssec.get('status')}")
            lines.append(f"AD Flag Observed: {dnssec.get('ad_flag_observed')}")
            lines.append(f"DNSKEY Observed:  {dnssec.get('dnskey_observed')}")
            lines.append(f"DS Record Observed: {dnssec.get('ds_observed')}")
            lines.append(f"Note: {dnssec.get('summary')}\n")

        # Record Results
        recs = m.get("record_results", {})
        if recs:
            lines.append("--- RESOLVED DNS RECORDS ---")
            for r_type in ["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"]:
                vals = recs.get(r_type)
                if vals:
                    lines.append(f"[{r_type}] ({len(vals) if isinstance(vals, list) else 1}): {vals}")

        self.deep_dns_text.setText("\n".join(lines))

    def _render_historical_tab(self):
        if not self.current_comparison or self.current_comparison.overall_change_status == "NOT_COMPARABLE":
            self.historical_text.setText("No previous comparable session available for target.")
            return

        comp = self.current_comparison
        lines = ["=== HISTORICAL SESSION DELTA & SHIFT ANALYSIS ==="]
        lines.append(f"Target Hostname: {comp.target_hostname}")
        lines.append(f"Current Session: {comp.current_session_id[:8]}")
        lines.append(f"Previous Session: {comp.previous_session_id[:8]}")
        lines.append(f"Comparison Status: {comp.overall_change_status}\n")

        lines.append("--- HEALTH SCORE SHIFT ---")
        lines.append(f"Current Run:  {comp.current_health_score}/100")
        lines.append(f"Previous Run: {comp.previous_health_score}/100")
        lines.append(f"Delta:        {'+' if comp.health_score_delta > 0 else ''}{comp.health_score_delta} points ({comp.health_direction.value if hasattr(comp.health_direction, 'value') else comp.health_direction})\n")

        lines.append("--- METRIC DELTAS & SHIFTS ---")
        if comp.metric_deltas:
            for m in comp.metric_deltas:
                pct_str = f" ({'+' if m.percentage_delta and m.percentage_delta > 0 else ''}{m.percentage_delta:.1f}%)" if m.percentage_delta is not None else ""
                lines.append(f" • {m.metric_name:<24}: {m.previous_value} → {m.current_value}{pct_str} | {m.direction.value if hasattr(m.direction, 'value') else m.direction} [{m.severity.value if hasattr(m.severity, 'value') else m.severity}]")
                lines.append(f"   Details: {m.explanation}")
            lines.append("")
        else:
            lines.append("No significant metric shifts detected.\n")

        if comp.new_failures:
            lines.append("--- NEW FAILURES DETECTED ---")
            for nf in comp.new_failures:
                lines.append(f" ✖ [NEW FAILURE] {nf}")
            lines.append("")

        if comp.resolved_failures:
            lines.append("--- RESOLVED ISSUES ---")
            for rf in comp.resolved_failures:
                lines.append(f" ✔ [RESOLVED] {rf}")
            lines.append("")

        if comp.persistent_failures:
            lines.append("--- PERSISTENT ISSUES ---")
            for pf in comp.persistent_failures:
                lines.append(f" ⚠ [PERSISTENT] {pf}")
            lines.append("")

        lines.append(f"SUMMARY: {comp.summary}")

        if comp.recommendations:
            lines.append("\nRECOMMENDATIONS:")
            for rec in comp.recommendations:
                lines.append(f" -> {rec}")

        self.historical_text.setText("\n".join(lines))

    @Slot()
    def _on_table_selection_changed(self):
        selected = self.table.selectedItems()
        if not selected:
            return

        row = selected[0].row()
        if row < len(self.current_results):
            res = self.current_results[row]

            try:
                metrics_json = json.dumps(res.metrics, indent=2)
            except Exception:
                metrics_json = str(res.metrics)

            self.metrics_text.setText(f"Module: {res.test_name}\nStatus: {res.status.value}\nDuration: {res.duration:.2f} s\nSummary: {res.summary}\n\n=== METRICS ===\n{metrics_json}")
            self.raw_output_text.setText(res.raw_output if res.raw_output else res.summary)

    def _export_session_json(self):
        if not self.current_session:
            QMessageBox.warning(self, "Export Warning", "No active session available to export.")
            return

        redact = self.redact_chk.isChecked()
        out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports_output")
        os.makedirs(out_dir, exist_ok=True)
        filename = f"Session_{self.current_session.session_id[:8]}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = os.path.join(out_dir, filename)

        try:
            session_data = self.current_session.to_dict(redact_sensitive=redact)
            if self.current_comparison:
                session_data["historical_comparison"] = self.current_comparison.to_dict()
            if self.current_incident:
                session_data["incident_assessment"] = self.current_incident.to_dict(redact_sensitive=redact)
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(session_data, f, indent=2)
            QMessageBox.information(self, "Session Exported", f"Successfully exported session package to:\n{filepath}")
            self.statusBar().showMessage(f"Exported session: {filename}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to export session JSON:\n{str(e)}")

    def _export_report(self, fmt: str):
        if not self.current_results or not self.current_analysis:
            QMessageBox.warning(self, "Export Warning", "No diagnostic results available to export.")
            return

        redact = self.redact_chk.isChecked()
        t_info = TargetValidator.validate_and_normalize(self.target_input.text().strip())
        tl_list = self.current_session.to_dict(redact_sensitive=redact).get("timeline", []) if self.current_session else []
        hist_dict = self.current_comparison.to_dict() if self.current_comparison else None
        inc_dict = self.current_incident.to_dict(redact_sensitive=redact) if self.current_incident else None

        try:
            status_map = ReportManager.generate_all_reports(
                target_info=t_info,
                analysis=self.current_analysis,
                results=self.current_results,
                include_sensitive_data=not redact,
                timeline=tl_list,
                historical_comparison=hist_dict,
                incident_assessment=inc_dict
            )

            success, path_or_err = status_map.get(fmt, (False, "Unknown format"))
            if success:
                QMessageBox.information(self, "Report Exported", f"Successfully generated {fmt.upper()} report at:\n{path_or_err}")
                self.statusBar().showMessage(f"Generated {fmt.upper()} report: {os.path.basename(path_or_err)}")
            else:
                QMessageBox.critical(self, "Export Error", f"Failed to generate {fmt.upper()} report:\n{path_or_err}")

        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Unexpected error during report export: {str(e)}")

    def _open_output_folder(self):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out_dir = os.path.join(project_root, "reports_output")
        os.makedirs(out_dir, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(out_dir))
