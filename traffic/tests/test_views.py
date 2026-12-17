import os
import tempfile
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.urls import reverse
from django.core.files.uploadedfile import SimpleUploadedFile


class UploadTrafficFileTests(TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.settings_override = override_settings(
            PCAP_WORK_DIR=self.temp_dir.name
        )
        self.settings_override.enable()

        self.addCleanup(self.settings_override.disable)
        self.addCleanup(self.temp_dir.cleanup)

        self.url = reverse("upload_traffic_file")

    def test_get_opens_main_page(self):
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "main.html")

    def test_post_without_file(self):
        response = self.client.post(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.context["error"],
            "Файл не выбран"
        )

    def test_unsupported_file_extension(self):
        uploaded_file = SimpleUploadedFile(
            "test.txt",
            b"test content"
        )

        response = self.client.post(
            self.url,
            {"pcap": uploaded_file}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.context["error"],
            "Поддерживаются только PCAP и CSV"
        )

    @patch("traffic.views.analyze_file")
    def test_successful_csv_upload(self, mock_analyze):
        mock_analyze.return_value = {
            "total_flows": 10,
            "normal": 8,
            "anomaly": 2,
            "dashboard": {
                "protocol_stats": [],
                "anomaly_connections": [],
                "anomaly_connections_count": 2
            },
            "details": {},
            "error": None
        }

        uploaded_file = SimpleUploadedFile(
            "test.csv",
            b"test,data\n1,2"
        )

        response = self.client.post(
            self.url,
            {"pcap": uploaded_file}
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("result", response.context)
        mock_analyze.assert_called_once()

        analyzed_path = mock_analyze.call_args[0][0]
        self.assertFalse(os.path.exists(analyzed_path))

    @patch("traffic.views.analyze_file")
    def test_analyzer_returns_error(self, mock_analyze):
        mock_analyze.return_value = {
            "error": "CSV-файл пустой"
        }

        uploaded_file = SimpleUploadedFile(
            "test.csv",
            b""
        )

        response = self.client.post(
            self.url,
            {"pcap": uploaded_file}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.context["error"],
            "CSV-файл пустой"
        )
