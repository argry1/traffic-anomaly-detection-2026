import os
import tempfile
from unittest.mock import Mock, patch

import pandas as pd
from django.test import TestCase

from traffic import analyzer


class AnalyzeCsvTests(TestCase):

    def test_analyze_csv_empty_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "empty.csv")

            pd.DataFrame(columns=["Protocol"]).to_csv(
                csv_path,
                index=False
            )

            result = analyzer.analyze_csv(csv_path)

            self.assertTrue(result.get("error"))

    @patch("traffic.analyzer.build_dashboard_data")
    @patch("traffic.analyzer._get_model")
    @patch("traffic.analyzer.prepare_for_model")
    def test_analyze_csv_success(
        self,
        mock_prepare,
        mock_get_model,
        mock_dashboard
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "traffic.csv")

            pd.DataFrame({
                "Protocol": [6, 17]
            }).to_csv(csv_path, index=False)

            model = Mock()
            model.predict.return_value = [0, 1]

            mock_get_model.return_value = (model, ["feature"])
            mock_prepare.return_value = pd.DataFrame({
                "feature": [1, 2]
            })
            mock_dashboard.return_value = {
                "protocol_stats": [],
                "anomalies": []
            }

            result = analyzer.analyze_csv(csv_path)

            self.assertFalse(result.get("error"))
            mock_prepare.assert_called_once()
            model.predict.assert_called_once()
            mock_dashboard.assert_called_once()


class AnalyzeFileTests(TestCase):

    @patch("traffic.analyzer.analyze_csv")
    def test_analyze_file_csv(self, mock_analyze_csv):
        mock_analyze_csv.return_value = {"total": 10}

        result = analyzer.analyze_file("traffic.csv")

        mock_analyze_csv.assert_called_once_with("traffic.csv")
        self.assertEqual(result, {"total": 10})

    @patch("traffic.analyzer.analyze_pcap")
    def test_analyze_file_pcap(self, mock_analyze_pcap):
        mock_analyze_pcap.return_value = {"total": 5}

        result = analyzer.analyze_file("traffic.pcap")

        mock_analyze_pcap.assert_called_once_with("traffic.pcap")
        self.assertEqual(result, {"total": 5})

    @patch("traffic.analyzer.analyze_pcap")
    def test_analyze_file_pcapng(self, mock_analyze_pcap):
        mock_analyze_pcap.return_value = {"total": 3}

        result = analyzer.analyze_file("traffic.pcapng")

        mock_analyze_pcap.assert_called_once_with("traffic.pcapng")
        self.assertEqual(result, {"total": 3})

    def test_analyze_file_unsupported_format(self):
        result = analyzer.analyze_file("traffic.txt")

        self.assertTrue(result.get("error"))