import os
import re
import ipaddress
import logging
import subprocess
import tempfile

import pandas as pd
import joblib

from scapy.all import (
    rdpcap, TCP, ICMP, IP, IPv6,
    ICMPv6EchoRequest
)
from collections import Counter
from django.conf import settings


logger = logging.getLogger(__name__)

_MODEL = None
_EXPECTED_FEATURES = None


def _get_model():
    global _MODEL, _EXPECTED_FEATURES

    if _MODEL is None:
        _MODEL = joblib.load(settings.MODEL_PATH)
        _EXPECTED_FEATURES = list(
            joblib.load(settings.FEATURES_ORDER_PATH)
        )

        logger.info(f"Модель загружена. Классы: {_MODEL.classes_}")
        logger.info(
            f"Ожидаемое количество признаков: {len(_EXPECTED_FEATURES)}"
        )

    return _MODEL, _EXPECTED_FEATURES


def _flow_key(pkt):
    if not pkt.haslayer(IP) and not pkt.haslayer(IPv6):
        return None

    if pkt.haslayer(IP):
        src_ip = str(pkt[IP].src)
        dst_ip = str(pkt[IP].dst)
        proto = pkt[IP].proto
    else:
        src_ip = str(pkt[IPv6].src)
        dst_ip = str(pkt[IPv6].dst)

        if pkt.haslayer(TCP):
            proto = 6
        elif pkt.haslayer("UDP"):
            proto = 17
        elif pkt.haslayer(ICMPv6EchoRequest):
            proto = 58
        else:
            proto = pkt[IPv6].nh

    if pkt.haslayer(TCP):
        src_port = str(pkt[TCP].sport)
        dst_port = str(pkt[TCP].dport)
    elif pkt.haslayer("UDP"):
        src_port = str(pkt["UDP"].sport)
        dst_port = str(pkt["UDP"].dport)
    else:
        src_port = "0"
        dst_port = "0"

    return (
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        str(proto)
    )


def _reverse_key(key):
    src_ip, dst_ip, src_port, dst_port, proto = key

    return (
        dst_ip,
        src_ip,
        dst_port,
        src_port,
        proto
    )


def _ip_to_decimal(value):
    try:
        address = ipaddress.ip_address(str(value))

        if address.version == 4:
            return int(address)

        return None

    except ValueError:
        return None


def extract_cicflowmeter_features(pcap_path: str) -> pd.DataFrame:
    with tempfile.TemporaryDirectory() as temp_dir:
        csv_path = os.path.join(temp_dir, "flows.csv")

        try:
            subprocess.run(
                ["cicflowmeter", "-f", pcap_path, "-c", csv_path],
                check=True,
                capture_output=True,
                text=True
            )
        except subprocess.CalledProcessError as e:
            details = (e.stderr or e.stdout or "").strip()

            logger.error(
                "CICFlowMeter завершился с кодом %s: %s",
                e.returncode,
                details
            )

            raise RuntimeError(
                f"CICFlowMeter: {details or f'ошибка, код {e.returncode}'}"
            ) from e

        if not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0:
            return pd.DataFrame()

        df = pd.read_csv(csv_path)

    logger.info(
        f"CICFlowMeter: извлечено {len(df)} потоков "
        f"и {len(df.columns)} столбцов"
    )

    required = [
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol"
    ]

    if not all(col in df.columns for col in required):
        raise ValueError(
            "В CSV CICFlowMeter отсутствуют столбцы для создания ключа потока"
        )

    df["src_ip_dec"] = df["src_ip"].apply(_ip_to_decimal)
    df["dst_ip_dec"] = df["dst_ip"].apply(_ip_to_decimal)

    df["_flow_key"] = list(zip(
        df["src_ip"].astype(str),
        df["dst_ip"].astype(str),
        df["src_port"].astype(str),
        df["dst_port"].astype(str),
        df["protocol"].astype(str)
    ))

    return df


def compute_missing_features(pcap_path: str) -> pd.DataFrame:
    packets = rdpcap(pcap_path)
    flows = {}

    for pkt in packets:
        key = _flow_key(pkt)

        if key is None:
            continue

        rev_key = _reverse_key(key)

        if key not in flows:
            flows[key] = {
                "fwd_rst": 0,
                "bwd_rst": 0,
                "icmp_codes": [],
                "icmp_types": [],
                "first_ts": float("inf"),
                "last_ts": 0,
                "is_tcp": False
            }

        if rev_key not in flows:
            flows[rev_key] = {
                "fwd_rst": 0,
                "bwd_rst": 0,
                "icmp_codes": [],
                "icmp_types": [],
                "first_ts": float("inf"),
                "last_ts": 0,
                "is_tcp": False
            }

        flow = flows[key]
        ts = float(pkt.time)

        flow["first_ts"] = min(flow["first_ts"], ts)
        flow["last_ts"] = max(flow["last_ts"], ts)

        if pkt.haslayer(TCP):
            flow["is_tcp"] = True

            if pkt[TCP].flags & 0x04:
                flow["fwd_rst"] += 1
                flows[rev_key]["bwd_rst"] += 1

        if pkt.haslayer(ICMP):
            flow["icmp_types"].append(pkt[ICMP].type)
            flow["icmp_codes"].append(pkt[ICMP].code)

        elif pkt.haslayer(ICMPv6EchoRequest):
            flow["icmp_types"].append(
                pkt[ICMPv6EchoRequest].type
            )
            flow["icmp_codes"].append(
                pkt[ICMPv6EchoRequest].code
            )

    rows = []

    for key, flow in flows.items():

        icmp_type = (
            flow["icmp_types"][0]
            if flow["icmp_types"]
            else -1
        )

        icmp_code = (
            flow["icmp_codes"][0]
            if flow["icmp_codes"]
            else -1
        )

        duration_us = 0

        if flow["is_tcp"] and flow["first_ts"] != float("inf"):
            duration_us = (
                flow["last_ts"] - flow["first_ts"]
            ) * 1_000_000

        rows.append({
            "_flow_key": key,
            "fwd_rst_flags": flow["fwd_rst"],
            "bwd_rst_flags": flow["bwd_rst"],
            "icmp_code": icmp_code,
            "icmp_type": icmp_type,
            "total_tcp_flow_time": duration_us
        })

    columns = [
        "_flow_key",
        "fwd_rst_flags",
        "bwd_rst_flags",
        "icmp_code",
        "icmp_type",
        "total_tcp_flow_time"
    ]

    return pd.DataFrame(rows, columns=columns)


def merge_features(
    df_cfm: pd.DataFrame,
    df_missing: pd.DataFrame
) -> pd.DataFrame:

    if "_flow_key" not in df_cfm.columns:
        raise ValueError("В данных CICFlowMeter отсутствует _flow_key")

    if "_flow_key" not in df_missing.columns:
        raise ValueError("В данных Scapy отсутствует _flow_key")

    drop_cols = [
        "src_ip",
        "dst_ip",
        "timestamp"
    ]

    df_cfm_clean = df_cfm.drop(
        columns=drop_cols,
        errors="ignore"
    )

    df_merged = pd.merge(
        df_cfm_clean,
        df_missing,
        on="_flow_key",
        how="left"
    )

    df_merged = df_merged.drop(
        columns=["_flow_key"],
        errors="ignore"
    )

    for col in ["icmp_code", "icmp_type"]:
        if col in df_merged.columns:
            df_merged[col] = df_merged[col].fillna(-1)

    for col in [
        "fwd_rst_flags",
        "bwd_rst_flags",
        "total_tcp_flow_time"
    ]:
        if col in df_merged.columns:
            df_merged[col] = df_merged[col].fillna(0)

    return df_merged


def prepare_for_model(df: pd.DataFrame) -> pd.DataFrame:
    model, expected = _get_model()

    def normalize(name):
        s = str(name).strip().lower()
        s = re.sub(r"[^a-z0-9]+", "_", s)
        return s.strip("_")

    feature_mapping = {
        "src_ip_dec": "Src IP dec",
        "dst_ip_dec": "Dst IP dec",

        "tot_fwd_pkts": "Total Fwd Packet",
        "tot_bwd_pkts": "Total Bwd packets",

        "totlen_fwd_pkts": "Total Length of Fwd Packet",
        "totlen_bwd_pkts": "Total Length of Bwd Packet",

        "fwd_pkt_len_max": "Fwd Packet Length Max",
        "fwd_pkt_len_min": "Fwd Packet Length Min",
        "fwd_pkt_len_mean": "Fwd Packet Length Mean",
        "fwd_pkt_len_std": "Fwd Packet Length Std",

        "bwd_pkt_len_max": "Bwd Packet Length Max",
        "bwd_pkt_len_min": "Bwd Packet Length Min",
        "bwd_pkt_len_mean": "Bwd Packet Length Mean",
        "bwd_pkt_len_std": "Bwd Packet Length Std",

        "flow_byts_s": "Flow Bytes/s",
        "flow_pkts_s": "Flow Packets/s",

        "fwd_iat_tot": "Fwd IAT Total",
        "bwd_iat_tot": "Bwd IAT Total",

        "fwd_header_len": "Fwd Header Length",
        "bwd_header_len": "Bwd Header Length",

        "fwd_pkts_s": "Fwd Packets/s",
        "bwd_pkts_s": "Bwd Packets/s",

        "pkt_len_min": "Packet Length Min",
        "pkt_len_max": "Packet Length Max",
        "pkt_len_mean": "Packet Length Mean",
        "pkt_len_std": "Packet Length Std",
        "pkt_len_var": "Packet Length Variance",

        "fin_flag_cnt": "FIN Flag Count",
        "syn_flag_cnt": "SYN Flag Count",
        "rst_flag_cnt": "RST Flag Count",
        "psh_flag_cnt": "PSH Flag Count",
        "ack_flag_cnt": "ACK Flag Count",
        "urg_flag_cnt": "URG Flag Count",
        "ece_flag_cnt": "ECE Flag Count",

        "pkt_size_avg": "Average Packet Size",

        "fwd_seg_size_avg": "Fwd Segment Size Avg",
        "bwd_seg_size_avg": "Bwd Segment Size Avg",

        "fwd_byts_b_avg": "Fwd Bytes/Bulk Avg",
        "fwd_pkts_b_avg": "Fwd Packet/Bulk Avg",
        "fwd_blk_rate_avg": "Fwd Bulk Rate Avg",

        "bwd_byts_b_avg": "Bwd Bytes/Bulk Avg",
        "bwd_pkts_b_avg": "Bwd Packet/Bulk Avg",
        "bwd_blk_rate_avg": "Bwd Bulk Rate Avg",

        "subflow_fwd_pkts": "Subflow Fwd Packets",
        "subflow_fwd_byts": "Subflow Fwd Bytes",
        "subflow_bwd_pkts": "Subflow Bwd Packets",
        "subflow_bwd_byts": "Subflow Bwd Bytes",

        "init_fwd_win_byts": "FWD Init Win Bytes",
        "init_bwd_win_byts": "Bwd Init Win Bytes",

        "fwd_rst_flags": "Fwd RST Flags",
        "bwd_rst_flags": "Bwd RST Flags",
        "icmp_code": "ICMP Code",
        "icmp_type": "ICMP Type",
        "total_tcp_flow_time": "Total TCP Flow Time"
    }

    expected_norm_map = {
        normalize(feat): feat
        for feat in expected
    }

    alias_norm_map = {
        normalize(source): normalize(target)
        for source, target in feature_mapping.items()
    }

    rename_map = {}

    for col in df.columns:
        normalized_col = normalize(col)

        target_norm = alias_norm_map.get(
            normalized_col,
            normalized_col
        )

        if target_norm in expected_norm_map:
            rename_map[col] = expected_norm_map[target_norm]

    df = df.rename(columns=rename_map)

    missing = [
        feat for feat in expected
        if feat not in df.columns
    ]

    if missing:
        raise ValueError(
            "Не удалось получить все признаки модели. "
            "Отсутствуют: " + ", ".join(missing)
        )

    df = df[expected].copy()

    df = df.apply(pd.to_numeric, errors="coerce")

    df = df.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    if df.isna().any().any():
        bad_columns = df.columns[df.isna().any()].tolist()

        raise ValueError(
            "В признаках обнаружены пустые или некорректные значения: "
            + ", ".join(bad_columns)
        )

    return df


def build_dashboard_data(df, predictions):

    if len(df) != len(predictions):
        raise ValueError(
            "Количество соединений не совпадает с количеством прогнозов"
        )

    def find_column(candidates):
        normalized = {
            re.sub(r"[^a-z0-9]", "", str(col).lower()): col
            for col in df.columns
        }

        for candidate in candidates:
            key = re.sub(r"[^a-z0-9]", "", candidate.lower())
            if key in normalized:
                return normalized[key]

        return None

    def get_value(row, column):
        if column is None:
            return "—"
        value = row[column]
        return "—" if pd.isna(value) else str(value)

    columns = {
        "src_ip": find_column(["src_ip", "Source IP"]),
        "dst_ip": find_column(["dst_ip", "Destination IP"]),
        "src_port": find_column(["src_port", "Source Port"]),
        "dst_port": find_column(["dst_port", "Destination Port"]),
        "protocol": find_column(["protocol", "Protocol"]),
    }

    protocol_names = {
        "6": "TCP",
        "17": "UDP",
        "1": "ICMP",
        "58": "ICMPv6",
        "2": "IGMP",
        "47": "GRE",
        "50": "ESP",
        "89": "OSPF",
    }

    protocol_counts = Counter()
    anomaly_counts = Counter()
    anomaly_connections = []

    for (_, row), prediction in zip(df.iterrows(), predictions):
        protocol_value = get_value(row, columns["protocol"])
        protocol = protocol_names.get(
            protocol_value.strip(), protocol_value
        )

        protocol_counts[protocol] += 1

        if int(prediction) == 1:
            anomaly_counts[protocol] += 1

            if len(anomaly_connections) < 100:
                anomaly_connections.append({
                    "src_ip": get_value(row, columns["src_ip"]),
                    "dst_ip": get_value(row, columns["dst_ip"]),
                    "src_port": get_value(row, columns["src_port"]),
                    "dst_port": get_value(row, columns["dst_port"]),
                    "protocol": protocol,
                })

    protocol_stats = []

    for protocol, count in protocol_counts.most_common():
        protocol_stats.append({
            "protocol": protocol,
            "total": int(count),
            "anomaly": int(anomaly_counts.get(protocol, 0)),
            "normal": int(count - anomaly_counts.get(protocol, 0)),
        })

    return {
        "protocol_stats": protocol_stats,
        "anomaly_connections": anomaly_connections,
        "anomaly_connections_count": sum(anomaly_counts.values()),
    }


def analyze_pcap(pcap_path: str) -> dict:

    try:
        df_cfm = extract_cicflowmeter_features(pcap_path)

        if df_cfm.empty:
            return {
                "total_flows": 0,
                "normal": 0,
                "anomaly": 0,
                "details": {},
                "error": "PCAP пустой или не содержит потоков"
            }

        logger.info(
            f"Шаг 1: извлечено {len(df_cfm)} потоков"
        )

        df_missing = compute_missing_features(pcap_path)

        logger.info(
            f"Шаг 2: вычислено дополнительных записей: {len(df_missing)}"
        )

        df_merged = merge_features(
            df_cfm,
            df_missing
        )

        logger.info(
            f"Шаг 3: после объединения {df_merged.shape[1]} столбцов"
        )

        df_final = prepare_for_model(df_merged)

        logger.info(
            f"Шаг 4: подготовлено {df_final.shape[1]} признаков"
        )

        model, _ = _get_model()

        preds = model.predict(df_final)
        dashboard = build_dashboard_data(df_cfm, preds)
        probs = model.predict_proba(df_final)

        print("Прогнозы:", preds)
        print("Вероятности [normal, anomaly]:")
        print(probs)

        cnt = Counter(preds)

        normal = int(cnt.get(0, 0))
        anomaly = int(cnt.get(1, 0))

        return {
            "total_flows": int(len(df_final)),
            "normal": normal,
            "anomaly": anomaly,
            "dashboard": dashboard,
            "details": {
                f"class_{k}": int(v)
                for k, v in cnt.items()
            },
            "error": None
        }

    except Exception as e:
        logger.exception(
            f"Ошибка при анализе PCAP {pcap_path}: {e}"
        )

        return {
            "total_flows": 0,
            "normal": 0,
            "anomaly": 0,
            "details": {},
            "error": str(e)
        }


def analyze_csv(csv_path: str) -> dict:

    try:
        df = pd.read_csv(csv_path)

        if df.empty:
            return {
                "total_flows": 0,
                "normal": 0,
                "anomaly": 0,
                "details": {},
                "error": "CSV-файл пустой"
            }

        df_final = prepare_for_model(df)

        model, _ = _get_model()
        preds = model.predict(df_final)
        dashboard = build_dashboard_data(df, preds)

        cnt = Counter(preds)

        normal = int(cnt.get(0, 0))
        anomaly = int(cnt.get(1, 0))

        return {
            "total_flows": int(len(df_final)),
            "normal": normal,
            "anomaly": anomaly,
            "dashboard": dashboard,
            "details": {
                f"class_{k}": int(v)
                for k, v in cnt.items()
            },
            "error": None
        }

    except Exception as e:
        logger.exception(f"Ошибка при анализе CSV {csv_path}: {e}")

        return {
            "total_flows": 0,
            "normal": 0,
            "anomaly": 0,
            "details": {},
            "error": str(e)
        }


def analyze_file(file_path: str) -> dict:

    extension = os.path.splitext(file_path)[1].lower()

    if extension in (".pcap", ".pcapng"):
        return analyze_pcap(file_path)

    if extension == ".csv":
        return analyze_csv(file_path)

    return {
        "total_flows": 0,
        "normal": 0,
        "anomaly": 0,
        "details": {},
        "error": "Неподдерживаемый формат файла"
    }