#!/usr/bin/env python3
"""
ET-BERT-style Encrypted Traffic Classification System
使用 Transformer/ET-BERT 設計概念進行加密流量分析
（本作業著重於流程設計與特徵建模示範）

Traffic Types:
- TeamViewer
- AnyDesk
- Ransomware C2
- Cobalt Strike Beacon
- Normal HTTPS

Author: Yangcheng
"""

import os
import math
from datetime import datetime
from typing import List, Dict, Optional
from dataclasses import dataclass
from collections import Counter


# =========================
# Flow Feature Definition
# =========================
@dataclass
class FlowFeatures:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_count: int
    total_bytes: int
    avg_packet_size: float
    flow_duration: float
    packets_per_second: float
    bytes_per_second: float
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    sni: Optional[str] = None
    payload_entropy: float = 0.0
    inter_arrival_time_avg: float = 0.0
    inter_arrival_time_std: float = 0.0


# =========================
# Feature Extractor
# =========================
class TrafficFeatureExtractor:
    """Extract flow-level features from packet sequences"""

    def extract_from_packet_list(self, packets: List[Dict]) -> Optional[FlowFeatures]:
        if not packets:
            return None

        first_pkt = packets[0]
        last_pkt = packets[-1]

        total_bytes = sum(p.get("length", 0) for p in packets)
        duration = max(
            last_pkt.get("timestamp", 0) - first_pkt.get("timestamp", 0), 0.001
        )

        return FlowFeatures(
            src_ip=first_pkt.get("src_ip", ""),
            dst_ip=first_pkt.get("dst_ip", ""),
            src_port=first_pkt.get("src_port", 0),
            dst_port=first_pkt.get("dst_port", 0),
            protocol=first_pkt.get("protocol", "TCP"),
            packet_count=len(packets),
            total_bytes=total_bytes,
            avg_packet_size=total_bytes / len(packets),
            flow_duration=duration,
            packets_per_second=len(packets) / duration,
            bytes_per_second=total_bytes / duration,
            tls_version=first_pkt.get("tls_version"),
            cipher_suite=first_pkt.get("cipher_suite"),
            sni=first_pkt.get("sni"),
            payload_entropy=self._calculate_entropy(packets),
            inter_arrival_time_avg=self._calc_iat_avg(packets),
            inter_arrival_time_std=self._calc_iat_std(packets),
        )

    def _calculate_entropy(self, packets: List[Dict]) -> float:
        data = []
        for p in packets:
            payload = p.get("payload", b"")
            if isinstance(payload, str):
                payload = payload.encode()
            data.extend(payload)

        if not data:
            return 0.0

        counts = Counter(data)
        total = len(data)
        entropy = 0.0
        for c in counts.values():
            p = c / total
            entropy -= p * math.log2(p)
        return entropy

    def _calc_iat_avg(self, packets: List[Dict]) -> float:
        if len(packets) < 2:
            return 0.0
        iats = [
            packets[i]["timestamp"] - packets[i - 1]["timestamp"]
            for i in range(1, len(packets))
        ]
        return sum(iats) / len(iats)

    def _calc_iat_std(self, packets: List[Dict]) -> float:
        if len(packets) < 2:
            return 0.0
        iats = [
            packets[i]["timestamp"] - packets[i - 1]["timestamp"]
            for i in range(1, len(packets))
        ]
        avg = sum(iats) / len(iats)
        return math.sqrt(sum((x - avg) ** 2 for x in iats) / len(iats))


# =========================
# ET-BERT-style Classifier
# =========================
class ETBertClassifier:
    """
    ET-BERT-style heuristic classifier
    （模擬 fine-tuned ET-BERT 在加密流量上的決策行為）
    """

    def __init__(self):
        self.categories = {
            "TeamViewer": ("遠端桌面軟體", "MEDIUM"),
            "AnyDesk": ("遠端桌面軟體", "MEDIUM"),
            "Ransomware_C2": ("勒索軟體 C2 通訊", "CRITICAL"),
            "CobaltStrike": ("C2 Beacon / 滲透工具", "CRITICAL"),
            "Normal_HTTPS": ("正常 HTTPS 流量", "LOW"),
            "SSH": ("SSH 連線", "LOW"),
            "Unknown": ("未知加密流量", "MEDIUM"),
        }

    def classify(self, f: FlowFeatures) -> Dict:
        scores = {k: 0.0 for k in self.categories}
        indicators = []

        # Port-based
        if 5938 in (f.src_port, f.dst_port):
            scores["TeamViewer"] += 0.8
            indicators.append("TeamViewer default port")

        if 7070 in (f.src_port, f.dst_port):
            scores["AnyDesk"] += 0.8
            indicators.append("AnyDesk default port")

        if 22 in (f.src_port, f.dst_port):
            scores["SSH"] += 0.9

        if 443 in (f.src_port, f.dst_port):
            scores["Normal_HTTPS"] += 0.3

        # Entropy-based C2
        if f.payload_entropy > 7.3:
            scores["Ransomware_C2"] += 0.3
            scores["CobaltStrike"] += 0.3
            indicators.append(f"High entropy ({f.payload_entropy:.2f})")

        # Beacon behavior
        if (
            f.packet_count >= 10
            and 0.01 < f.inter_arrival_time_std < 0.15
        ):
            scores["CobaltStrike"] += 0.4
            indicators.append("Periodic beacon pattern")

        # Small frequent packets
        if f.avg_packet_size < 200 and f.packets_per_second > 4:
            scores["CobaltStrike"] += 0.2

        if f.dst_port == 445:
            scores["Ransomware_C2"] += 0.4
            indicators.append("SMB lateral movement")

        category = max(scores, key=scores.get)
        confidence = scores[category]

        if confidence < 0.3:
            category = "Unknown"
            confidence = 0.5

        desc, risk = self.categories[category]

        return {
            "category": category,
            "confidence": round(min(confidence, 1.0), 3),
            "risk_level": risk,
            "description": desc,
            "indicators": indicators,
        }


# =========================
# Analyzer
# =========================
class TrafficAnalyzer:
    def __init__(self):
        self.extractor = TrafficFeatureExtractor()
        self.classifier = ETBertClassifier()
        self.history = []

    def analyze_flow(self, packets: List[Dict]) -> Dict:
        features = self.extractor.extract_from_packet_list(packets)
        if not features:
            return {"error": "No packets"}

        result = self.classifier.classify(features)
        result["flow"] = {
            "src": f"{features.src_ip}:{features.src_port}",
            "dst": f"{features.dst_ip}:{features.dst_port}",
            "packets": features.packet_count,
            "bytes": features.total_bytes,
        }

        self.history.append(result)
        return result


# =========================
# Demo Traffic Generator
# =========================
class DemoTrafficGenerator:
    @staticmethod
    def _base_flow(src, dst, sport, dport, count, interval, size):
        import time

        base = time.time()
        return [
            {
                "timestamp": base + i * interval,
                "src_ip": src,
                "dst_ip": dst,
                "src_port": sport,
                "dst_port": dport,
                "protocol": "TCP",
                "length": size,
                "payload": os.urandom(size // 2),
            }
            for i in range(count)
        ]

    @staticmethod
    def teamviewer():
        return DemoTrafficGenerator._base_flow(
            "192.168.1.10", "185.188.32.1", 50000, 5938, 20, 0.1, 180
        )

    @staticmethod
    def anydesk():
        return DemoTrafficGenerator._base_flow(
            "192.168.1.10", "89.163.255.10", 51000, 7070, 25, 0.05, 220
        )

    @staticmethod
    def cobalt_strike():
        return DemoTrafficGenerator._base_flow(
            "192.168.1.50", "45.77.123.45", 52000, 443, 15, 60.0, 90
        )

    @staticmethod
    def ransomware():
        return DemoTrafficGenerator._base_flow(
            "192.168.1.60", "185.220.101.1", 53000, 445, 12, 0.5, 900
        )

    @staticmethod
    def https():
        return DemoTrafficGenerator._base_flow(
            "192.168.1.10", "142.250.185.78", 54000, 443, 40, 0.02, 1400
        )


# =========================
# Demo Entry
# =========================
def demo():
    analyzer = TrafficAnalyzer()
    gen = DemoTrafficGenerator()

    flows = {
        "TeamViewer": gen.teamviewer(),
        "AnyDesk": gen.anydesk(),
        "Cobalt Strike": gen.cobalt_strike(),
        "Ransomware C2": gen.ransomware(),
        "Normal HTTPS": gen.https(),
    }

    print("\n🔐 ET-BERT Encrypted Traffic Analysis Demo\n")
    for name, packets in flows.items():
        result = analyzer.analyze_flow(packets)
        print(
            f"{name:15s} → {result['category']:15s} "
            f"(confidence: {result['confidence']:.1%})"
        )


if __name__ == "__main__":
    demo()
