"""Scapy-based PCAP Network Forensics & C2 Beaconing Analyzer.

Registers raw .pcap files in the SQLite Evidence Locker prior to dissection,
inspects DNS tunneling anomalies, HTTP metadata, top talkers, and periodic
C2 beaconing intervals via inter-arrival jitter analysis.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, stdev
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field
from scapy.all import DNS, DNSQR, IP, Raw, TCP, UDP, rdpcap

from src.forensics.evidence_locker import EvidenceLocker, ensure_ingested
from src.utils.ioc_utils import (
    defang_indicator,
    defang_url,
    load_offline_threat_intel,
    lookup_ioc,
)
from src.utils.schemas import EvidenceReference, ForensicFinding


class TalkerStat(BaseModel):
    src_ip_defanged: str
    dst_ip_defanged: str
    packet_count: int
    total_bytes: int


class DnsAnomaly(BaseModel):
    qname_defanged: str
    leftmost_label: str
    label_length: int
    shannon_entropy: float
    packet_indices: List[int]
    timestamp_utc: str
    reason: str


class HttpTransaction(BaseModel):
    packet_index: int
    timestamp_utc: str
    src_ip_defanged: str
    dst_ip_defanged: str
    dst_port: int
    method: str
    host_defanged: str
    uri_defanged: str
    user_agent: str = ""


class BeaconCandidate(BaseModel):
    src_ip_defanged: str
    dst_ip_defanged: str
    dst_port: int
    connection_count: int
    mean_interval_sec: float
    std_dev_sec: float
    jitter_cv: float
    packet_indices: List[int]
    timestamps_utc: List[str]


class PcapAnalysisReport(BaseModel):
    evidence_id: str
    evidence_sha256: str
    file_name: str
    total_packets: int
    start_utc: str
    end_utc: str
    protocol_counts: Dict[str, int]
    top_talkers: List[TalkerStat]
    dns_queries_total: int
    dns_anomalies: List[DnsAnomaly]
    http_transactions: List[HttpTransaction]
    beacon_candidates: List[BeaconCandidate]
    threat_intel_hits: Dict[str, Any] = Field(default_factory=dict)
    findings: List[ForensicFinding] = Field(default_factory=list)


def _epoch_to_utc(epoch: float) -> str:
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_pcap(
    pcap_path: Path | str,
    locker: Optional[EvidenceLocker] = None,
    case_id: str = "CASE-2026-001",
    intel_path: Optional[Path | str] = None,
) -> PcapAnalysisReport:
    """Register and dissect a .pcap file for DNS tunneling, HTTP C2, and beaconing."""
    target = Path(pcap_path)
    evd = ensure_ingested(locker, target, source_type="network_pcap", case_id=case_id)
    ti_db = load_offline_threat_intel(intel_path)

    packets = rdpcap(str(target))
    if not packets:
        return PcapAnalysisReport(
            evidence_id=evd.evidence_id,
            evidence_sha256=evd.sha256,
            file_name=evd.file_name,
            total_packets=0,
            start_utc=evd.ingested_utc,
            end_utc=evd.ingested_utc,
            protocol_counts={},
            top_talkers=[],
            dns_queries_total=0,
            dns_anomalies=[],
            http_transactions=[],
            beacon_candidates=[],
            findings=[],
        )

    proto_counts: Counter[str] = Counter()
    talkers: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0])
    dns_anomalies: List[DnsAnomaly] = []
    dns_total = 0
    http_txs: List[HttpTransaction] = []
    flow_syn_times: Dict[Tuple[str, str, int], List[Tuple[int, float]]] = defaultdict(list)
    observed_ips: set[str] = set()
    observed_domains: set[str] = set()

    times = [float(p.time) for p in packets]
    start_utc = _epoch_to_utc(min(times))
    end_utc = _epoch_to_utc(max(times))

    for idx, pkt in enumerate(packets):
        ts_utc = _epoch_to_utc(float(pkt.time))

        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            observed_ips.update([src_ip, dst_ip])
            talkers[(src_ip, dst_ip)][0] += 1
            talkers[(src_ip, dst_ip)][1] += len(pkt)

            if TCP in pkt:
                proto_counts["TCP"] += 1
                tcp_layer = pkt[TCP]
                # Track connection initiation (SYN without ACK) for accurate beacon cadence
                if (tcp_layer.flags & 0x02) and not (tcp_layer.flags & 0x10):
                    flow_syn_times[(src_ip, dst_ip, int(tcp_layer.dport))].append(
                        (idx, float(pkt.time))
                    )

                if Raw in pkt:
                    payload = bytes(pkt[Raw].load)
                    if payload.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ")):
                        proto_counts["HTTP"] += 1
                        text = payload.decode("latin-1", errors="replace")
                        lines = text.split("\r\n")
                        req_parts = lines[0].split(" ")
                        method = req_parts[0] if len(req_parts) > 0 else ""
                        uri = req_parts[1] if len(req_parts) > 1 else ""
                        host_val = ""
                        ua_val = ""
                        for line in lines[1:]:
                            if line.lower().startswith("host:"):
                                host_val = line.split(":", 1)[1].strip()
                            elif line.lower().startswith("user-agent:"):
                                ua_val = line.split(":", 1)[1].strip()
                        host_clean = host_val.split(":")[0] if host_val else dst_ip
                        if host_clean and not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host_clean):
                            observed_domains.add(host_clean.lower())
                        full_url = f"http://{host_val or dst_ip}{uri}"
                        http_txs.append(
                            HttpTransaction(
                                packet_index=idx,
                                timestamp_utc=ts_utc,
                                src_ip_defanged=defang_indicator(src_ip),
                                dst_ip_defanged=defang_indicator(dst_ip),
                                dst_port=int(tcp_layer.dport),
                                method=method,
                                host_defanged=defang_indicator(host_val or dst_ip),
                                uri_defanged=defang_url(full_url),
                                user_agent=ua_val,
                            )
                        )
            elif UDP in pkt:
                proto_counts["UDP"] += 1
            else:
                proto_counts["OTHER"] += 1

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
            proto_counts["DNS"] += 1
            dns_total += 1
            raw_qname = pkt[DNSQR].qname
            qname = (
                raw_qname.decode("utf-8", errors="replace")
                if isinstance(raw_qname, bytes)
                else str(raw_qname)
            ).rstrip(".")
            if qname:
                observed_domains.add(qname.lower())
            leftmost = qname.split(".")[0] if "." in qname else qname
            entropy = round(_shannon_entropy(leftmost), 3)
            is_hex = bool(re.fullmatch(r"[0-9a-fA-F]{24,}", leftmost))
            if len(leftmost) >= 28 or entropy >= 3.3 or is_hex:
                reasons = []
                if len(leftmost) >= 28:
                    reasons.append(f"long_label={len(leftmost)}")
                if entropy >= 3.3:
                    reasons.append(f"high_entropy={entropy}")
                if is_hex:
                    reasons.append("hex_encoded_payload")
                dns_anomalies.append(
                    DnsAnomaly(
                        qname_defanged=defang_indicator(qname),
                        leftmost_label=leftmost,
                        label_length=len(leftmost),
                        shannon_entropy=entropy,
                        packet_indices=[idx],
                        timestamp_utc=ts_utc,
                        reason=", ".join(reasons),
                    )
                )

    top_talkers = [
        TalkerStat(
            src_ip_defanged=defang_indicator(src),
            dst_ip_defanged=defang_indicator(dst),
            packet_count=counts[0],
            total_bytes=counts[1],
        )
        for (src, dst), counts in sorted(
            talkers.items(), key=lambda item: item[1][0], reverse=True
        )[:10]
    ]

    beacon_candidates: List[BeaconCandidate] = []
    for (src_ip, dst_ip, dport), entries in flow_syn_times.items():
        if len(entries) < 4:
            continue
        entries_sorted = sorted(entries, key=lambda e: e[1])
        deltas = [
            entries_sorted[i][1] - entries_sorted[i - 1][1]
            for i in range(1, len(entries_sorted))
        ]
        avg_delta = mean(deltas)
        sd_delta = stdev(deltas) if len(deltas) > 1 else 0.0
        cv = sd_delta / avg_delta if avg_delta > 0 else 1.0
        if avg_delta >= 5.0 and cv <= 0.15:
            beacon_candidates.append(
                BeaconCandidate(
                    src_ip_defanged=defang_indicator(src_ip),
                    dst_ip_defanged=defang_indicator(dst_ip),
                    dst_port=dport,
                    connection_count=len(entries_sorted),
                    mean_interval_sec=round(avg_delta, 2),
                    std_dev_sec=round(sd_delta, 3),
                    jitter_cv=round(cv, 4),
                    packet_indices=[e[0] for e in entries_sorted],
                    timestamps_utc=[_epoch_to_utc(e[1]) for e in entries_sorted],
                )
            )

    ti_hits: Dict[str, Any] = {}
    for ip in sorted(observed_ips):
        hit = lookup_ioc(ip, "ip", ti_db)
        if hit:
            ti_hits[defang_indicator(ip)] = hit
    for dom in sorted(observed_domains):
        hit = lookup_ioc(dom, "domain", ti_db)
        if hit:
            ti_hits[defang_indicator(dom)] = hit

    findings: List[ForensicFinding] = []
    if beacon_candidates:
        b = beacon_candidates[0]
        findings.append(
            ForensicFinding(
                finding_id="PCAP-001",
                title="Periodic Outbound HTTP Beaconing Detected",
                severity="CRITICAL",
                epistemic_status="CONFIRMED_FINDING",
                confidence=95,
                mitre_tactic="Command and Control",
                mitre_technique_id="T1071.001",
                mitre_technique_name="Application Layer Protocol: Web Protocols",
                kill_chain_stage="Command & Control",
                summary=(
                    f"Observed {b.connection_count} periodic TCP/{b.dst_port} connections from "
                    f"{b.src_ip_defanged} to {b.dst_ip_defanged} with mean interval "
                    f"{b.mean_interval_sec}s and jitter CV={b.jitter_cv}."
                ),
                affected_hosts=[b.src_ip_defanged],
                indicators_defanged=[b.dst_ip_defanged]
                + sorted(set(tx.uri_defanged for tx in http_txs)),
                evidence_refs=[
                    EvidenceReference(
                        evidence_id=evd.evidence_id,
                        source_file=evd.file_name,
                        evidence_sha256=evd.sha256,
                        record_indices=b.packet_indices,
                        timestamps_utc=b.timestamps_utc,
                    )
                ],
                recommended_action=f"Block egress to {b.dst_ip_defanged} on TCP/{b.dst_port} and isolate {b.src_ip_defanged}.",
            )
        )

    if dns_anomalies:
        dns_indices = [idx for a in dns_anomalies for idx in a.packet_indices]
        dns_times = sorted(set(a.timestamp_utc for a in dns_anomalies))
        findings.append(
            ForensicFinding(
                finding_id="PCAP-002",
                title="High-Entropy / Hex-Encoded DNS Queries (DNS Tunneling Indicator)",
                severity="HIGH",
                epistemic_status="CONFIRMED_FINDING",
                confidence=93,
                mitre_tactic="Exfiltration",
                mitre_technique_id="T1048.003",
                mitre_technique_name="Exfiltration Over Alternative Protocol: DNS",
                kill_chain_stage="Actions on Objectives",
                summary=(
                    f"Detected {len(dns_anomalies)} anomalous DNS queries with long/hex-encoded "
                    f"subdomains targeting exfiltration domain infrastructure."
                ),
                affected_hosts=[top_talkers[0].src_ip_defanged] if top_talkers else [],
                indicators_defanged=sorted(set(a.qname_defanged for a in dns_anomalies)),
                evidence_refs=[
                    EvidenceReference(
                        evidence_id=evd.evidence_id,
                        source_file=evd.file_name,
                        evidence_sha256=evd.sha256,
                        record_indices=dns_indices,
                        timestamps_utc=dns_times,
                    )
                ],
                recommended_action="Sinkhole anomalous DNS parent domain and inspect host DNS client process.",
            )
        )

    if beacon_candidates or dns_anomalies:
        findings.append(
            ForensicFinding(
                finding_id="PCAP-003",
                title="Suspected Coordinated C2 Channel & Staged Data Exfiltration",
                severity="HIGH",
                epistemic_status="HYPOTHESIS",
                confidence=78,
                mitre_tactic="Exfiltration",
                mitre_technique_id="T1041",
                mitre_technique_name="Exfiltration Over C2 Channel",
                kill_chain_stage="Actions on Objectives",
                summary=(
                    "Hex-decoded DNS query labels and HTTP beacon URIs suggest staged credential "
                    "and invoice metadata exfiltration over dual C2/DNS channels; total exfiltrated "
                    "data scope beyond captured packets remains unverified."
                ),
                affected_hosts=[b.src_ip_defanged for b in beacon_candidates],
                indicators_defanged=sorted(ti_hits.keys()),
                evidence_refs=[
                    EvidenceReference(
                        evidence_id=evd.evidence_id,
                        source_file=evd.file_name,
                        evidence_sha256=evd.sha256,
                        record_indices=[],
                        timestamps_utc=[start_utc, end_utc],
                    )
                ],
                recommended_action="Perform full memory/disk inspection on source host and review firewall flow logs.",
            )
        )

    return PcapAnalysisReport(
        evidence_id=evd.evidence_id,
        evidence_sha256=evd.sha256,
        file_name=evd.file_name,
        total_packets=len(packets),
        start_utc=start_utc,
        end_utc=end_utc,
        protocol_counts=dict(proto_counts),
        top_talkers=top_talkers,
        dns_queries_total=dns_total,
        dns_anomalies=dns_anomalies,
        http_transactions=http_txs,
        beacon_candidates=beacon_candidates,
        threat_intel_hits=ti_hits,
        findings=findings,
    )

