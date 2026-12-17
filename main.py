import argparse
import asyncio
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import pyshark


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_suspicious_domain(domain: str) -> tuple[bool, list[str]]:
    reasons = []
    clean = domain.strip(".").lower()
    if not clean:
        return False, reasons

    labels = clean.split(".")
    sld = labels[-2] if len(labels) >= 2 else clean

    if len(clean) > 50:
        reasons.append("long_domain")
    if len(sld) >= 15 and shannon_entropy(sld) >= 3.6:
        reasons.append("high_entropy_sld")
    if clean.count(".") >= 4:
        reasons.append("many_subdomains")

    return bool(reasons), reasons


def resolve_default_pcap(script_dir: Path) -> Path:
    candidate = script_dir / "dhcp.pcapng"
    if candidate.exists():
        return candidate
    pcapngs = sorted(script_dir.glob("*.pcapng")) + sorted(script_dir.glob("*.pcap"))
    if pcapngs:
        return pcapngs[0]
    return candidate


def analyze_capture(pcap_path: Path, out_dir: Path) -> None:
    if not pcap_path.exists():
        raise FileNotFoundError(f"Файл дампа не найден: {pcap_path}")

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    out_dir.mkdir(parents=True, exist_ok=True)
    cap = pyshark.FileCapture(str(pcap_path), keep_packets=False, eventloop=loop)

    dns_records = []
    connections = Counter()
    ip_activity = defaultdict(lambda: {"packets": 0, "bytes": 0, "ports": set()})
    protocols = Counter()

    try:
        for pkt in cap:
            ts = pkt.sniff_time
            protocols[pkt.highest_layer] += 1

            if hasattr(pkt, "ip"):
                src_ip = pkt.ip.src
                dst_ip = pkt.ip.dst
                pkt_len = int(getattr(pkt, "length", 0) or 0)

                ip_activity[src_ip]["packets"] += 1
                ip_activity[src_ip]["bytes"] += pkt_len
                ip_activity[dst_ip]["packets"] += 1
                ip_activity[dst_ip]["bytes"] += pkt_len

                proto = pkt.transport_layer or pkt.highest_layer or "IP"
                src_port = ""
                dst_port = ""
                if proto in ("TCP", "UDP") and hasattr(pkt, proto.lower()):
                    layer = getattr(pkt, proto.lower())
                    src_port = getattr(layer, "srcport", "")
                    dst_port = getattr(layer, "dstport", "")
                    if src_port:
                        ip_activity[src_ip]["ports"].add(int(src_port))
                    if dst_port:
                        ip_activity[dst_ip]["ports"].add(int(dst_port))

                connections[(src_ip, src_port, dst_ip, dst_port, proto)] += 1

            if hasattr(pkt, "dns"):
                qname = getattr(pkt.dns, "qry_name", None)
                qtype = getattr(pkt.dns, "qry_type", "")
                if qname:
                    suspicious, reasons = is_suspicious_domain(str(qname))
                    dns_records.append(
                        {
                            "timestamp": ts.isoformat(),
                            "dt": ts,
                            "src_ip": pkt.ip.src if hasattr(pkt, "ip") else "",
                            "dst_ip": pkt.ip.dst if hasattr(pkt, "ip") else "",
                            "query_name": str(qname).rstrip("."),
                            "query_type": str(qtype),
                            "suspicious": suspicious,
                            "reasons": ",".join(reasons),
                        }
                    )
    finally:
        cap.close()
        loop.close()

    dns_df = pd.DataFrame(dns_records)
    if not dns_df.empty:
        dns_df.drop(columns=["dt"]).to_csv(out_dir / "dns_queries.csv", index=False)

    top_conns = [
        {
            "src_ip": k[0],
            "src_port": k[1],
            "dst_ip": k[2],
            "dst_port": k[3],
            "proto": k[4],
            "packets": v,
        }
        for k, v in connections.most_common(50)
    ]

    ip_summary = [
        {
            "ip": ip,
            "packets": data["packets"],
            "bytes": data["bytes"],
            "unique_ports_count": len(data["ports"]),
        }
        for ip, data in sorted(
            ip_activity.items(), key=lambda x: x[1]["packets"], reverse=True
        )[:50]
    ]

    suspicious_domains = (
        sorted(dns_df[dns_df["suspicious"]]["query_name"].unique().tolist())
        if not dns_df.empty
        else []
    )

    report = {
        "source_pcap": str(pcap_path),
        "protocols": dict(protocols.most_common()),
        "total_dns_queries": len(dns_records),
        "suspicious_domains": suspicious_domains,
        "top_connections": top_conns,
        "top_ips": ip_summary,
    }
    with (out_dir / "summary_report.json").open("w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    if not dns_df.empty:
        dns_df["bucket"] = dns_df["dt"].dt.floor("1min")
        series = dns_df.groupby("bucket").size()

        plt.figure(figsize=(10, 4.5))
        plt.plot(series.index, series.values, marker="o", linewidth=1.8)
        plt.title("DNS Queries Over Time")
        plt.xlabel("Time (1-minute buckets)")
        plt.ylabel("Number of DNS Queries")
        plt.grid(True, linestyle="--", alpha=0.5)
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        plt.savefig(out_dir / "dns_over_time.png", dpi=150)
        plt.close()

    print(f"Готово: {pcap_path.name} -> {out_dir}")
    print(f"Протоколы: {dict(protocols.most_common(6))}")
    print(f"DNS-запросов: {len(dns_records)}, подозрительных доменов: {len(suspicious_domains)}")


def main() -> None:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="PCAP forensics artifact extractor")
    parser.add_argument(
        "pcap",
        nargs="?",
        type=Path,
        default=resolve_default_pcap(script_dir),
        help="Путь к файлу дампа (.pcap / .pcapng)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=script_dir / "output",
        help="Папка для результатов",
    )
    args = parser.parse_args()
    analyze_capture(args.pcap, args.output)


if __name__ == "__main__":
    main()