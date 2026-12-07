import argparse, socket, time, sys

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.sendrecv import sr1
from dataclasses import dataclass


conf.verb = 0


@dataclass
class TraceConfig:
    target_ip: str
    proto: str
    port: int
    timeout: float
    max_steps: int


def check_range(min_val: float, max_val: float, is_int: bool = False):
    def validator(raw: str):
        try:
            val = int(raw) if is_int else float(raw)
        except ValueError:
            raise argparse.ArgumentTypeError(f"ожидалось число, получено: {raw}")

        if not (min_val <= val <= max_val):
            raise argparse.ArgumentTypeError(
                f"значение должно быть в пределах от {min_val} до {max_val}"
            )
        return val

    return validator


class PacketTracer:
    def __init__(self, cfg: TraceConfig):
        self.cfg = cfg
        self.base_sport = 33434

    def _build_probe(self, ttl: int):
        ip_layer = IP(dst=self.cfg.target_ip, ttl=ttl)
        src_port = self.base_sport + ttl

        if self.cfg.proto == "icmp":
            return ip_layer / ICMP(id=ttl, seq=ttl)
        if self.cfg.proto == "tcp":
            return ip_layer / TCP(sport=src_port, dport=self.cfg.port, flags="S")
        return ip_layer / UDP(sport=src_port, dport=self.cfg.port)

    def _reached_target(self, pkt) -> bool:
        if self.cfg.proto == "icmp":
            return pkt.haslayer(ICMP) and pkt[ICMP].type == 0
        if self.cfg.proto == "tcp":
            if not pkt.haslayer(TCP):
                return False
            tcp_flags = str(pkt[TCP].flags)
            return "R" in tcp_flags or ("S" in tcp_flags and "A" in tcp_flags)
        if self.cfg.proto == "udp":
            if pkt.haslayer(UDP):
                return True
            return (
                pkt.haslayer(ICMP)
                and pkt[ICMP].type == 3
                and pkt[ICMP].code == 3
            )
        return False

    def run(self):
        for step in range(1, self.cfg.max_steps + 1):
            probe = self._build_probe(step)
            time_start = time.time()
            response = sr1(probe, timeout=self.cfg.timeout)
            rtt_ms = (time.time() - time_start) * 1000

            if response is None or not response.haslayer(IP):
                print(f"{step} *")
                continue

            node_ip = response[IP].src
            print(f"{step} {node_ip} {rtt_ms:.2f}ms")

            if self._reached_target(response):
                break


def parse() -> TraceConfig:
    parser = argparse.ArgumentParser(prog="traceroute")
    parser.add_argument("-t", dest="timeout", type=check_range(0.01, 60.0), default=2.0)
    parser.add_argument("-p", dest="port", type=check_range(1, 65535, is_int=True), default=53)
    parser.add_argument("-n", dest="max_steps", type=check_range(1, 255, is_int=True), default=30)
    parser.add_argument("ip")
    parser.add_argument("protocol", choices=["tcp", "udp", "icmp"])

    args = parser.parse_args()

    try:
        resolved_ip = socket.gethostbyname(args.ip)
    except socket.gaierror:
        parser.error(f"не удалось распознать адрес: {args.ip}")

    return TraceConfig(
        target_ip=resolved_ip,
        proto=args.protocol,
        port=args.port,
        timeout=args.timeout,
        max_steps=args.max_steps,
    )


def main():
    try:
        config = parse()
        tracer = PacketTracer(config)
        tracer.run()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()