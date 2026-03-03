"""Nmap XML output parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from ..models.findings import VulnerabilityFinding


@dataclass
class NmapHost:
    ip: str
    hostname: str | None = None
    status: str = "up"
    ports: list[NmapPort] = field(default_factory=list)


@dataclass
class NmapPort:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    version: str = ""
    product: str = ""


class NmapParser:
    """Parse nmap XML output into structured data and findings."""

    @staticmethod
    def parse_xml(xml_content: str) -> list[NmapHost]:
        hosts: list[NmapHost] = []
        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError:
            return hosts

        for host_elem in root.findall("host"):
            addr_elem = host_elem.find("address")
            if addr_elem is None:
                continue
            ip = addr_elem.get("addr", "")

            hostname = None
            hostnames_elem = host_elem.find("hostnames")
            if hostnames_elem is not None:
                hn = hostnames_elem.find("hostname")
                if hn is not None:
                    hostname = hn.get("name")

            status_elem = host_elem.find("status")
            status = status_elem.get("state", "up") if status_elem is not None else "up"

            ports: list[NmapPort] = []
            for port_elem in host_elem.findall(".//port"):
                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.get("state") != "open":
                    continue
                svc_elem = port_elem.find("service")
                ports.append(NmapPort(
                    port=int(port_elem.get("portid", "0")),
                    protocol=port_elem.get("protocol", "tcp"),
                    state="open",
                    service=svc_elem.get("name", "") if svc_elem is not None else "",
                    version=svc_elem.get("version", "") if svc_elem is not None else "",
                    product=svc_elem.get("product", "") if svc_elem is not None else "",
                ))

            hosts.append(NmapHost(ip=ip, hostname=hostname, status=status, ports=ports))
        return hosts

    @staticmethod
    def extract_http_targets(hosts: list[NmapHost]) -> list[str]:
        """Extract HTTP/HTTPS URLs from parsed nmap hosts."""
        targets: list[str] = []
        for host in hosts:
            for port in host.ports:
                if any(s in port.service for s in ("http", "https", "ssl")):
                    scheme = "https" if "ssl" in port.service or port.port == 443 else "http"
                    targets.append(f"{scheme}://{host.ip}:{port.port}")
        return targets

    @staticmethod
    def to_findings(hosts: list[NmapHost]) -> list[VulnerabilityFinding]:
        """Convert parsed hosts into VulnerabilityFinding objects."""
        findings: list[VulnerabilityFinding] = []
        for host in hosts:
            for port in host.ports:
                findings.append(
                    VulnerabilityFinding.from_nmap_service(
                        ip=host.ip,
                        port=port.port,
                        service=port.service,
                        version=f"{port.product} {port.version}".strip(),
                    )
                )
        return findings
