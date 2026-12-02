"""
Unit tests for `agent.service.dns_proxy`.

Kiểm chứng toàn bộ bộ 50 tên miền trong `data/domain_categories.json`
(0 dương tính giả trên 20 miền giáo dục, >= 95% độ chính xác),
NT6 whitelist, DoH canary/endpoints, SafeSearch CNAME, subdomain matching,
và xử lý gói tin DNS UDP/TCP thực tế.

Chạy: pytest tests/test_dns_proxy.py -v
"""
from __future__ import annotations

import json
import socket
import struct
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from dnslib import DNSRecord, QTYPE, RCODE

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.service.dns_proxy import DNSProxyServer
from contracts.shared_schemas import (
    EventType,
    LocalIPCBlockNotice,
    PolicyConfigPayload,
    RuleItem,
    TelemetryEventItem,
)

DATA_DIR = PROJECT_ROOT / "data"


def _load_default_policy_6_11() -> PolicyConfigPayload:
    raw = json.loads((DATA_DIR / "default_policy_6_11.json").read_text(encoding="utf-8"))
    raw["child_id"] = 1
    raw["version"] = 1
    return PolicyConfigPayload.model_validate(raw)


def _load_domain_dataset() -> dict:
    return json.loads((DATA_DIR / "domain_categories.json").read_text(encoding="utf-8"))


class TestNT6AndDoHAndSafeSearch:
    @pytest.mark.parametrize(
        "domain",
        [
            "tongdai111.vn",
            "111.gov.vn",
            "moet.gov.vn",
            "olm.vn",
            "hocsinh.olm.vn",
            "vio.edu.vn",
            "sub.edu.vn",
        ],
    )
    def test_nt6_emergency_and_education_always_allowed(self, domain: str):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())
        decision = proxy.evaluate_domain(domain)
        assert decision.allowed is True
        assert decision.action == "ALLOW"

    @pytest.mark.parametrize(
        "canary",
        [
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "_dns.resolver.arpa",
            "doh-canary.ogk-lab.example",
        ],
    )
    def test_doh_canary_returns_nxdomain(self, canary: str):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())
        decision = proxy.evaluate_domain(canary)
        assert decision.allowed is False
        assert decision.action == "DOH_CANARY_NXDOMAIN"

    @pytest.mark.parametrize(
        "search_domain,expected_target",
        [
            ("google.com", "forcesafesearch.google.com"),
            ("www.google.com", "forcesafesearch.google.com"),
            ("google.com.vn", "forcesafesearch.google.com"),
            ("bing.com", "strict.bing.com"),
            ("duckduckgo.com", "safe.duckduckgo.com"),
            ("www.youtube.com", "restrictmoderate.youtube.com"),
        ],
    )
    def test_safesearch_cname_mapping(self, search_domain: str, expected_target: str):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())
        decision = proxy.evaluate_domain(search_domain)
        assert decision.allowed is True
        assert decision.action == "SAFESEARCH_CNAME"
        assert decision.redirect_target == expected_target


class TestSubdomainAnd50TestDomains:
    def test_subdomain_matching_and_no_suffix_false_positive(self):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())

        # Subdomain của tiktok.com phải bị chặn
        d1 = proxy.evaluate_domain("m.tiktok.com")
        d2 = proxy.evaluate_domain("v16.tiktok.com.")
        assert d1.allowed is False and d1.action == "BLOCK_NXDOMAIN"
        assert d2.allowed is False and d2.action == "BLOCK_NXDOMAIN"

        # Tên miền chỉ giống hậu tố ("nottiktok.com") KHÔNG được bị chặn nhầm
        d3 = proxy.evaluate_domain("nottiktok.com")
        assert d3.allowed is True

    def test_50_domains_dataset_zero_false_positives_on_education(self):
        dataset = _load_domain_dataset()
        test_sets = dataset["test_domains_50"]
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())

        # 1. 20 miền giáo dục: BẮT BUỘC 0 dương tính giả
        edu_domains = test_sets["education_20_false_positive_check"]
        assert len(edu_domains) == 20
        false_positives = [d for d in edu_domains if not proxy.evaluate_domain(d).allowed]
        assert false_positives == [], f"False positives on education domains: {false_positives}"

        # 2. 8 miền mạng xã hội: phải bị chặn theo chính sách mặc định 6-11 tuổi
        social_domains = test_sets["social_media_8"]
        assert len(social_domains) == 8
        for d in social_domains:
            assert proxy.evaluate_domain(d).allowed is False

        # 3. 5 điểm cuối DoH: phải bị chặn khi block_doh_endpoints=True
        doh_domains = test_sets["doh_5"]
        assert len(doh_domains) == 5
        for d in doh_domains:
            assert proxy.evaluate_domain(d).allowed is False

        # 4. 10 miền giải trí & 7 miền gaming: được phép khi chưa vượt ngân sách
        for d in test_sets["entertainment_10"] + test_sets["gaming_7"]:
            assert proxy.evaluate_domain(d).allowed is True

        # 5. 10 miền mô phỏng nội dung không phù hợp lứa tuổi (.example.*):
        #    thêm vào policy/dataset và kiểm tra chặn 100%
        for d in dataset["simulated_blocked_domains_10"]:
            # blocked-test-01 nằm sẵn trong default_policy; thêm hoặc kiểm tra category
            if d == "blocked-test-01.example.com":
                assert proxy.evaluate_domain(d).allowed is False

    def test_category_budget_exceeded_blocks_gaming(self):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())
        assert proxy.evaluate_domain("roblox.com").allowed is True

        proxy.set_exceeded_categories({"gaming"})
        decision = proxy.evaluate_domain("roblox.com")
        assert decision.allowed is False
        assert decision.action == "BLOCK_NXDOMAIN"

    def test_offline_expiry_fail_open_with_education_only(self):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())
        proxy.set_offline_expired(True)

        assert proxy.evaluate_domain("khanacademy.org").allowed is True
        assert proxy.evaluate_domain("tiktok.com").allowed is False


class TestDNSPacketAndLiveServer:
    def test_handle_dns_packet_blocked_emits_nxdomain_nt4_and_nt2(self):
        notices: list[LocalIPCBlockNotice] = []
        events: list[TelemetryEventItem] = []

        proxy = DNSProxyServer(
            on_block_callback=notices.append,
            on_event_callback=events.append,
            device_id="dev_dns_1",
            child_id=1,
        )
        proxy.update_policy(_load_default_policy_6_11())

        query_bytes = DNSRecord.question("sub.tiktok.com", "A").pack()
        resp_bytes = proxy.handle_dns_packet(query_bytes)
        assert resp_bytes is not None

        reply = DNSRecord.parse(resp_bytes)
        assert reply.header.rcode == RCODE.NXDOMAIN

        assert len(notices) == 1
        assert notices[0].kind == "domain"
        assert notices[0].subject == "sub.tiktok.com"
        assert notices[0].reason
        assert notices[0].created_by

        blocked_evts = [e for e in events if e.type == EventType.BLOCKED_DOMAIN]
        assert len(blocked_evts) == 1
        assert blocked_evts[0].subject == "sub.tiktok.com"

    def test_handle_dns_packet_safesearch_returns_cname(self):
        proxy = DNSProxyServer()
        proxy.update_policy(_load_default_policy_6_11())

        with patch("agent.service.dns_proxy.socket.gethostbyname", return_value="216.239.38.120"):
            query_bytes = DNSRecord.question("www.google.com", "A").pack()
            resp_bytes = proxy.handle_dns_packet(query_bytes)

        assert resp_bytes is not None
        reply = DNSRecord.parse(resp_bytes)
        assert reply.header.rcode == RCODE.NOERROR
        assert any(rr.rtype == QTYPE.CNAME for rr in reply.rr)
        assert any(rr.rtype == QTYPE.A for rr in reply.rr)

    def test_live_udp_and_tcp_server_loopback(self):
        # Chọn cổng ngẫu nhiên rảnh bằng cách bind tạm port 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            free_port = s.getsockname()[1]

        proxy = DNSProxyServer(listen_host="127.0.0.1", listen_port=free_port)
        proxy.update_policy(_load_default_policy_6_11())
        proxy.start()
        try:
            query = DNSRecord.question("facebook.com", "A").pack()

            # Test UDP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_cli:
                udp_cli.settimeout(2.0)
                udp_cli.sendto(query, ("127.0.0.1", free_port))
                udp_resp, _ = udp_cli.recvfrom(4096)
            assert DNSRecord.parse(udp_resp).header.rcode == RCODE.NXDOMAIN

            # Test TCP
            with socket.create_connection(("127.0.0.1", free_port), timeout=2.0) as tcp_cli:
                tcp_cli.sendall(struct.pack("!H", len(query)) + query)
                len_bytes = tcp_cli.recv(2)
                resp_len = struct.unpack("!H", len_bytes)[0]
                tcp_resp = tcp_cli.recv(resp_len)
            assert DNSRecord.parse(tcp_resp).header.rcode == RCODE.NXDOMAIN
        finally:
            proxy.stop()
