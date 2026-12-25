"""
Local Filtering DNS Proxy (Member A — `/agent/service/dns_proxy.py`).

Listens on `127.0.0.1:53` (UDP and TCP) and enforces:
1. NT6 Emergency Whitelist: Domains in `NT6_IMMUTABLE_WHITELIST_DOMAINS` (111, education portals)
   MUST ALWAYS resolve normally and NEVER be blocked.
2. DoH Countermeasure (F2):
   - Return NXDOMAIN for DoH canary domains (`use-application-dns.net`, `mask.icloud.com`, etc.)
   - Block known DoH endpoints (`dns.google`, `cloudflare-dns.com`, etc.) when `policy.block_doh_endpoints` is True.
3. SafeSearch Enforcement (F2):
   - Map `google.com`, `www.google.com`, `bing.com`, `duckduckgo.com` to SafeSearch VIPs/CNAMEs
     (e.g., `forcesafesearch.google.com`, `strict.bing.com`, `safe.duckduckgo.com`).
4. Domain & Subdomain Filtering (F2 + NT4):
   - Match exact domain OR any subdomain (`sub.tiktok.com` matches `tiktok.com`).
   - Return `NXDOMAIN`, emit `LocalIPCBlockNotice` to Tray UI with `reason` + `created_by`,
     and enqueue NT2-compliant `blocked_domain` event (bare domain only!).
5. Upstream Forwarding:
   - Forward allowed queries to upstream resolver (e.g., `8.8.8.8:53` or `1.1.1.1:53`)
     and record latency samples for M4 performance reporting.
"""
from __future__ import annotations

import json
import logging
import socket
import socketserver
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set

from dnslib import A, CNAME, DNSHeader, DNSQuestion, DNSRecord, QTYPE, RCODE, RR

from contracts.shared_schemas import (
    EventType,
    LocalIPCBlockNotice,
    PolicyConfigPayload,
    RuleItem,
    TelemetryEventItem,
    is_nt6_protected_domain,
    is_valid_nt2_subject,
)

logger = logging.getLogger("ogk.agent.dns_proxy")

DEFAULT_CATEGORIES_PATH = (
    Path(__file__).resolve().parents[2] / "data" / "domain_categories.json"
)


@dataclass
class DNSFilterDecision:
    allowed: bool
    action: str  # "ALLOW" | "BLOCK_NXDOMAIN" | "SAFESEARCH_CNAME" | "DOH_CANARY_NXDOMAIN"
    reason: str = ""
    created_by: str = ""
    redirect_target: Optional[str] = None


class DomainCatalog:
    """Bộ phân loại tên miền an toàn nạp từ `data/domain_categories.json`."""

    def __init__(self, json_path: Path = DEFAULT_CATEGORIES_PATH) -> None:
        self.doh_canary_domains: Set[str] = set()
        self.doh_endpoints: Set[str] = set()
        self.safesearch_rules: Dict[str, str] = {}
        self.domain_to_category: Dict[str, str] = {}
        self._load(json_path)

    def _load(self, json_path: Path) -> None:
        if not json_path.exists():
            logger.warning("Domain catalog not found at %s; using minimal defaults", json_path)
            self.doh_canary_domains = {"use-application-dns.net", "mask.icloud.com"}
            self.doh_endpoints = {"dns.google", "cloudflare-dns.com"}
            self.safesearch_rules = {
                "google.com": "forcesafesearch.google.com",
                "www.google.com": "forcesafesearch.google.com",
                "bing.com": "strict.bing.com",
                "www.bing.com": "strict.bing.com",
                "duckduckgo.com": "safe.duckduckgo.com",
            }
            return

        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.doh_canary_domains = {
            d.strip().lower().rstrip(".") for d in data.get("doh_canary_domains", [])
        }
        self.doh_endpoints = {
            d.strip().lower().rstrip(".") for d in data.get("doh_endpoints", [])
        }
        self.safesearch_rules = {
            k.strip().lower().rstrip("."): v.strip().lower().rstrip(".")
            for k, v in data.get("safesearch_rules", {}).items()
        }
        for category_name, domains in data.get("categories", {}).items():
            for d in domains:
                self.domain_to_category[d.strip().lower().rstrip(".")] = category_name

    def lookup_category(self, domain: str) -> Optional[str]:
        """Tra cứu nhóm danh mục theo tên miền chính xác hoặc tên miền cha."""
        for candidate in iter_domain_and_parents(domain):
            if candidate in self.domain_to_category:
                return self.domain_to_category[candidate]
        return None


def iter_domain_and_parents(domain: str) -> Iterable[str]:
    """Sinh lần lượt tên miền và các tên miền cha: `a.b.tiktok.com` -> `b.tiktok.com` -> `tiktok.com`."""
    parts = domain.strip().lower().rstrip(".").split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate:
            yield candidate


def _match_rule_list(domain: str, rules: List[RuleItem]) -> Optional[RuleItem]:
    """Khớp tên miền hoặc bất kỳ subdomain nào với danh sách `RuleItem`."""
    rule_map = {r.target.strip().lower().rstrip("."): r for r in rules}
    for candidate in iter_domain_and_parents(domain):
        if candidate in rule_map:
            return rule_map[candidate]
    return None


def _match_domain_set(domain: str, domain_set: Set[str]) -> bool:
    """Trả True nếu `domain` hoặc tên miền cha của nó nằm trong `domain_set`."""
    return any(candidate in domain_set for candidate in iter_domain_and_parents(domain))


class _DNSUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, proxy: "DNSProxyServer"):
        self.proxy = proxy
        super().__init__(server_address, RequestHandlerClass)


class _DNSUDPServerIPv6(_DNSUDPServer):
    address_family = socket.AF_INET6


class _DNSTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, proxy: "DNSProxyServer"):
        self.proxy = proxy
        super().__init__(server_address, RequestHandlerClass)


class _DNSTCPServerIPv6(_DNSTCPServer):
    address_family = socket.AF_INET6


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        proxy: DNSProxyServer = self.server.proxy  # type: ignore[attr-defined]
        response = proxy.handle_dns_packet(data, is_tcp=False)
        if response:
            sock.sendto(response, self.client_address)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        proxy: DNSProxyServer = self.server.proxy  # type: ignore[attr-defined]
        conn: socket.socket = self.request
        conn.settimeout(5.0)
        try:
            length_bytes = conn.recv(2)
            if len(length_bytes) < 2:
                return
            msg_len = struct.unpack("!H", length_bytes)[0]
            data = b""
            while len(data) < msg_len:
                chunk = conn.recv(msg_len - len(data))
                if not chunk:
                    break
                data += chunk
            if not data:
                return
            response = proxy.handle_dns_packet(data, is_tcp=True)
            if response:
                conn.sendall(struct.pack("!H", len(response)) + response)
        except OSError:
            pass


class DNSProxyServer:
    """UDP/TCP DNS proxy bound to 127.0.0.1:53 with NT2/NT4/NT6 filtering."""

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_dns: str = "8.8.8.8",
        on_block_callback: Optional[Callable[[LocalIPCBlockNotice], None]] = None,
        on_event_callback: Optional[Callable[[TelemetryEventItem], None]] = None,
        catalog_path: Path = DEFAULT_CATEGORIES_PATH,
        device_id: Optional[str] = None,
        child_id: Optional[int] = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.on_block_callback = on_block_callback
        self.on_event_callback = on_event_callback
        self.device_id = device_id
        self.child_id = child_id

        self.catalog = DomainCatalog(catalog_path)
        self._policy: Optional[PolicyConfigPayload] = None
        self._lock = threading.Lock()
        self._paused: bool = False
        self._locked: bool = False
        self._offline_expired: bool = False
        self._exceeded_categories: Set[str] = set()

        # Cooldown chống spam popup/event khi browser gửi nhiều query liên tiếp
        self._recent_notice_mono: Dict[str, float] = {}
        self._recent_query_event_mono: Dict[str, float] = {}

        # Lưu mẫu độ trễ (ms) phục vụ đo hiệu năng M4
        self.latency_samples_ms: List[float] = []

        self._udp_server: Optional[_DNSUDPServer] = None
        self._tcp_server: Optional[_DNSTCPServer] = None
        self._udp6_server: Optional[_DNSUDPServerIPv6] = None
        self._tcp6_server: Optional[_DNSTCPServerIPv6] = None
        self._udp_thread: Optional[threading.Thread] = None
        self._tcp_thread: Optional[threading.Thread] = None
        self._udp6_thread: Optional[threading.Thread] = None
        self._tcp6_thread: Optional[threading.Thread] = None
        self.secondary_upstream_dns: str = "1.1.1.1" if upstream_dns != "1.1.1.1" else "8.8.8.8"

    def update_policy(self, policy: PolicyConfigPayload) -> None:
        """Atomically swap active policy after HMAC verification."""
        with self._lock:
            self._policy = policy

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng lọc (NT1 tray-not-visible guard hoặc PAUSE_2H)."""
        with self._lock:
            self._paused = paused

    def set_locked(self, locked: bool) -> None:
        """Khóa mạng ngoài NT6 khi máy đang ở trạng thái bị khóa (LOCK_NOW / hết giờ / ngoài lịch)."""
        with self._lock:
            self._locked = locked

    def set_offline_expired(self, expired: bool) -> None:
        """Đánh dấu đã quá `offline_expiry_days` mất kết nối Server."""
        with self._lock:
            self._offline_expired = expired

    def set_exceeded_categories(self, categories: Set[str]) -> None:
        """Cập nhật các nhóm danh mục đã hết ngân sách thời gian ngày."""
        with self._lock:
            self._exceeded_categories = set(categories)

    def evaluate_domain(self, qname: str) -> DNSFilterDecision:
        """Pure policy evaluation function (dễ unit-test với 50 tên miền kiểm thử).

        Thứ tự ưu tiên:
        1. NT6 Whitelist (`is_nt6_protected_domain`) -> ALLOW
        2. DoH Canary (`use-application-dns.net`...) -> DOH_CANARY_NXDOMAIN
        3. DoH Endpoints (`dns.google`...) khi `block_doh_endpoints=True` -> BLOCK_NXDOMAIN
        4. SafeSearch (`google.com`, `bing.com`, `duckduckgo.com`...) -> SAFESEARCH_CNAME
        5. Khi tạm dừng (`_paused=True`) -> ALLOW
        6. `policy.allowed_domains` -> ALLOW
        7. `policy.blocked_domains` (gồm subdomain) -> BLOCK_NXDOMAIN
        8. `policy.category_rules` (gồm subdomain + offline expiry mode) -> BLOCK_NXDOMAIN / ALLOW
        9. Mặc định -> ALLOW
        """
        domain = qname.strip().lower().rstrip(".")
        if not domain:
            return DNSFilterDecision(allowed=True, action="ALLOW")

        # 1. NT6: Tuyệt đối không bao giờ chặn tổng đài 111 / cổng giáo dục
        if is_nt6_protected_domain(domain):
            return DNSFilterDecision(
                allowed=True,
                action="ALLOW",
                reason="Danh sách miễn chặn an toàn trẻ em & giáo dục (NT6)",
                created_by="OGK NT6",
            )

        with self._lock:
            policy = self._policy
            paused = self._paused
            locked = self._locked
            offline_expired = self._offline_expired
            exceeded_categories = set(self._exceeded_categories)

        # 1b. Khi máy đang bị khóa (hết giờ / ngoài lịch / LOCK_NOW) -> chặn toàn bộ web ngoài NT6
        if locked and not paused:
            return DNSFilterDecision(
                allowed=False,
                action="BLOCK_NXDOMAIN",
                reason="Máy tính đang ở chế độ khóa (hết giờ sử dụng hoặc phụ huynh tạm khóa).",
                created_by="OGK Lock Enforcement",
            )

        # 2. DoH Canary (luôn trả NXDOMAIN để trình duyệt rơi về DNS hệ thống)
        if _match_domain_set(domain, self.catalog.doh_canary_domains):
            return DNSFilterDecision(
                allowed=False,
                action="DOH_CANARY_NXDOMAIN",
                reason="Tắt DNS-over-HTTPS tự động để duy trì bộ lọc an toàn",
                created_by="OGK Policy (DoH Countermeasure)",
            )

        # 3. DoH Endpoints
        block_doh = policy.block_doh_endpoints if policy is not None else True
        if block_doh and _match_domain_set(domain, self.catalog.doh_endpoints):
            return DNSFilterDecision(
                allowed=False,
                action="BLOCK_NXDOMAIN",
                reason="Chặn máy chủ DNS-over-HTTPS (DoH) để tránh vượt bộ lọc",
                created_by="OGK Policy (DoH Countermeasure)",
            )

        enforce_safe = policy.enforce_safesearch if policy is not None else True

        if paused or policy is None:
            if enforce_safe and domain in self.catalog.safesearch_rules and not paused:
                return DNSFilterDecision(
                    allowed=True,
                    action="SAFESEARCH_CNAME",
                    reason="Cưỡng chế tìm kiếm an toàn (SafeSearch)",
                    created_by="OGK Policy (SafeSearch)",
                    redirect_target=self.catalog.safesearch_rules[domain],
                )
            return DNSFilterDecision(allowed=True, action="ALLOW")

        # 4. Allowlist tường minh của phụ huynh
        allowed_rule = _match_rule_list(domain, policy.allowed_domains)
        if allowed_rule is not None:
            if enforce_safe and domain in self.catalog.safesearch_rules:
                return DNSFilterDecision(
                    allowed=True,
                    action="SAFESEARCH_CNAME",
                    reason="Cưỡng chế tìm kiếm an toàn (SafeSearch)",
                    created_by="OGK Policy (SafeSearch)",
                    redirect_target=self.catalog.safesearch_rules[domain],
                )
            return DNSFilterDecision(
                allowed=True,
                action="ALLOW",
                reason=allowed_rule.reason,
                created_by=allowed_rule.created_by,
            )

        # 5. Blocklist tường minh (hỗ trợ cả subdomain — ưu tiên TRƯỚC SafeSearch để chặn được cả www.youtube.com!)
        blocked_rule = _match_rule_list(domain, policy.blocked_domains)
        if blocked_rule is not None:
            return DNSFilterDecision(
                allowed=False,
                action="BLOCK_NXDOMAIN",
                reason=blocked_rule.reason,
                created_by=blocked_rule.created_by,
            )

        # 6. Kiểm tra theo 6 nhóm danh mục (`category_rules`)
        category = self.catalog.lookup_category(domain)
        if category is not None:
            # Nếu quá hạn offline (`fail_open_with_education_only`): mở nhóm education
            if offline_expired and category == "education":
                return DNSFilterDecision(
                    allowed=True,
                    action="ALLOW",
                    reason="Mở nhóm giáo dục theo chính sách hết hạn offline (NT6/F4)",
                    created_by="OGK Offline Policy",
                )

            for cat_rule in policy.category_rules:
                if cat_rule.category.value == category:
                    if cat_rule.blocked or category in exceeded_categories:
                        return DNSFilterDecision(
                            allowed=False,
                            action="BLOCK_NXDOMAIN",
                            reason=cat_rule.reason,
                            created_by=cat_rule.created_by,
                        )
                    break

        # 7. SafeSearch CNAME (chỉ áp dụng cho tên miền KHÔNG bị chặn)
        if enforce_safe and domain in self.catalog.safesearch_rules:
            return DNSFilterDecision(
                allowed=True,
                action="SAFESEARCH_CNAME",
                reason="Cưỡng chế tìm kiếm an toàn (SafeSearch)",
                created_by="OGK Policy (SafeSearch)",
                redirect_target=self.catalog.safesearch_rules[domain],
            )

        return DNSFilterDecision(allowed=True, action="ALLOW")

    def _emit_block_notice(self, domain: str, decision: DNSFilterDecision) -> None:
        if self.on_block_callback is None:
            return
        now_mono = time.monotonic()
        last_mono = self._recent_notice_mono.get(domain, 0.0)
        if now_mono - last_mono < 5.0:
            return
        self._recent_notice_mono[domain] = now_mono

        notice = LocalIPCBlockNotice(
            kind="domain",
            subject=domain,
            reason=decision.reason or "Trang web bị chặn bởi chính sách gia đình",
            created_by=decision.created_by or "OGK Policy",
            occurred_at=datetime.now(timezone.utc),
            can_request_unlock=True,
            can_report_false_positive=True,
        )
        try:
            self.on_block_callback(notice)
        except Exception as exc:
            logger.warning("on_block_callback failed: %s", exc)

    def _emit_event(self, event_type: EventType, domain: str) -> None:
        if self.on_event_callback is None:
            return
        cleaned = domain.strip().lower().rstrip(".")
        if not is_valid_nt2_subject(cleaned, event_type):
            return

        if event_type == EventType.DOMAIN_QUERY:
            now_mono = time.monotonic()
            last_mono = self._recent_query_event_mono.get(cleaned, 0.0)
            if now_mono - last_mono < 30.0:
                return
            self._recent_query_event_mono[cleaned] = now_mono

        event = TelemetryEventItem(
            idempotency_key=f"dns_{event_type.value}_{uuid.uuid4().hex[:16]}",
            ts=datetime.now(timezone.utc),
            device_id=self.device_id,
            child_id=self.child_id,
            type=event_type,
            subject=cleaned,
            duration_sec=0,
        )
        try:
            self.on_event_callback(event)
        except Exception as exc:
            logger.warning("on_event_callback failed: %s", exc)

    def _forward_upstream(self, packet: bytes, is_tcp: bool = False) -> Optional[bytes]:
        """Chuyển tiếp gói tin DNS sang Upstream DNS (`8.8.8.8:53`, dự phòng `1.1.1.1:53`)."""
        upstreams = [self.upstream_dns, self.secondary_upstream_dns]
        for upstream in upstreams:
            if is_tcp:
                try:
                    with socket.create_connection((upstream, 53), timeout=2.5) as sock:
                        sock.sendall(struct.pack("!H", len(packet)) + packet)
                        len_bytes = sock.recv(2)
                        if len(len_bytes) < 2:
                            continue
                        resp_len = struct.unpack("!H", len_bytes)[0]
                        buf = b""
                        while len(buf) < resp_len:
                            chunk = sock.recv(resp_len - len(buf))
                            if not chunk:
                                break
                            buf += chunk
                        if buf:
                            return buf
                except OSError as exc:
                    logger.warning("Upstream TCP forward (%s) failed: %s", upstream, exc)
                    continue
            else:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sock.settimeout(2.5)
                        sock.sendto(packet, (upstream, 53))
                        resp, _ = sock.recvfrom(65535)
                        if resp:
                            return resp
                except OSError as exc:
                    logger.warning("Upstream UDP forward (%s) failed: %s", upstream, exc)
                    continue
        return None

    def _build_safesearch_reply(self, request: DNSRecord, target_cname: str) -> bytes:
        """Tạo phản hồi CNAME + phân giải trực tiếp bản ghi từ Upstream DNS (KHÔNG gọi OS DNS tránh vòng lặp!)."""
        reply = request.reply()
        qname = request.q.qname
        qtype = request.q.qtype
        reply.add_answer(
            RR(
                rname=qname,
                rtype=QTYPE.CNAME,
                rclass=1,
                ttl=60,
                rdata=CNAME(target_cname),
            )
        )
        # Query target_cname directly from upstream DNS (never socket.gethostbyname!)
        if qtype in (QTYPE.A, QTYPE.AAAA):
            qtype_name = QTYPE[qtype]
            upstream_q = DNSRecord.question(target_cname, qtype=qtype_name)
            raw_up = self._forward_upstream(upstream_q.pack(), is_tcp=False)
            if raw_up:
                try:
                    parsed_up = DNSRecord.parse(raw_up)
                    for rr in parsed_up.rr:
                        reply.add_answer(rr)
                except Exception:
                    pass
        return reply.pack()

    def handle_dns_packet(self, packet: bytes, is_tcp: bool = False) -> Optional[bytes]:
        """Phân tích gói tin DNS, áp dụng luật lọc và trả gói tin phản hồi."""
        t0 = time.perf_counter()
        try:
            request = DNSRecord.parse(packet)
        except Exception as exc:
            logger.debug("Invalid DNS packet: %s", exc)
            return None

        if not request.questions:
            return None

        qname = str(request.q.qname).rstrip(".").lower()
        decision = self.evaluate_domain(qname)

        if decision.action == "DOH_CANARY_NXDOMAIN":
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            resp_bytes = reply.pack()
        elif decision.action == "BLOCK_NXDOMAIN":
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            self._emit_block_notice(qname, decision)
            self._emit_event(EventType.BLOCKED_DOMAIN, qname)
            resp_bytes = reply.pack()
        elif decision.action == "SAFESEARCH_CNAME" and decision.redirect_target:
            self._emit_event(EventType.DOMAIN_QUERY, qname)
            resp_bytes = self._build_safesearch_reply(request, decision.redirect_target)
        else:
            self._emit_event(EventType.DOMAIN_QUERY, qname)
            resp_bytes = self._forward_upstream(packet, is_tcp=is_tcp)
            if resp_bytes is None:
                reply = request.reply()
                reply.header.rcode = RCODE.SERVFAIL
                resp_bytes = reply.pack()

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if len(self.latency_samples_ms) < 1000:
            self.latency_samples_ms.append(elapsed_ms)
        return resp_bytes

    def start(self) -> None:
        """Khởi chạy cả UDP và TCP DNS listeners trên IPv4 (`127.0.0.1`) và IPv6 (`::1`)."""
        if self._udp_server is not None:
            return

        self._udp_server = _DNSUDPServer(
            (self.listen_host, self.listen_port), _UDPHandler, self
        )
        actual_port = self._udp_server.server_address[1]
        self._tcp_server = _DNSTCPServer(
            (self.listen_host, actual_port), _TCPHandler, self
        )

        self._udp_thread = threading.Thread(
            target=self._udp_server.serve_forever,
            name="ogk-dns-udp",
            daemon=True,
        )
        self._tcp_thread = threading.Thread(
            target=self._tcp_server.serve_forever,
            name="ogk-dns-tcp",
            daemon=True,
        )
        self._udp_thread.start()
        self._tcp_thread.start()

        # Also bind IPv6 loopback [::1] so Windows 11 IPv6 DNS queries never hit a dead port!
        if self.listen_host == "127.0.0.1" and socket.has_ipv6:
            try:
                self._udp6_server = _DNSUDPServerIPv6(("::1", actual_port), _UDPHandler, self)
                self._tcp6_server = _DNSTCPServerIPv6(("::1", actual_port), _TCPHandler, self)
                self._udp6_thread = threading.Thread(
                    target=self._udp6_server.serve_forever,
                    name="ogk-dns-udp6",
                    daemon=True,
                )
                self._tcp6_thread = threading.Thread(
                    target=self._tcp6_server.serve_forever,
                    name="ogk-dns-tcp6",
                    daemon=True,
                )
                self._udp6_thread.start()
                self._tcp6_thread.start()
                logger.info("DNSProxyServer also listening on [::1]:%d (IPv6 UDP+TCP)", actual_port)
            except OSError as exc:
                logger.debug("IPv6 [::1]:%d bind skipped: %s", actual_port, exc)
                self._udp6_server = None
                self._tcp6_server = None

        logger.info("DNSProxyServer listening on %s:%d (UDP+TCP)", self.listen_host, actual_port)

    def stop(self) -> None:
        """Dừng cả IPv4 và IPv6 UDP/TCP DNS listeners sạch sẽ."""
        for attr in ("_udp_server", "_tcp_server", "_udp6_server", "_tcp6_server"):
            srv = getattr(self, attr, None)
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
                setattr(self, attr, None)
        for attr in ("_udp_thread", "_tcp_thread", "_udp6_thread", "_tcp6_thread"):
            th = getattr(self, attr, None)
            if th is not None:
                th.join(timeout=3.0)
                setattr(self, attr, None)
        logger.info("DNSProxyServer stopped")
