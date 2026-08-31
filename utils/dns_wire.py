import socket
import struct
import random
import time
import select
from typing import Dict, Any, List, Optional, Tuple
from utils.logger import logger

RECORD_TYPE_MAP = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "DS": 43,
    "DNSKEY": 48
}

RECORD_INT_MAP = {v: k for k, v in RECORD_TYPE_MAP.items()}

class DNSWireClient:
    """
    Pure Python standard-library DNS UDP wire-format query client and packet parser.
    Zero external dependencies. Supports A, AAAA, CNAME, NS, MX, TXT, SOA, DNSKEY, DS records,
    EDNS0 (DO bit for DNSSEC), transaction ID validation, AD flag parsing, and strict timeout enforcement.
    """

    @staticmethod
    def query(
        hostname: str,
        record_type: str = "A",
        server_ip: str = "1.1.1.1",
        port: int = 53,
        timeout: float = 3.0,
        cancel_event: Optional[Any] = None
    ) -> Dict[str, Any]:
        """
        Executes a DNS UDP wire query against server_ip:port.
        """
        if cancel_event and cancel_event.is_set():
            return {
                "status": "SKIPPED",
                "error": "Query cancelled by user.",
                "response_time_ms": 0.0,
                "answers": [],
                "records": []
            }

        qtype_int = RECORD_TYPE_MAP.get(record_type.upper(), 1)
        tx_id = random.randint(1, 65535)

        try:
            packet = DNSWireClient._build_query_packet(tx_id, hostname, qtype_int)
        except Exception as build_err:
            return {
                "status": "ERROR",
                "error": f"Failed to build DNS packet: {build_err}",
                "response_time_ms": 0.0,
                "answers": [],
                "records": []
            }

        start_t = time.time()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            sock.sendto(packet, (server_ip, port))

            readable, _, _ = select.select([sock], [], [], timeout)
            if not readable:
                dur_ms = (time.time() - start_t) * 1000.0
                return {
                    "status": "TIMEOUT",
                    "error": f"DNS query to {server_ip}:{port} timed out after {timeout}s",
                    "response_time_ms": round(dur_ms, 2),
                    "answers": [],
                    "records": []
                }

            if cancel_event and cancel_event.is_set():
                return {
                    "status": "SKIPPED",
                    "error": "Query cancelled by user.",
                    "response_time_ms": 0.0,
                    "answers": [],
                    "records": []
                }

            data, addr = sock.recvfrom(4096)
            dur_ms = (time.time() - start_t) * 1000.0

            return DNSWireClient._parse_response(data, tx_id, dur_ms, server_ip, record_type)

        except (socket.timeout, TimeoutError):
            dur_ms = (time.time() - start_t) * 1000.0
            return {
                "status": "TIMEOUT",
                "error": f"DNS query to {server_ip}:{port} timed out",
                "response_time_ms": round(dur_ms, 2),
                "answers": [],
                "records": []
            }
        except Exception as e:
            dur_ms = (time.time() - start_t) * 1000.0
            if "timeout" in str(e).lower() or "timed out" in str(e).lower():
                return {
                    "status": "TIMEOUT",
                    "error": f"DNS query to {server_ip}:{port} timed out",
                    "response_time_ms": round(dur_ms, 2),
                    "answers": [],
                    "records": []
                }
            return {
                "status": "ERROR",
                "error": f"DNS socket error: {str(e)}",
                "response_time_ms": round(dur_ms, 2),
                "answers": [],
                "records": []
            }
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    @staticmethod
    def _build_query_packet(tx_id: int, hostname: str, qtype_int: int) -> bytes:
        header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 1)

        qname = b""
        for part in hostname.strip(".").split("."):
            encoded = part.encode("utf-8")
            qname += bytes([len(encoded)]) + encoded
        qname += b"\x00"

        question = qname + struct.pack("!HH", qtype_int, 1)
        opt_rr = b"\x00" + struct.pack("!HHH", 41, 4096, 0x8000) + b"\x00\x00"

        return header + question + opt_rr

    @staticmethod
    def _parse_response(
        data: bytes,
        expected_tx_id: int,
        dur_ms: float,
        server_ip: str,
        requested_type: str
    ) -> Dict[str, Any]:
        if len(data) < 12:
            return {
                "status": "ERROR",
                "error": "Malformed response: packet shorter than 12-byte DNS header",
                "response_time_ms": round(dur_ms, 2),
                "answers": [],
                "records": []
            }

        tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])

        if tx_id != expected_tx_id:
            return {
                "status": "ERROR",
                "error": f"Transaction ID mismatch: expected {expected_tx_id}, got {tx_id}",
                "response_time_ms": round(dur_ms, 2),
                "answers": [],
                "records": []
            }

        rcode = flags & 0x000F
        ad_flag = bool(flags & 0x0020)

        rcode_map = {
            0: ("SUCCESS", "NOERROR"),
            2: ("SERVFAIL", "SERVFAIL"),
            3: ("NXDOMAIN", "NXDOMAIN"),
            5: ("REFUSED", "REFUSED")
        }

        status, rcode_name = rcode_map.get(rcode, ("ERROR", f"RCODE_{rcode}"))

        offset = 12

        try:
            for _ in range(qdcount):
                _, offset = DNSWireClient._decode_domain_name(data, offset)
                offset += 4
        except Exception:
            return {
                "status": "ERROR",
                "error": "Malformed DNS question section",
                "response_time_ms": round(dur_ms, 2),
                "answers": [],
                "records": []
            }

        answers = []
        records = []
        cname_found = None
        dnssec_evidence = ad_flag

        total_rrs = ancount + nscount + arcount
        for i in range(total_rrs):
            if offset >= len(data):
                break
            try:
                name, offset = DNSWireClient._decode_domain_name(data, offset)
                if offset + 10 > len(data):
                    break
                type_, class_, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset+10])
                offset += 10
                rdata_offset = offset
                offset += rdlen

                if offset > len(data):
                    break

                r_type_str = RECORD_INT_MAP.get(type_, f"TYPE_{type_}")

                if type_ in [43, 48]:
                    dnssec_evidence = True

                parsed_val = None
                if type_ == 1 and rdlen == 4:
                    parsed_val = socket.inet_ntoa(data[rdata_offset:rdata_offset+4])
                elif type_ == 28 and rdlen == 16:
                    parsed_val = socket.inet_ntop(socket.AF_INET6, data[rdata_offset:rdata_offset+16])
                elif type_ == 5:
                    cname_val, _ = DNSWireClient._decode_domain_name(data, rdata_offset)
                    parsed_val = cname_val
                    cname_found = cname_val
                elif type_ == 2:
                    ns_val, _ = DNSWireClient._decode_domain_name(data, rdata_offset)
                    parsed_val = ns_val
                elif type_ == 15:
                    if rdlen >= 3:
                        pref = struct.unpack("!H", data[rdata_offset:rdata_offset+2])[0]
                        mx_host, _ = DNSWireClient._decode_domain_name(data, rdata_offset+2)
                        parsed_val = f"{pref} {mx_host}"
                elif type_ == 16:
                    txt_parts = []
                    t_off = rdata_offset
                    while t_off < rdata_offset + rdlen:
                        t_len = data[t_off]
                        t_off += 1
                        txt_str = data[t_off:t_off+t_len].decode('utf-8', 'replace')
                        txt_parts.append(txt_str)
                        t_off += t_len
                    parsed_val = " ".join(txt_parts)
                elif type_ == 6:
                    mname, s_off = DNSWireClient._decode_domain_name(data, rdata_offset)
                    rname, s_off = DNSWireClient._decode_domain_name(data, s_off)
                    if s_off + 20 <= rdata_offset + rdlen:
                        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", data[s_off:s_off+20])
                        parsed_val = f"Primary NS: {mname}, Admin: {rname}, Serial: {serial}"

                if parsed_val:
                    records.append({
                        "name": name,
                        "type": r_type_str,
                        "ttl": ttl,
                        "data": parsed_val
                    })
                    if i < ancount:
                        answers.append(parsed_val)
            except Exception as parse_err:
                logger.debug(f"Error parsing RR at offset {offset}: {parse_err}")
                break

        raw_ev = f"Server: {server_ip}:{53} | RCODE: {rcode_name} | Answers: {len(answers)} | AD_Flag: {ad_flag}"

        return {
            "status": status,
            "rcode": rcode,
            "rcode_name": rcode_name,
            "response_time_ms": round(dur_ms, 2),
            "answers": answers,
            "records": records,
            "canonical_name": cname_found,
            "ad_flag": ad_flag,
            "dnssec_evidence": dnssec_evidence,
            "error": None if status == "SUCCESS" else f"Resolver returned {rcode_name}",
            "raw_evidence": raw_ev
        }

    @staticmethod
    def _decode_domain_name(data: bytes, offset: int, max_hops: int = 10) -> Tuple[str, int]:
        labels = []
        original_offset = None
        hops = 0

        while True:
            if offset >= len(data) or hops > max_hops:
                break
            length = data[offset]

            if length == 0:
                offset += 1
                break

            if (length & 0xC0) == 0xC0:
                if offset + 1 >= len(data):
                    break
                if original_offset is None:
                    original_offset = offset + 2
                pointer = ((length & 0x3F) << 8) | data[offset + 1]
                offset = pointer
                hops += 1
                continue

            offset += 1
            if offset + length > len(data):
                break
            label = data[offset:offset+length].decode('utf-8', 'replace')
            labels.append(label)
            offset += length

        final_offset = original_offset if original_offset is not None else offset
        return ".".join(labels), final_offset
