import re, sys
p = sys.argv[1] if len(sys.argv) > 1 else "detector.py"
s = open(p).read()
if "ignored_udp_ports" in s:
    print("already patched"); sys.exit()
s = s.replace(
    '    allowlist: tuple[str, ...] = ()       # CIDRs of authorised scanners, e.g. ("10.0.0.5/32",)\n',
    '    allowlist: tuple[str, ...] = ()       # CIDRs of authorised scanners, e.g. ("10.0.0.5/32",)\n'
    '    # Routine UDP that fans out to many servers: STUN (3478) and Tailscale WireGuard (41641).\n'
    '    # Any machine running Tailscale probes ~80 relay servers this way every few minutes.\n'
    '    ignored_udp_ports: tuple[int, ...] = (3478, 41641)\n', 1)
s = s.replace(
    '        if self._is_allowlisted(ev.src_ip):\n            return None\n',
    '        if self._is_allowlisted(ev.src_ip):\n            return None\n'
    '        if ev.proto == "udp" and ev.dst_port in cfg.ignored_udp_ports:\n            return None\n', 1)
assert s.count("ignored_udp_ports") == 2, "patch did not apply"
open(p, "w").write(s)
print("patched", p)
