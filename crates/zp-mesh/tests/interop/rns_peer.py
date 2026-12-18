#!/usr/bin/env python3
"""A stock Reticulum peer for the live interop test (`tests/rnsd_interop.rs`).

Runs a real `RNS.Reticulum` instance (RNS 1.6.x) with transport enabled and
one TCPServerInterface on 127.0.0.1:<port>, owns the destination
`zeropoint.interop.peer`, and talks to the test over stdin/stdout as JSON
lines. Nothing here is special-cased for ZeroPoint: a `zp-mesh` node that
can exchange announces, links and packets with this process can do so with
any `rnsd`.

Usage: rns_peer.py <port> <configdir>
Commands on stdin: announce | link <dest_hex> | packet <dest_hex> | quit
"""
import json, os, sys, threading, time

import RNS

port, configdir = int(sys.argv[1]), sys.argv[2]
if port == 0:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
# Interface access codes: set ZP_RNS_IFAC_NETNAME / ZP_RNS_IFAC_PASSPHRASE
# and the server interface admits only packets carrying a valid IFAC.
ifac_lines = ""
if os.environ.get("ZP_RNS_IFAC_NETNAME"):
    ifac_lines += f"    network_name = {os.environ['ZP_RNS_IFAC_NETNAME']}\n"
if os.environ.get("ZP_RNS_IFAC_PASSPHRASE"):
    ifac_lines += f"    passphrase = {os.environ['ZP_RNS_IFAC_PASSPHRASE']}\n"
# A second instance can connect to a first one (ZP_RNS_UPSTREAM=port) so a
# test can stand up a two-hop topology: zp-mesh → this → upstream, or the
# reverse. Both instances run transport.
upstream = os.environ.get("ZP_RNS_UPSTREAM")
upstream_lines = ""
if upstream:
    upstream_lines = f"""  [[TCP Upstream]]
    type = TCPClientInterface
    enabled = yes
    target_host = 127.0.0.1
    target_port = {int(upstream)}
{ifac_lines}"""
os.makedirs(configdir, exist_ok=True)
with open(os.path.join(configdir, "config"), "w") as f:
    f.write(f"""[reticulum]
  enable_transport = Yes
  share_instance = No
  panic_on_interface_error = No
[logging]
  loglevel = 4
[interfaces]
  [[TCP Server]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = {port}
{ifac_lines}{upstream_lines}""")

out_lock = threading.Lock()
def emit(event, **kw):
    kw["event"] = event
    with out_lock:
        sys.stdout.write(json.dumps(kw) + "\n")
        sys.stdout.flush()

# Keep stdout for the JSON protocol: Reticulum's log goes to a file.
RNS.logfile = os.environ.get("ZP_RNS_LOGFILE", os.path.join(configdir, "rns.log"))
RNS.logdest = RNS.LOG_FILE
reticulum = RNS.Reticulum(configdir=configdir, loglevel=int(os.environ.get("ZP_RNS_LOGLEVEL", "4")))
# The reference stamps its announces (STAMP_DESTINATIONS) at
# DESTINATION_VALUE = 25.0, which takes a while in Python. Stamps are not
# enforced by anyone in 1.6.1; a cheaper stamp exercises the same path.
RNS.Transport.DESTINATION_VALUE = float(os.environ.get("ZP_RNS_STAMP_VALUE", "8"))
identity = RNS.Identity()
dest = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, "zeropoint", "interop", "peer")
dest.set_proof_strategy(RNS.Destination.PROVE_NONE)
dest.set_link_cost(0)

links = []

def on_packet(data, packet):
    emit("packet", data=data.hex())

def on_link_packet(data, packet):
    emit("link_data", data=data.hex(), link_id=packet.link.link_id.hex())
    # Reply over the same link.
    RNS.Packet(packet.link, b"rns-reply:" + data).send()

def on_identified(link, remote_identity):
    emit("link_identified", link_id=link.link_id.hex(), identity=remote_identity.hash.hex())

import hashlib
def on_resource_concluded(resource):
    # `resource.data` is a readable at completion; report what arrived so the
    # test can compare it with what it sent.
    data = resource.data.read() if resource.status == RNS.Resource.COMPLETE and hasattr(resource.data, "read") else b""
    emit("resource", link_id=resource.link.link_id.hex() if resource.link else None,
         status=resource.status, size=len(data), sha256=hashlib.sha256(data).hexdigest(),
         hash=resource.hash.hex())

def on_inbound_link(link):
    links.append(link)
    link.set_packet_callback(on_link_packet)
    link.set_remote_identified_callback(on_identified)
    link.set_resource_strategy(RNS.Link.ACCEPT_ALL)
    link.set_resource_concluded_callback(on_resource_concluded)
    link.set_link_closed_callback(lambda l: emit("link_closed", link_id=l.link_id.hex()))
    emit("inbound_link", link_id=link.link_id.hex(), rtt=link.rtt)

dest.set_packet_callback(on_packet)
dest.set_link_established_callback(on_inbound_link)

class Handler:
    aspect_filter = "zeropoint.agent.receipts"
    def received_announce(self, destination_hash, announced_identity, app_data):
        emit("announce", destination=destination_hash.hex(), identity=announced_identity.hash.hex(),
             app_data_len=len(app_data) if app_data else 0,
             hops=RNS.Transport.hops_to(destination_hash),
             has_path=RNS.Transport.has_path(destination_hash),
             stamp_value=RNS.Identity.recall_stamp_value(destination_hash),
             link_cost=RNS.Identity.recall_link_cost(destination_hash))
RNS.Transport.register_announce_handler(Handler())

emit("ready", port=port, identity=identity.hash.hex(), destination=dest.hash.hex(),
     transport_identity=RNS.Transport.identity.hash.hex(),
     destination_name="zeropoint.interop.peer", rns_version=RNS.__version__,
     public_key=identity.get_public_key().hex())

def outbound_link(dest_hex):
    dh = bytes.fromhex(dest_hex)
    ident = RNS.Identity.recall(dh)
    if ident is None:
        emit("error", message=f"no identity for {dest_hex}")
        return
    out = RNS.Destination(ident, RNS.Destination.OUT, RNS.Destination.SINGLE, "zeropoint", "agent", "receipts")
    def established(link):
        links.append(link)
        link.set_resource_strategy(RNS.Link.ACCEPT_ALL)
        link.set_resource_concluded_callback(on_resource_concluded)
        emit("outbound_link", link_id=link.link_id.hex(), rtt=link.rtt)
        link.set_packet_callback(lambda d, p: emit("link_data", data=d.hex(), link_id=link.link_id.hex()))
        RNS.Packet(link, b"hello-from-rns").send()
        emit("link_sent", link_id=link.link_id.hex())
    def closed(link):
        emit("link_closed", link_id=link.link_id.hex(), reason=link.teardown_reason)
    RNS.Link(out, established_callback=established, closed_callback=closed)
    emit("link_requested", destination=dest_hex)

def outbound_packet(dest_hex):
    dh = bytes.fromhex(dest_hex)
    ident = RNS.Identity.recall(dh)
    if ident is None:
        emit("error", message=f"no identity for {dest_hex}")
        return
    out = RNS.Destination(ident, RNS.Destination.OUT, RNS.Destination.SINGLE, "zeropoint", "agent", "receipts")
    p = RNS.Packet(out, b"direct-from-rns")
    p.send()
    emit("packet_sent", destination=dest_hex, size=len(p.raw))

for line in sys.stdin:
    cmd = line.strip().split()
    if not cmd:
        continue
    try:
        if cmd[0] == "announce":
            dest.announce(app_data=b"rns-peer")
            emit("announced", destination=dest.hash.hex(), stamp=bool(dest.stamp))
        elif cmd[0] == "link":
            outbound_link(cmd[1])
        elif cmd[0] == "packet":
            outbound_packet(cmd[1])
        elif cmd[0] == "status":
            emit("status", links=[l.link_id.hex() for l in links],
                 ifac_violations=[getattr(i, "ifac_violations", 0) for i in RNS.Transport.interfaces],
                 link_states=[l.status for l in links],
                 keepalives=[l.keepalive for l in links],
                 no_inbound_for=[l.no_inbound_for() for l in links])
        elif cmd[0] == "resource":
            # Send a resource of <size> bytes over link <link_id> (compressible
            # pattern, so the receiver's bz2 path runs too).
            target = bytes.fromhex(cmd[1]); size = int(cmd[2])
            payload = (b"zp-resource-" * (size // 12 + 1))[:size]
            for l in links:
                if l.link_id == target:
                    def sent(resource):
                        emit("resource_sent", link_id=cmd[1], status=resource.status, hash=resource.hash.hex())
                    r = RNS.Resource(payload, l, callback=sent)
                    emit("resource_advertised", link_id=cmd[1], size=size, sha256=hashlib.sha256(payload).hexdigest(), hash=r.hash.hex())
        elif cmd[0] == "close":
            # Tear a link down from this side (sends LINKCLOSE).
            target = bytes.fromhex(cmd[1])
            for l in links:
                if l.link_id == target:
                    l.teardown()
                    emit("closed", link_id=cmd[1])
        elif cmd[0] == "quit":
            break
    except Exception as e:
        emit("error", message=str(e))

emit("bye")
