import argparse
import itertools
import select
import socket
import sys
import threading
import time
import zlib

LOGIN_ENCRYPTION_REQUEST = 0x01
LOGIN_ENCRYPTION_RESPONSE = 0x01
LOGIN_SUCCESS = 0x02
LOGIN_SET_COMPRESSION = 0x03
HANDSHAKE_ID = 0x00


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def auto_int(x):
    return int(x, 0)


def varint(buf, i=0):
    v = 0
    for s in range(0, 35, 7):
        if i >= len(buf):
            return None, i
        b = buf[i]
        i += 1
        v |= (b & 0x7F) << s
        if not (b & 0x80):
            return v, i
    raise ValueError("varint too long")


class Framer:
    def __init__(self):
        self.buf = bytearray()
        self.compressed = False

    def feed(self, data):
        self.buf.extend(data)

    def pop(self):
        n, j = varint(self.buf)
        if n is None or j + n > len(self.buf):
            return None
        raw = bytes(self.buf[:j + n])
        body = raw[j:]
        del self.buf[:j + n]
        if self.compressed:
            d, k = varint(body)
            if d is None:
                raise ValueError("bad compression header")
            inner = body[k:]
            if d:
                inner = zlib.decompress(inner)
            return raw, inner
        return raw, body

    def rest(self):
        out = bytes(self.buf)
        self.buf.clear()
        return out


class Session:
    def __init__(self, cid, args, spec, shots):
        self.cid = cid
        self.args = args
        self.spec = spec
        self.shots = shots
        self.login = None
        self.hs = threading.Event()
        self.manual = threading.Event()
        self.enc_at = None
        self.s2c_cipher_bytes = 0
        self.spent = False
        self.sockets = []

    def ready(self):
        a = self.args
        return (
            self.enc_at is not None
            and not self.spent
            and time.monotonic() - self.enc_at >= a.arm_delay
            and self.s2c_cipher_bytes >= a.arm_bytes
        )

    def close(self):
        self.hs.set()
        for s in self.sockets:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Hub:
    def __init__(self):
        self.lock = threading.Lock()
        self.sessions = set()
        self.current = None

    def add(self, s):
        with self.lock:
            self.sessions.add(s)
            self.current = s

    def remove(self, s):
        with self.lock:
            self.sessions.discard(s)
            if self.current is s:
                self.current = None

    def close_all(self):
        with self.lock:
            targets = list(self.sessions)
        for s in targets:
            s.close()


def plain_phase(src, dst, fr, sess, c2s):
    while True:
        pkt = fr.pop()
        if pkt is None:
            data = src.recv(4096)
            if not data:
                return "closed"
            fr.feed(data)
            continue
        raw, body = pkt
        pid, _ = varint(body)
        if c2s:
            if sess.login is None and pid == HANDSHAKE_ID:
                i = 1
                _, i = varint(body, i)
                n, i = varint(body, i)
                if n is None:
                    raise ValueError("bad handshake")
                i += n + 2
                nxt, i = varint(body, i)
                sess.login = nxt in (2, 3)
                sess.hs.set()
                dst.sendall(raw)
                continue
            if sess.login and pid == LOGIN_ENCRYPTION_RESPONSE:
                dst.sendall(raw)
                sess.enc_at = time.monotonic()
                log(f"[{sess.cid}] c2s cipher boundary (encryption response)")
                return "cipher"
            dst.sendall(raw)
            if sess.login is False:
                return "relay"
        else:
            sess.hs.wait()
            if sess.login is None:
                return "closed"
            if not sess.login:
                dst.sendall(raw)
                return "relay"
            if pid == LOGIN_ENCRYPTION_REQUEST:
                dst.sendall(raw)
                log(f"[{sess.cid}] s2c cipher boundary (encryption request)")
                return "cipher"
            if pid == LOGIN_SET_COMPRESSION:
                fr.compressed = True
            if pid == LOGIN_SUCCESS:
                dst.sendall(raw)
                log(f"[{sess.cid}] login completed without encryption, passthrough only")
                return "relay"
            dst.sendall(raw)


def cipher_phase(src, dst, fr, sess, c2s):
    rest = fr.rest()
    if rest:
        if not c2s:
            sess.s2c_cipher_bytes += len(rest)
        dst.sendall(rest)
    spec = sess.spec
    while True:
        data = src.recv(4096)
        if not data:
            return
        if c2s and sess.ready():
            if sess.args.trigger == "auto" or sess.manual.is_set():
                n = spec["len"]
                if len(data) == n or (sess.args.split and len(data) > n):
                    via = "manual" if sess.manual.is_set() else "auto"
                    head = bytearray(data[:n])
                    head[spec["off"]] ^= spec["delta"]
                    dst.sendall(bytes(head))
                    sess.spent = True
                    sess.manual.clear()
                    log(
                        f"[{sess.cid}] shot {next(sess.shots)} fired ({via}): mode={sess.args.mode} "
                        f"len={n} off={spec['off']} delta=0x{spec['delta']:02x} dst=0x{spec['dst']:02x} "
                        f"hold={sess.args.hold_ms}ms (one-shot spent, reconnect to re-arm)"
                    )
                    tail = data[n:]
                    time.sleep(sess.args.hold_ms / 1000.0)
                    if sess.args.cut:
                        sess.close()
                        return
                    if tail:
                        dst.sendall(tail)
                    continue
        if not c2s:
            sess.s2c_cipher_bytes += len(data)
        dst.sendall(data)


def relay(src, dst, fr):
    rest = fr.rest()
    if rest:
        dst.sendall(rest)
    while True:
        data = src.recv(65536)
        if not data:
            return
        dst.sendall(data)


def pump(src, dst, sess, c2s):
    fr = Framer()
    try:
        mode = plain_phase(src, dst, fr, sess, c2s)
        if mode == "cipher":
            cipher_phase(src, dst, fr, sess, c2s)
        elif mode == "relay":
            relay(src, dst, fr)
    except (OSError, ValueError, zlib.error):
        pass
    finally:
        sess.close()


def handle(client, peer, args, spec, shots, cid, hub):
    try:
        up = socket.create_connection((args.upstream_host, args.upstream_port), timeout=10)
    except OSError as e:
        log(f"[{cid}] upstream connect failed: {e}")
        client.close()
        return
    up.settimeout(None)
    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sess = Session(cid, args, spec, shots)
    sess.sockets = [client, up]
    hub.add(sess)
    log(f"[{cid}] connect {peer[0]}:{peer[1]} -> {args.upstream_host}:{args.upstream_port} mode={args.mode} trigger={args.trigger}")
    ts = [
        threading.Thread(target=pump, args=(client, up, sess, True), daemon=True),
        threading.Thread(target=pump, args=(up, client, sess, False), daemon=True),
    ]
    for t in ts:
        t.start()
    try:
        for t in ts:
            t.join()
    finally:
        hub.remove(sess)
        client.close()
        up.close()
        log(f"[{cid}] closed")


def handle_command(cmd, hub, stop, args):
    if cmd in ("q", "quit", "exit"):
        log("quit requested")
        stop.set()
    elif cmd in ("h", "help", "?"):
        log("commands: <Enter>=queue manual shot | s=status | q=quit | Ctrl+C=exit")
    elif cmd in ("s", "status"):
        s = hub.current
        if s is None:
            log("status: no active connection")
        else:
            log(f"status: ready={s.ready()} spent={s.spent} pending={s.manual.is_set()} s2c_cipher_bytes={s.s2c_cipher_bytes}")
    elif cmd == "":
        s = hub.current
        if s is None:
            log("manual: no active connection")
        elif s.spent:
            log("manual: connection already spent; reconnect to re-arm")
        else:
            s.manual.set()
            if s.ready():
                log(f"manual: shot queued; will morph next matching C2S segment (len={s.spec['len']})")
            else:
                log("manual: shot queued; waiting for play arming, then next matching C2S segment")
    else:
        log(f"unknown command {cmd!r} (h for help)")


def console_loop(hub, stop, args):
    use_select = True
    while not stop.is_set():
        if use_select:
            try:
                r, _, _ = select.select([sys.stdin], [], [], 0.25)
            except (OSError, ValueError, AttributeError):
                use_select = False
                continue
            if not r:
                continue
            line = sys.stdin.readline()
        else:
            line = sys.stdin.readline()
        if not line:
            stop.set()
            break
        handle_command(line.strip(), hub, stop, args)


def accept_loop(srv, args, spec, hub, stop, workers):
    shots = itertools.count(1)
    ids = itertools.count(1)
    while not stop.is_set():
        try:
            c, peer = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        t = threading.Thread(target=handle, args=(c, peer, args, spec, shots, next(ids), hub), daemon=True)
        t.start()
        workers.append(t)


def build_spec(args):
    if args.mode == "difficulty":
        dst = 0x04 if args.dst_id is None else args.dst_id
        spec = {"len": 4, "off": 2, "delta": args.src_id ^ dst, "dst": dst}
    elif args.mode == "lock":
        dst = 0x1D if args.dst_id is None else args.dst_id
        spec = {"len": 4, "off": 2, "delta": args.src_id ^ dst, "dst": dst}
    else:
        spec = {"len": 14, "off": 3, "delta": args.drop_action ^ 0x04, "dst": 0x04}
    if args.target_len is not None:
        spec["len"] = args.target_len
    if args.offset is not None:
        spec["off"] = args.offset
    if args.delta is not None:
        spec["delta"] = args.delta
    if not 0 <= spec["delta"] <= 255 or not 0 <= spec["off"] < spec["len"]:
        raise SystemExit("invalid morph spec")
    return spec


def make_args(p):
    p.add_argument("--listen-host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=25566)
    p.add_argument("--upstream-host", default="127.0.0.1")
    p.add_argument("--upstream-port", type=int, default=25565)
    p.add_argument("--mode", choices=("difficulty", "lock", "drop"), default="difficulty")
    p.add_argument("--trigger", choices=("manual", "auto"), default="manual")
    p.add_argument("--src-id", type=auto_int, default=0x2B)
    p.add_argument("--dst-id", type=auto_int)
    p.add_argument("--drop-action", type=auto_int, default=0)
    p.add_argument("--hold-ms", type=int, default=80)
    p.add_argument("--arm-delay", type=float, default=2.0)
    p.add_argument("--arm-bytes", type=int, default=4096)
    p.add_argument("--split", action="store_true")
    p.add_argument("--cut", action="store_true")
    p.add_argument("--target-len", type=auto_int)
    p.add_argument("--offset", type=auto_int)
    p.add_argument("--delta", type=auto_int)
    return p.parse_args()


def main():
    args = make_args(argparse.ArgumentParser())
    spec = build_spec(args)
    hub = Hub()
    stop = threading.Event()
    workers = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.listen_host, args.listen_port))
    srv.listen(16)
    srv.settimeout(0.5)
    log(f"listening {args.listen_host}:{args.listen_port} -> {args.upstream_host}:{args.upstream_port} mode={args.mode} trigger={args.trigger} spec={spec}")
    if args.trigger == "manual":
        log("press <Enter> to queue a shot, then perform the in-game action; h=help q=quit Ctrl+C=exit")
    ct = threading.Thread(target=console_loop, args=(hub, stop, args), daemon=True)
    ct.start()
    try:
        accept_loop(srv, args, spec, hub, stop, workers)
    except KeyboardInterrupt:
        log("interrupt received, shutting down")
    finally:
        stop.set()
        try:
            srv.close()
        except OSError:
            pass
        hub.close_all()
        ct.join(timeout=0.6)
        for t in workers:
            t.join(timeout=2)
        log("shutdown complete")


if __name__ == "__main__":
    main()