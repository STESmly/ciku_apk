#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
QQ 官方机器人 API 中转代理（固定 IP 白名单解决方案）
======================================================

作用
----
QQ 开放平台要求机器人的请求来源 IP 加入白名单，而家庭宽带 / 手机网络 IP 不固定。
本脚本在**固定 IP 的服务器**上运行，把 APK 对 QQ 官机（api.bot.qq.com）的所有请求
原封不动地转发给 QQ 官方，即"APK 怎么连官机，就怎么连这个代理，代理再转给官机"。
这样只需要把**服务器 IP** 加入 QQ 开放平台的 IP 白名单即可，APK 侧无需真实公网 IP。

转发内容（全部透明透传，不做任何修改）：
  1. HTTP 请求（发消息 / 查询 / 审批 / 富媒体 prepare/finish/merge 等）
     → 转发到 https://api.bot.qq.com（或 sandbox.api.bot.qq.com）
  2. WebSocket 长连接（wss://api.bot.qq.com/websocket 事件推送）
     → 完整双向字节中继（握手后不做帧解析，直接管道）
  3. 换取 access_token（POST /app/getAppAccessToken）→ 同样转发

路径约定（APK 侧在 bot 配置里填"服务器代理地址"时使用）：
  代理地址（origin）           例：http://1.2.3.4:8787  或 https://relay.example.com
  HTTP 请求  → {origin}/qq/prod/路径        （prod 环境）
             → {origin}/qq/sandbox/路径     （沙箱环境）
  WS 长连接  → ws(s)://{origin}/qq/prod/websocket
             → ws(s)://{origin}/qq/sandbox/websocket
  不带 /qq/<mode>/ 前缀的请求按 --mode 默认值转发（默认 prod）。

  ⚠ 富媒体分片上传中，QQ 返回的"预签名分片 URL"指向 QQ 自己的 CDN（已签名鉴权），
    由 APK 直连 CDN 上传，**不经过本代理**，也无需 IP 白名单。其余 API 调用全部过代理。

安全说明
--------
本脚本默认**完全透明**（不校验任何凭证，与"VPN"等价）。若部署在公网，建议：
  - 只对可信来源放行（防火墙白名单 / 云安全组）；
  - 或在本脚本前套一层带 Basic Auth 的反向代理（nginx/caddy），
    并把 APK 的代理地址填成 `http://user:pass@host:port`（OkHttp 会自动带 Basic 认证头，
    本脚本会原样转发该头到 QQ——QQ 会忽略无关头，无副作用）。
  - 或设置 --token：开启后每个请求必须携带 `X-Relay-Token: <token>` 头，否则 403。

用法
----
  # 纯 HTTP/WS（APK 里填 http://服务器IP:8787）
  python3 qq_relay_server.py --port 8787

  # 指定默认环境 + 可选 token 鉴权
  python3 qq_relay_server.py --port 8787 --mode prod --token mysecret

  # 直接对外提供 HTTPS/WSS（需域名证书；或前面套 nginx/caddy 做 TLS 终结）
  python3 qq_relay_server.py --port 8443 --tls-cert fullchain.pem --tls-key privkey.pem

  # 用 systemd / supervisor / screen 常驻运行即可。
"""

import argparse
import base64
import hashlib
import http.client
import json
import logging
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

PROD_HOST = "api.bot.qq.com"
SANDBOX_HOST = "sandbox.api.bot.qq.com"
WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# 转发时剔除的逐跳（hop-by-hop）头
_HOP_BY_HOP = {
    "connection", "proxy-connection", "keep-alive", "te", "trailer",
    "transfer-encoding", "upgrade", "proxy-authenticate", "proxy-authorization",
    "content-length",
}

log = logging.getLogger("qq-relay")


# ---------------------------------------------------------------------------
# 处理器
# ---------------------------------------------------------------------------

class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "QQRelay/1.0"
    timeout = 60  # HTTP 中继的读写超时；WS 中继会重置为 None

    # ---- 基础工具 ----------------------------------------------------------

    def log_message(self, fmt, *args):
        log.debug("%s - %s", self.client_address[0], fmt % args)

    def _send_raw(self, status: int, reason: str, headers, body: bytes):
        """按原始字节写出完整 HTTP 响应（不经 BaseHTTPRequestHandler 的自动头）。"""
        try:
            self.wfile.write(("HTTP/1.1 %d %s\r\n" % (status, reason)).encode("latin-1"))
            for k, v in headers:
                # 防止头注入（k/v 理论上来自 http.client 解析，仍做防御）
                safe_k = str(k).replace("\r", "").replace("\n", "")
                safe_v = str(v).replace("\r", "").replace("\n", "")
                self.wfile.write(("%s: %s\r\n" % (safe_k, safe_v)).encode("latin-1"))
            self.wfile.write(b"\r\n")
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _json(self, status: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send_raw(status, "OK", [("Content-Type", "application/json; charset=utf-8"),
                                      ("Content-Length", str(len(body)))], body)

    def _error(self, status: int, message: str):
        body = json.dumps({"error": message}, ensure_ascii=False).encode("utf-8")
        self._send_raw(status, "Error", [("Content-Type", "application/json; charset=utf-8"),
                                         ("Content-Length", str(len(body)))], body)

    # ---- 路径 / 模式解析 ----------------------------------------------------

    def _resolve(self):
        """把客户端路径解析为 (mode, 转发路径)。支持 /qq/prod/ 与 /qq/sandbox/ 前缀。"""
        mode = self.server.default_mode
        fwd = self.path
        for m in ("prod", "sandbox"):
            marker = "/qq/%s/" % m
            idx = self.path.find(marker)
            if idx != -1:
                mode = m
                fwd = self.path[idx + len(marker):]
                break
        # 剥掉前缀后必须以 / 开头（否则请求行非法，上游网关直接 400）
        if fwd and not fwd.startswith("/"):
            fwd = "/" + fwd
        return mode, fwd

    # ---- 入口 ---------------------------------------------------------------

    def _dispatch(self):
        mode, fwd = self._resolve()

        # 健康检查
        if fwd in ("", "/", "/health"):
            self._json(200, {"ok": True, "mode": mode,
                             "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                             "forward": self._host(mode)})
            return

        # 可选 token 鉴权
        if self.server.relay_token:
            got = self.headers.get("X-Relay-Token", "")
            if got != self.server.relay_token:
                log.warning("403 from %s: bad relay token", self.client_address[0])
                self._error(403, "forbidden: bad X-Relay-Token")
                return

        # WebSocket 升级 → 双向中继
        upgrade = (self.headers.get("Upgrade") or "").lower()
        if "websocket" in upgrade:
            self._relay_ws(mode, fwd)
            return

        # 普通 HTTP → 原样转发
        self._relay_http(mode, fwd)

    def _host(self, mode: str) -> str:
        return SANDBOX_HOST if mode == "sandbox" else PROD_HOST

    def do_GET(self):    self._dispatch()
    def do_POST(self):   self._dispatch()
    def do_PUT(self):    self._dispatch()
    def do_PATCH(self):  self._dispatch()
    def do_DELETE(self): self._dispatch()

    # ---- HTTP 中继 ----------------------------------------------------------

    def _relay_http(self, mode: str, fwd: str):
        host = self._host(mode)
        method = self.command
        t0 = time.time()
        try:
            # 1) 读取客户端请求体
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length > 0 else b""

            # 2) 组装转发头（剔除逐跳头，Host 交给 http.client 按官方域名设置）
            headers = {}
            for k, v in self.headers.items():
                lk = k.lower()
                if lk in _HOP_BY_HOP or lk == "host":
                    continue
                headers[k] = v
            headers["Connection"] = "close"  # 强制上游读完即关，方便按 EOF 取 body

            # 3) 转发到 QQ 官方
            conn = http.client.HTTPSConnection(host, timeout=30)
            try:
                conn.request(method, fwd, body=body or None, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                resp_headers = []
                for k, v in resp.getheaders():
                    if k.lower() in _HOP_BY_HOP:
                        continue
                    resp_headers.append((k, v))
                resp_headers.append(("Content-Length", str(len(resp_body))))
                resp_headers.append(("Connection", "close"))
                log.info("HTTP %s %s -> %s%s [%d] %.0fms %dB",
                         method, self.path, host, fwd, resp.status,
                         (time.time() - t0) * 1000, len(resp_body))
                self._send_raw(resp.status, resp.reason or "", resp_headers, resp_body)
            finally:
                conn.close()
        except Exception as e:
            log.error("HTTP relay error %s %s: %s", method, self.path, e)
            self._error(502, "relay upstream error: %s" % e)

    # ---- WebSocket 中继 -----------------------------------------------------

    def _relay_ws(self, mode: str, fwd: str):
        host = self._host(mode)
        client_key = self.headers.get("Sec-WebSocket-Key", "")
        if not client_key:
            self._error(400, "missing Sec-WebSocket-Key")
            return

        ws_path = fwd if fwd.startswith("/") else "/" + fwd
        t0 = time.time()
        try:
            # 1) 用新 key 向上游发起升级
            fresh_key = base64.b64encode(os.urandom(16)).decode("ascii")
            req_lines = ["GET %s HTTP/1.1" % ws_path, "Host: %s" % host]
            for k, v in self.headers.items():
                lk = k.lower()
                if lk == "host" or lk == "sec-websocket-key" \
                        or lk in ("proxy-connection", "content-length"):
                    continue
                req_lines.append("%s: %s" % (k, v))
            req_lines.append("Sec-WebSocket-Key: %s" % fresh_key)
            req_lines.append("")
            req_lines.append("")
            req = ("\r\n".join(req_lines)).encode("latin-1")

            sock = socket.create_connection((host, 443), timeout=15)
            try:
                ctx = ssl.create_default_context()
                up = ctx.wrap_socket(sock, server_hostname=host)
                up.settimeout(None)
            except Exception:
                sock.close()
                raise
            up_f = up.makefile("rb")

            # 2) 读取上游响应头
            try:
                up.sendall(req)
                status_line = up_f.readline()
                if not status_line:
                    raise ConnectionError("upstream closed during WS handshake")
                resp_headers = []
                while True:
                    line = up_f.readline()
                    if not line or line in (b"\r\n", b"\n"):
                        break
                    resp_headers.append(line.decode("latin-1").strip())
            except Exception:
                up.close()
                raise

            try:
                parts = status_line.decode("latin-1").split(" ", 2)
                up_status = int(parts[1])
            except Exception:
                up_status = 502

            if up_status != 101:
                # 上游拒绝升级（如网关繁忙）→ 原样返回给客户端
                log.warning("WS upstream %s handshake -> %d", host, up_status)
                self._send_raw(up_status, "Switching Protocols Failed",
                               [("Connection", "close")], b"")
                up.close()
                return

            # 3) 回给客户端 101：Sec-WebSocket-Accept 必须按**客户端自己的 key** 计算；
            #    OkHttp 会严格校验 Connection/Upgrade/Sec-WebSocket-Accept 三个头，
            #    因此 Upgrade: websocket 必须显式补回（_HOP_BY_HOP 会把上游的 Upgrade 过滤掉）
            accept = base64.b64encode(
                hashlib.sha1((client_key + WS_MAGIC_GUID).encode("ascii")).digest()
            ).decode("ascii")
            out_headers = []
            for line in resp_headers:
                k, _, v = line.partition(":")
                lk = k.strip().lower()
                if lk in _HOP_BY_HOP or lk == "sec-websocket-accept":
                    continue
                out_headers.append((k.strip(), v.strip()))
            out_headers.append(("Sec-WebSocket-Accept", accept))
            out_headers.append(("Upgrade", "websocket"))
            out_headers.append(("Connection", "Upgrade"))

            # 客户端 socket 解除超时，进入长连接中继
            try:
                self.connection.settimeout(None)
            except OSError:
                pass

            self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\n")
            for k, v in out_headers:
                self.wfile.write(("%s: %s\r\n" % (k, v)).encode("latin-1"))
            self.wfile.write(b"\r\n")
            self.wfile.flush()
            log.info("WS %s -> wss://%s%s [101] %.0fms", self.path, host, ws_path,
                     (time.time() - t0) * 1000)

            # 4) 双向原始字节管道（握手之后不解析帧，直接透传）
            stop = threading.Event()

            def _pump(src, dst, name):
                """src: 可读流（read1，最多一次底层读，绝不等待凑满整块）；
                dst: 可写对象（write/flush 或 sendall）。"""
                try:
                    while not stop.is_set():
                        # read1 而不是 read：read(n) 会阻塞到凑满 n 字节，
                        # 小帧（如 QQ 网关 Hello ~30B）永远凑不满，导致中继卡死
                        chunk = src.read1(65536)
                        if not chunk:
                            break
                        if hasattr(dst, "sendall"):
                            dst.sendall(chunk)
                        else:
                            dst.write(chunk)
                            dst.flush()
                except Exception:
                    pass
                finally:
                    stop.set()
                    try:
                        dst.close()
                    except Exception:
                        pass

            # 上游读取用 up_f（缓冲读）；上游写入必须用原始 socket up.sendall
            t_up = threading.Thread(target=_pump, args=(up_f, self.wfile, "up->client"),
                                    daemon=True)
            t_down = threading.Thread(target=_pump, args=(self.rfile, up, "client->up"),
                                      daemon=True)
            t_up.start()
            t_down.start()
            t_up.join()
            t_down.join()
            try:
                up.close()
            except Exception:
                pass
            log.info("WS closed %s", self.path)
        except Exception as e:
            log.error("WS relay error %s: %s", self.path, e)
            try:
                self._error(502, "ws relay upstream error: %s" % e)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 服务器
# ---------------------------------------------------------------------------

class RelayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, default_mode: str, relay_token: str):
        self.default_mode = default_mode
        self.relay_token = relay_token
        super().__init__(addr, RelayHandler)


def main():
    ap = argparse.ArgumentParser(
        description="QQ 官方机器人 API 中转代理（固定 IP 白名单方案，HTTP+WebSocket 透明转发）")
    ap.add_argument("--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    ap.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787）")
    ap.add_argument("--mode", choices=["prod", "sandbox"], default="prod",
                    help="无 /qq/<mode>/ 前缀时的默认转发环境（默认 prod）")
    ap.add_argument("--token", default="", help="可选：设置后每个请求须带 X-Relay-Token 头")
    ap.add_argument("--tls-cert", default="", help="可选：TLS 证书（fullchain.pem）")
    ap.add_argument("--tls-key", default="", help="可选：TLS 私钥（privkey.pem）")
    ap.add_argument("--verbose", action="store_true", help="输出 debug 日志")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    server = RelayServer((args.host, args.port), args.mode, args.token)
    scheme = "https/wss" if args.tls_cert else "http/ws"
    log.info("QQ relay listening on %s:%d (%s), default mode=%s, token=%s",
             args.host, args.port, scheme, args.mode,
             "ON" if args.token else "OFF")
    log.info("HTTP : %s://%s:%d/qq/<prod|sandbox>/<path>",
             "https" if args.tls_cert else "http", args.host, args.port)
    log.info("WS   : %s://%s:%d/qq/<prod|sandbox>/websocket",
             "wss" if args.tls_cert else "ws", args.host, args.port)

    if args.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("shutting down")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
