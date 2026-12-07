#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
JohnCxstlzzz - Solicitud automática de permiso de desbloqueo de bootloader.

Características:
  * Solo biblioteca estándar de Python 3.8+: no hace falta instalar nada.
  * Reloj de referencia por SNTP propio (mediana de los servidores más cercanos) y base
    monotónica; ~90 s antes del disparo re-sincroniza, re-mide la latencia y comprueba
    que la cookie siga viva.
  * Latencia medida automáticamente (RTT/2) si no hay valor manual en timeshift.txt.
  * Conexiones calientes (TCP+TLS) abiertas antes del disparo, con DNS resuelto una sola vez.
  * Varias cuentas en paralelo (un hilo por cuenta) y modo de varias ventanas.
  * Respeta HTTP 429 / Retry-After; se detiene al obtener un resultado final.
  * Modo --diagnostico (y opción 8 del menú) y simulacro --prueba: no envían ninguna solicitud.
  * Lectura robusta de token.txt (BOM, líneas vacías, 'new_bbs_serviceToken=...', duplicados).
  * Log con rotación, colores ANSI (respeta NO_COLOR) y permisos 600 en los archivos de tokens.

Archivos esperados junto al script:
  token.txt      -> una cookie new_bbs_serviceToken por línea
  timeshift.txt  -> (opcional) desfase en ms por línea, mismo orden que token.txt
"""
import argparse
import gc
import gzip
import hashlib
import http.client
import json
import logging
import logging.handlers
import math
import os
import re
import secrets
import select
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone


# --------------------------------------------------------------------------- #
# Colores ANSI (sustituye a colorama)
# --------------------------------------------------------------------------- #
def _ansi_supported():
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":  # Windows 10+: activar el modo de secuencias virtuales
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
                return False
            return bool(k32.SetConsoleMode(handle, mode.value | 0x0004))
        except Exception:
            return False
    return os.environ.get("TERM") != "dumb"


_COLOR = _ansi_supported()


def _code(n):
    return f"\x1b[{n}m" if _COLOR else ""


class Fore:
    RED, GREEN, YELLOW, BLUE, RESET = _code(31), _code(32), _code(33), _code(34), _code(39)


class Style:
    BRIGHT, RESET_ALL = _code(1), _code(0)


VERSION = "JohnCxstlzzz"
BUILD = "2026-12-07"  # sirve para comprobar que tienes la versión correcta
BEIJING = timezone(timedelta(hours=8))  # China no usa horario de verano
NTP_SERVERS = [
    "time.google.com", "time.cloudflare.com", "pool.ntp.org",
    "ntp0.ntp-servers.net", "ntp1.ntp-servers.net", "ntp2.ntp-servers.net",
]
API_HOST = "sgp-api.buy.mi.com"
API_PORT = 443
API_BASE = "/bbs/api/global"
STATE_PATH = f"{API_BASE}/user/bl-switch/state"
APPLY_PATH = f"{API_BASE}/apply/bl-auth"
APPLY_BODY = b'{"is_retry":true}'
NTP_PORT = 123
CONNECT_TIMEOUT = 5.0   # TCP + TLS
READ_TIMEOUT = 15.0
REPO_URL = "https://github.com/john50305/solicitud-desbloqueo-bootloader"
REPO_BRANCH = "main"
RAW_SCRIPT_URL = (
    f"https://raw.githubusercontent.com/john50305/solicitud-desbloqueo-bootloader/"
    f"{REPO_BRANCH}/SCRIPT_PERMISO_DESBLOQUEO_v4.py"
)
UPDATE_TIMEOUT = 5.0

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOKEN_FILE = os.path.join(BASE_DIR, "token.txt")
SHIFT_FILE = os.path.join(BASE_DIR, "timeshift.txt")
LOG_FILE = os.path.join(BASE_DIR, "unlock_log.txt")
BACKUP_FILE = os.path.join(BASE_DIR, "tokens_eliminados.txt")
DEFAULT_RESULT = "sin resultado (no se alcanzó un estado final)"
MULTI_SHIFTS = [1400, 900, 400, 100]  # adelantos del "modo ventanas" (método de la guía)
SPIN_S = 0.06 if os.name == "nt" else 0.03  # espera activa final (Windows duerme en saltos mayores)
GRACE_S = 120  # si arrancas hasta 2 min después de medianoche de Pekín, dispara de inmediato

PRINT_LOCK = threading.Lock()
G, Y, R, B = Fore.GREEN, Fore.YELLOW, Fore.RED, Fore.BLUE


def out(text=""):
    with PRINT_LOCK:
        print(text + Style.RESET_ALL)


def die(msg):
    sys.exit(msg + Style.RESET_ALL)


_LOGGER = None


def _get_logger():
    global _LOGGER
    if _LOGGER is None:
        lg = logging.getLogger("johncxstlzzz")
        lg.setLevel(logging.INFO)
        lg.propagate = False
        try:
            h = logging.handlers.RotatingFileHandler(
                LOG_FILE, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s.%(msecs)03d %(message)s",
                                             "%Y-%m-%d %H:%M:%S"))
            lg.addHandler(h)
        except OSError:
            lg.addHandler(logging.NullHandler())
        _LOGGER = lg
    return _LOGGER


def file_log(text):
    """Log a archivo (con rotación). Independiente del lock de la consola."""
    try:
        _get_logger().info(text)
    except Exception:
        pass


def beep():
    """Aviso sonoro (campana del terminal)."""
    try:
        sys.stdout.write("\a")
        sys.stdout.flush()
    except Exception:
        pass


def fmt(epoch):
    return datetime.fromtimestamp(epoch, BEIJING).strftime("%H:%M:%S.%f")[:-3]


# --------------------------------------------------------------------------- #
# Red (solo biblioteca estándar)
# --------------------------------------------------------------------------- #
NTP_EPOCH_DELTA = 2208988800  # segundos entre 1900 (NTP) y 1970 (Unix)


def sntp_query(addr, timeout=2.0):
    """Una consulta SNTP v3 (RFC 4330) a addr=(ip, puerto).
    Devuelve (retardo_s, offset_s) con offset = hora del servidor - hora local, o None si la
    respuesta no es válida (no es del servidor, 'kiss-of-death', sin sincronizar...)."""
    nonce = secrets.token_bytes(8)  # el servidor lo devuelve en 'origin': evita respuestas ajenas
    pkt = bytearray(48)
    pkt[0] = 0x1B  # LI=0, VN=3, modo 3 (cliente)
    pkt[40:48] = nonce
    deadline = time.perf_counter() + timeout
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            p1, t1 = time.perf_counter(), time.time()
            s.settimeout(timeout)
            s.sendto(bytes(pkt), addr)
            while True:
                rem = deadline - time.perf_counter()
                if rem <= 0:
                    return None
                s.settimeout(rem)
                data, _ = s.recvfrom(512)
                p4, t4 = time.perf_counter(), time.time()
                if len(data) >= 48 and data[24:32] == nonce:
                    break
    except OSError:  # incluye timeout
        return None
    li, mode, stratum = data[0] >> 6, data[0] & 7, data[1]
    if mode != 4 or li == 3 or not 1 <= stratum <= 15:
        return None

    def ts(off):
        sec, frac = struct.unpack("!II", data[off:off + 8])
        return sec - NTP_EPOCH_DELTA + frac / 4294967296.0

    t2, t3 = ts(32), ts(40)  # recepción y transmisión del servidor
    if t2 <= 0 or t3 <= 0:
        return None
    delay = max(0.0, (p4 - p1) - (t3 - t2))
    offset = ((t2 - t1) + (t3 - t4)) / 2
    return delay, offset


_SSL_CTX = None
_SSL_CTX_LOCK = threading.Lock()
_ADDR_CACHE = []
_ADDR_TS = 0.0
_ADDR_LOCK = threading.Lock()
_RTT_CACHE = {"ts": 0.0, "rtt": None}
_RTT_LOCK = threading.Lock()
_RTT_INFLIGHT_LOCK = threading.Lock()


class _HighPerfBurst:
    """Desactiva GC de Python y activa resolución de timer 1 ms en Windows durante el disparo."""
    _lock = threading.Lock()
    _refs = 0
    _gc_was_enabled = False
    _winmm = None

    def __enter__(self):
        with self._lock:
            if self._refs == 0:
                type(self)._gc_was_enabled = gc.isenabled()
                if self._gc_was_enabled:
                    gc.disable()
                if os.name == "nt":
                    try:
                        import ctypes
                        winmm = ctypes.windll.winmm
                        winmm.timeBeginPeriod(1)
                        type(self)._winmm = winmm
                    except Exception:
                        type(self)._winmm = None
            type(self)._refs += 1
        return self

    def __exit__(self, *_):
        with self._lock:
            type(self)._refs -= 1
            if self._refs == 0:
                if self._winmm is not None:
                    try:
                        self._winmm.timeEndPeriod(1)
                    except Exception:
                        pass
                    type(self)._winmm = None
                if self._gc_was_enabled:
                    gc.enable()


def ssl_context():
    global _SSL_CTX
    if _SSL_CTX is None:
        with _SSL_CTX_LOCK:
            if _SSL_CTX is None:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                _SSL_CTX = ctx
    return _SSL_CTX


def _probe_tcp(item):
    fam, addr = item
    t0 = time.perf_counter()
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.settimeout(2.5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.connect(addr)
        return (0 if fam == socket.AF_INET else 1, time.perf_counter() - t0, item)
    except OSError:
        return (2, 999.0, item)
    finally:
        s.close()


def resolve_api(force=False, benchmark=False):
    """Direcciones (familia, sockaddr) del servidor, IPv4 primero. Se cachean: así el DNS no
    ocurre en pleno disparo y todas las conexiones van a la IP más rápida."""
    global _ADDR_TS
    with _ADDR_LOCK:
        now = time.monotonic()
        if force and _ADDR_CACHE and now - _ADDR_TS < 10.0:
            return list(_ADDR_CACHE)
        if force or not _ADDR_CACHE:
            infos = socket.getaddrinfo(API_HOST, API_PORT, type=socket.SOCK_STREAM)
            infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
            # eliminar duplicados manteniendo orden
            seen = set()
            candidates = []
            for i in infos:
                item = (i[0], i[4])
                if item not in seen:
                    seen.add(item)
                    candidates.append(item)
            if benchmark and len(candidates) > 1:
                with ThreadPoolExecutor(max_workers=min(6, len(candidates))) as ex:
                    ranked = list(ex.map(_probe_tcp, candidates))
                ranked.sort(key=lambda r: (r[0], r[1]))
                candidates = [r[2] for r in ranked]
            _ADDR_CACHE[:] = candidates
            _ADDR_TS = now
        return list(_ADDR_CACHE)


def open_socket(timeout):
    """Conexión TCP (sin TLS) a la primera IP que responda, con TCP_NODELAY."""
    last = None
    for fam, addr in resolve_api():
        s = socket.socket(fam, socket.SOCK_STREAM)
        try:
            s.settimeout(timeout)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.connect(addr)
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError("sin direcciones para " + API_HOST)


def _is_sock_alive(sock):
    """Comprueba sin bloquear si un SSLSocket keep-alive sigue abierto.
    Maneja mensajes post-handshake de TLS 1.3 (NewSessionTicket) como SSLWantReadError."""
    if sock is None:
        return False
    try:
        r, _, x = select.select([sock], [], [sock], 0)
    except (OSError, ValueError):
        return False
    if x:
        return False
    if not r:
        return True
    old_to = sock.gettimeout()
    try:
        sock.settimeout(0.0)
        data = sock.recv(1)
        return False if not data else False  # EOF o datos inesperados en socket inactivo
    except ssl.SSLWantReadError:
        return True  # ej. NewSessionTicket de TLS 1.3 consumido limpiamente
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            sock.settimeout(old_to)
        except OSError:
            pass


class ApiConn(http.client.HTTPSConnection):
    """HTTPSConnection que reutiliza la IP ya resuelta, valida el certificado y soporta
    reanudación de sesión TLS."""

    def __init__(self, host, port=None, timeout=CONNECT_TIMEOUT, pool=None):
        super().__init__(host, port=port, timeout=timeout)
        self._pool = pool

    def connect(self):
        raw = open_socket(CONNECT_TIMEOUT)
        ctx = ssl_context()
        sess = self._pool.get_session() if self._pool is not None else None
        try:
            if sess is not None:
                try:
                    self.sock = ctx.wrap_socket(raw, server_hostname=self.host, session=sess)
                except ssl.SSLError:
                    raw.close()
                    raw = open_socket(CONNECT_TIMEOUT)
                    self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
            else:
                self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        self.sock.settimeout(READ_TIMEOUT)
        if self._pool is not None and getattr(self.sock, "session", None) is not None:
            self._pool.set_session(self.sock.session)


class ConnPool:
    """Conexiones HTTPS inactivas listas para usarse (calientes) con chequeo de salud y sesión TLS."""

    def __init__(self):
        self._idle = []  # lista de (ApiConn, mono_ts)
        self._lock = threading.Lock()
        self._session = None

    def get_session(self):
        with self._lock:
            return self._session

    def set_session(self, sess):
        if sess is not None:
            with self._lock:
                self._session = sess

    def new(self):
        return ApiConn(API_HOST, API_PORT, timeout=CONNECT_TIMEOUT, pool=self)

    def _pop_live_locked(self, max_age=30.0):
        now = time.monotonic()
        while self._idle:
            c, ts = self._idle.pop()
            if c.sock is not None and (max_age is None or now - ts <= max_age) and _is_sock_alive(c.sock):
                return c
            c.close()
        return None

    def take(self, max_age=30.0):
        """(conexión, ¿es una caliente reutilizada?)"""
        with self._lock:
            c = self._pop_live_locked(max_age=max_age)
            if c is not None:
                return c, True
        return self.new(), False

    def take_ready(self, max_age=30.0):
        """Devuelve (conexión, True) solo si hay una caliente viva; si no, (None, False)."""
        with self._lock:
            c = self._pop_live_locked(max_age=max_age)
            if c is not None:
                return c, True
        return None, False

    def give(self, conn):
        if conn.sock is None:  # el servidor la cerró (Connection: close)
            return
        if getattr(conn.sock, "session", None) is not None:
            self.set_session(conn.sock.session)
        with self._lock:
            self._idle.append((conn, time.monotonic()))

    def purge_old(self, max_age=15.0):
        """Cierra conexiones inactivas viejas (ej. de recalibración) antes de calentar."""
        now = time.monotonic()
        stale = []
        with self._lock:
            keep = []
            for c, ts in self._idle:
                if c.sock is not None and now - ts <= max_age:
                    keep.append((c, ts))
                else:
                    stale.append(c)
            self._idle = keep
        for c in stale:
            c.close()

    def prune_and_count(self, max_age=30.0):
        """Descarta conexiones cerradas/viejas y devuelve cuántas calientes vivas quedan."""
        now = time.monotonic()
        with self._lock:
            items = self._idle
            self._idle = []
        alive = []
        for c, ts in items:
            if c.sock is not None and (max_age is None or now - ts <= max_age) and _is_sock_alive(c.sock):
                alive.append((c, ts))
            else:
                c.close()
        with self._lock:
            self._idle.extend(alive)
            return len(self._idle)

    def warm(self):
        """Abre una conexión TCP+TLS y la deja en reserva. NO envía ninguna petición."""
        c = self.new()
        try:
            c.connect()
        except BaseException:
            c.close()
            raise
        self.give(c)

    def close(self):
        with self._lock:
            conns = [c for c, _ in self._idle]
            self._idle = []
        for c in conns:
            c.close()


# --------------------------------------------------------------------------- #
# Reloj
# --------------------------------------------------------------------------- #
def _mono():
    """Reloj monotónico que SÍ cuenta el tiempo con el equipo suspendido (Linux: BOOTTIME)."""
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.perf_counter()


class TrueClock:
    """Hora real (epoch) = hora local corregida con el offset NTP (mediana entre servidores)."""

    def __init__(self, allow_local=False):
        self._lock = threading.Lock()
        offset = self._measure_offset()
        if offset is None:
            if not allow_local:
                die(R + "No se pudo contactar ningún servidor NTP. "
                         "Usa --allow-local-clock para continuar con el reloj del sistema.")
            out(Y + "Aviso: sin NTP, usando el reloj local (menos preciso).")
            offset = 0.0
        self.offset = offset
        self._last_sync = _mono()
        self._base = (_mono(), time.time() + offset)  # (referencia monotónica, epoch real)

    @staticmethod
    def _query(server, samples=4):
        """Mejor muestra (menor retardo) de un servidor: es la más fiable en NTP.
        Devuelve (retardo_s, offset_s) o None."""
        try:
            addr = socket.getaddrinfo(server, NTP_PORT, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        except (OSError, IndexError):
            return None
        best, fails = None, 0
        for _ in range(samples):
            r = sntp_query(addr)
            if r is None:
                fails += 1
                if fails >= 2:  # servidor que no responde: no perder más tiempo
                    break
                continue
            if r[0] < 1.0 and (best is None or r[0] < best[0]):
                best = r
            time.sleep(0.05)
        return best

    def _measure_offset(self, quiet=False):
        if not quiet:
            out(Y + "Sincronizando con servidores NTP...")
        with ThreadPoolExecutor(max_workers=len(NTP_SERVERS)) as ex:
            bests = [b for b in ex.map(self._query, NTP_SERVERS) if b]
        if not bests:
            return None
        # Un servidor lejano o con ruta asimétrica puede errar hasta retardo/2: solo cuentan
        # los de retardo parecido al mejor; el offset es la mediana de esos.
        dmin = min(d for d, _ in bests)
        used = [b for b in bests if b[0] <= max(0.060, dmin * 2.5)]
        offsets = [o for _, o in used]
        med = statistics.median(offsets)
        spread = statistics.pstdev(offsets) * 1000 if len(offsets) > 1 else 0.0
        msg = (f"{len(used)} de {len(bests)} servidores usados, offset local {med * 1000:+.1f} ms "
               f"(dispersión {spread:.1f} ms, mejor retardo {dmin * 1000:.0f} ms)")
        file_log("[NTP] " + msg)
        if not quiet:
            out(G + "[NTP]: " + Fore.RESET + msg)
        return med

    def resync(self, min_gap=10.0):
        """Vuelve a medir el offset NTP y recalcula la base. Devuelve la corrección en ms
        (None si se omitió o falló). Solo un hilo sincroniza a la vez."""
        if not self._lock.acquire(blocking=False):
            return None
        try:
            if _mono() - self._last_sync < min_gap:
                return None
            self._last_sync = _mono()
            offset = self._measure_offset(quiet=True)
            if offset is None:
                return None
            before = self.now()
            self.offset = offset
            self._base = (_mono(), time.time() + offset)  # asignación atómica de la tupla
            return (self.now() - before) * 1000
        finally:
            self._lock.release()

    def now(self):
        p, e = self._base
        return e + (_mono() - p)


def sleep_until(clock, epoch, spin=None, stop=None):
    """Duerme en bloques y hace espera activa solo en los últimos `spin` segundos.
    Si `stop` (threading.Event) se activa, vuelve de inmediato."""
    if spin is None:
        spin = SPIN_S
    while True:
        if stop is not None and stop.is_set():
            return
        rem = epoch - clock.now()
        if rem <= 0:
            return
        if rem > spin:
            # bloques de 1 s como máximo: reacciona a Ctrl+C / `stop` y a correcciones del reloj
            time.sleep(min(rem - spin, 1.0))
        else:
            time.sleep(0)  # espera activa, cediendo el GIL a los demás hilos


def next_beijing_midnight(clock):
    now = datetime.fromtimestamp(clock.now(), BEIJING)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if (now - today).total_seconds() <= GRACE_S:
        return today.timestamp()  # medianoche recién pasada: se dispara de inmediato
    return (today + timedelta(days=1)).timestamp()


# --------------------------------------------------------------------------- #
# Cuenta
# --------------------------------------------------------------------------- #
class Account:
    def __init__(self, line, token, clock, parent=None):
        self.line = line
        self.token = token
        self.clock = clock
        self.tag = f"[#{line}]"
        if parent is None:
            # deviceId estable por token: el servidor ve el mismo "dispositivo" en cada ejecución
            self.device_id = hashlib.sha1(token.encode()).hexdigest().upper()
            self.pool = ConnPool()
            self.limiter = {"until": 0.0}  # epoch hasta el que el servidor pidió esperar (429)
            self.warm_ready = threading.Event()
        else:  # ventana extra del mismo token: comparte identidad, pool y límite
            self.device_id = parent.device_id
            self.pool = parent.pool
            self.limiter = parent.limiter
            self.warm_ready = parent.warm_ready
        self.done = threading.Event()
        self.shift_ms = 0.0
        self.auto_shift = False   # True si el adelanto sale de RTT/2 (se re-mide antes de disparar)
        self.recal = True         # ¿esta instancia hace la recalibración previa?
        self.strict_429 = False   # True: también pausar tras la hora cero cuando hay 429
        self.warm_n = 0           # conexiones calientes que abre esta instancia
        self.warm_offset_s = 0.0  # ventana extra cubierta por el calentamiento (modo ventanas)
        self.uses_shared_warm = False
        self.target = None
        self.result = DEFAULT_RESULT

    def build_raw_request(self, method, path, body=None):
        """Pre-serializa la petición HTTP/1.1 completa en un solo buffer bytes para enviarla
        en una única llamada sendall (un solo registro TLS y un solo paquete TCP)."""
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {API_HOST}",
            (f"Cookie: new_bbs_serviceToken={self.token};versionCode=500411;"
             f"versionName=5.4.11;deviceId={self.device_id};"),
            "Content-Type: application/json; charset=utf-8",
            "User-Agent: okhttp/4.12.0",
            "Accept-Encoding: gzip, deflate",
            "Connection: keep-alive",
        ]
        if body is not None:
            lines.append(f"Content-Length: {len(body)}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        return head + body if body else head

    def warm(self):
        """Abre una conexión TLS reutilizable SIN enviar ninguna petición a la API.
        Corre en un hilo aparte y nunca bloquea el disparo. True si quedó lista."""
        try:
            self.pool.warm()
            return True
        except Exception as e:
            file_log(f"{self.tag} warm falló: {e!r}")
            return False

    def _raw_roundtrip(self, conn, method, raw_req):
        wrote = False
        try:
            if conn.sock is None:
                conn.connect()
            sent = self.clock.now()
            p0 = time.perf_counter()
            conn.sock.sendall(raw_req)
            wrote = True
            r = http.client.HTTPResponse(conn.sock, method=method)
            try:
                r.begin()
                raw = r.read()
                status = r.status
                enc = (r.getheader("Content-Encoding") or "").lower()
                ra = r.getheader("Retry-After")
                will_close = r.will_close
            finally:
                r.close()
        except Exception as e:
            e._wrote_req = wrote
            if wrote and "sent" in locals():
                e._sent_epoch = sent
            raise
        rtt = (time.perf_counter() - p0) * 1000
        if will_close:
            conn.close()
        if enc == "gzip":
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass
        return status, raw, ra, sent, rtt

    def _call_raw_detail(self, method, path, body=None, raw_req=None, pre_conn=None, pre_reused=False):
        """Envío de mínima latencia con bytes pre-serializados y conexión pre-asignada opcional.
        Devuelve (json_dict|None, epoch_envío, rtt_ms|None, nota_o_error|None, http_status|None, reconnected)."""
        if raw_req is None:
            raw_req = self.build_raw_request(method, path, body)
        sent = self.clock.now()
        status = None
        conn = pre_conn
        reused = pre_reused
        reconnected = False
        try:
            if conn is None:
                conn, reused = self.pool.take()
            try:
                status, raw, ra, sent, rtt = self._raw_roundtrip(conn, method, raw_req)
            except (ConnectionError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as e:
                conn.close()
                wrote = getattr(e, "_wrote_req", False)
                if getattr(e, "_sent_epoch", None) is not None:
                    sent = e._sent_epoch
                # Si ya se envió la petición y expiró READ_TIMEOUT esperando respuesta, NO reenviar
                # varios segundos tarde ni sobrescribir el timestamp real de envío.
                if wrote and isinstance(e, (TimeoutError, socket.timeout)):
                    return None, sent, None, f"TimeoutError tras enviar ({READ_TIMEOUT:.0f}s)", status, False
                if not reused:
                    raise
                # La conexión caliente se cayó: una sola reconexión (con sesión TLS cacheada)
                file_log(f"{self.tag} conexión caliente caída; se reintenta con una nueva")
                reconnected = True
                conn = self.pool.new()
                status, raw, ra, sent, rtt = self._raw_roundtrip(conn, method, raw_req)
            self.pool.give(conn)
            conn = None
            note = f"HTTP {status}" + (f" Retry-After={ra}" if ra else "")
            if status == 429:  # el servidor pide calma: los intentos siguientes esperan
                try:
                    wait = float(ra) if ra else 1.0
                except ValueError:
                    wait = 1.0
                self.limiter["until"] = max(self.limiter["until"],
                                            self.clock.now() + min(max(wait, 0.2), 3.0))
            try:
                data = json.loads(raw.decode("utf-8"))
            except ValueError:  # no es JSON (HTML de bloqueo, cuerpo vacío...)
                snippet = raw[:80].decode("utf-8", "replace").replace("\n", " ")
                return None, sent, rtt, f"{note}, respuesta sin JSON: {snippet!r}", status, reconnected
            if not isinstance(data, dict):
                return None, sent, rtt, f"{note}, JSON inesperado: {str(data)[:80]!r}", status, reconnected
            return data, sent, rtt, (note if status >= 400 else None), status, reconnected
        except Exception as e:  # red, timeout, TLS...
            if conn is not None:
                conn.close()
            if getattr(e, "_sent_epoch", None) is not None:
                sent = e._sent_epoch
            return None, sent, None, f"{type(e).__name__}: {e}", status, reconnected

    def call_raw(self, method, path, body=None, raw_req=None, pre_conn=None, pre_reused=False):
        """Envío de mínima latencia; devuelve (json_dict|None, sent, rtt, err, status)."""
        return self._call_raw_detail(
            method, path, body=body, raw_req=raw_req,
            pre_conn=pre_conn, pre_reused=pre_reused,
        )[:5]

    def call(self, method, path, body=None):
        """Devuelve (json_dict|None, epoch_envío, rtt_ms|None, nota_o_error|None, http_status|None).
        Si hay JSON y el HTTP es >= 400, devuelve el JSON y una nota 'HTTP nnn ...'."""
        return self.call_raw(method, path, body=body)

    def check_status(self):
        data, _, _, err, _ = self.call("GET", STATE_PATH)
        if data is None:
            return "error", err
        if data.get("code") == 100004:
            return "cookie", None
        d = data.get("data")
        if not isinstance(d, dict):
            d = {}
        is_pass, btn, dl = d.get("is_pass"), d.get("button_state"), d.get("deadline_format", "")
        if is_pass == 4:
            return {1: "ready", 2: "blocked", 3: "new_account"}.get(btn, "unknown"), dl
        if is_pass == 1:
            return "approved", dl
        return "unknown", dl

    def _sample_rtt(self, n):
        samples = []
        for _ in range(n):
            t0 = time.perf_counter()
            try:
                s = open_socket(4)
                samples.append((time.perf_counter() - t0) * 1000)
                s.close()
            except OSError:
                pass
            time.sleep(0.15)
        return statistics.median(samples) if samples else None

    def measure_rtt(self, n=5, use_cache=False, cache_ttl=10.0):
        """RTT aproximado = tiempo de conexión TCP al servidor. NO consulta la API."""
        try:
            resolve_api(benchmark=True)  # DNS + ordena por IP más rápida sin contaminar muestras
        except OSError:
            return None
        if use_cache:
            with _RTT_INFLIGHT_LOCK:
                with _RTT_LOCK:
                    if _RTT_CACHE["rtt"] is not None and time.monotonic() - _RTT_CACHE["ts"] < cache_ttl:
                        return _RTT_CACHE["rtt"]
                med = self._sample_rtt(n)
                if med is not None:
                    with _RTT_LOCK:
                        _RTT_CACHE["ts"] = time.monotonic()
                        _RTT_CACHE["rtt"] = med
                return med
        med = self._sample_rtt(n)
        if med is not None:
            with _RTT_LOCK:
                _RTT_CACHE["ts"] = time.monotonic()
                _RTT_CACHE["rtt"] = med
        return med

    def finish(self, text):
        self.result = text
        self.done.set()

    def handle(self, data, sent=None):
        code = data.get("code")
        d = data.get("data")
        if not isinstance(d, dict):
            d = {}
        if code == 0:
            res = d.get("apply_result")
            dl = d.get("deadline_format", "no indicado")
            if res == 1:
                # Fijar resultado ANTES de activar done para evitar carreras con el resumen
                self.result = f"APROBADA (hasta {dl})"
                self.done.set()  # detener YA los demás intentos; el estado se confirma después
                status, extra = self.check_status()
                final_dl = extra if status == "approved" and extra else dl
                out(G + f"{self.tag} SOLICITUD APROBADA " + Fore.RESET +
                    f"(estado: {status}, hasta {final_dl})")
                self.finish(f"APROBADA (hasta {final_dl})")
            elif res == 3:
                tgt = self.target
                if sent is not None and tgt is not None and sent < tgt + 0.20:
                    # Envío previo o en el borde de la hora cero: "cupo agotado" puede ser del día
                    # anterior por latencia/reloj; los demás intentos siguen corriendo.
                    out(Y + f"{self.tag} 'Cupo agotado' recibido cerca/antes de la hora cero; "
                        "no es definitivo, se siguen enviando intentos.")
                    return
                out(R + f"{self.tag} Cupo agotado/límite alcanzado. Reintenta el {dl} (mes/día).")
                self.finish(f"Cupo agotado, reintentar {dl}")
            elif res == 4:
                out(R + f"{self.tag} Bloqueada para enviar solicitudes hasta {dl} (mes/día).")
                self.finish(f"Bloqueada hasta {dl}")
            else:
                out(Y + f"{self.tag} apply_result desconocido: {res} | {data}")
        elif code == 100001:
            out(Y + f"{self.tag} Rechazada (error en la petición), reintentando... | {data}")
        elif code == 100003:
            status, extra = self.check_status()
            info = extra if status == "approved" else ""
            out(Y + f"{self.tag} Posible aprobación (100003). Estado: {status}" +
                (f" hasta {info}" if info else ""))
            if status == "approved":
                self.finish(f"APROBADA (hasta {extra or 'confirmado'})")
        elif code == 100004:
            out(R + f"{self.tag} La cookie expiró; actualiza token.txt.")
            self.finish("Cookie expirada")
        else:
            out(Y + f"{self.tag} Código inesperado {code}: {data}")


# --------------------------------------------------------------------------- #
# Flujo
# --------------------------------------------------------------------------- #
def precheck(acc, args):
    """Comprueba el estado de la cuenta (reusa la consulta del arranque). Puede hacer preguntas,
    por eso se ejecuta una cuenta tras otra. Devuelve True si se puede seguir."""
    status, extra = STATUS_CACHE.get(acc.token, ("error", None))
    for attempt in range(3 if status == "error" else 0):  # un timeout suelto no cancela todo
        status, extra = acc.check_status()
        if status != "error":
            break
        out(Y + f"{acc.tag} el servidor no respondió al consultar el estado "
                f"(intento {attempt + 1}/3)...")
        time.sleep(1)
    if status == "cookie":
        out(R + f"{acc.tag} La cookie expiró; actualiza token.txt.")
        return False
    unverified = False
    if status == "error":
        out(Y + f"{acc.tag} No se pudo comprobar el estado de la cuenta. "
                "Se continúa de todos modos (el estado no es necesario para disparar).")
        status, unverified = "ready", True
    if status == "approved":
        out(G + f"{acc.tag} Ya aprobada; desbloqueo posible hasta {extra}.")
        return False
    if status == "unknown":
        out(Y + f"{acc.tag} Estado desconocido de la cuenta.")
        return False
    if status == "ready":
        if not unverified:
            out(G + f"{acc.tag} Cuenta lista para enviar solicitud.")
    else:
        msg = ("bloqueada para solicitudes hasta " + str(extra) + " (mes/día)"
               if status == "blocked" else "creada hace menos de 30 días")
        out(Y + f"{acc.tag} Cuenta {msg}.")
        if not args.yes:
            ans = input(f"{acc.tag} ¿Continuar de todos modos? (s/N): ").strip().lower()
            if ans not in ("s", "si", "sí", "y", "yes"):
                return False
    return True


def calibrate(acc, manual_shift, args):
    """Mide el RTT y fija el adelanto. No pregunta nada: varias cuentas pueden ir en paralelo."""
    rtt = acc.measure_rtt(use_cache=True)
    acc.auto_shift = manual_shift is None
    if manual_shift is not None:
        acc.shift_ms, src = manual_shift, "manual (timeshift.txt)"
    else:
        acc.shift_ms, src = (rtt / 2 if rtt else 0.0) + args.margin_ms, "automático (RTT/2 + margen)"
    rtt_txt = f"{rtt:.0f} ms" if rtt else "n/d"
    out(G + f"{acc.tag} RTT {rtt_txt} | desfase {acc.shift_ms:.0f} ms [{src}]")


def _process_shot_result(acc, k, planned, data, sent, rtt, err, status, dry, reconnected=False):
    late = (sent - planned) * 1000
    if late > 100:
        why = "reconexión tras socket caído" if reconnected else "equipo ocupado"
        out(Y + f"{acc.tag} intento {k + 1} salió {late:.0f} ms tarde ({why})")
    if data is None:
        out(R + f"{acc.tag} intento {k + 1}: enviado {fmt(sent)} (UTC+8), sin respuesta útil: {err}")
        file_log(f"{acc.tag} intento {k + 1} enviado {fmt(sent)} (planeado {fmt(planned)}) "
                 f"http {status} error {err}")
        return
    out(G + f"{acc.tag} intento {k + 1} " + Fore.RESET +
        f"enviado {fmt(sent)} (UTC+8) | respuesta en {rtt:.0f} ms")
    if err:  # HTTP >= 400 pero con cuerpo JSON
        hint = " (posible límite de peticiones)" if status in (403, 429) else ""
        out(Y + f"{acc.tag} intento {k + 1}: ⚠ {err}{hint}")
    file_log(f"{acc.tag} intento {k + 1} enviado {fmt(sent)} (planeado {fmt(planned)}) "
             f"rtt {rtt:.0f} ms http {status} resp {data}")
    if not dry:
        try:
            acc.handle(data, sent)
        except Exception as e:  # que un cuerpo raro no mate el hilo en silencio
            out(R + f"{acc.tag} intento {k + 1}: error procesando la respuesta: {e!r}")
            file_log(f"{acc.tag} intento {k + 1} error procesando respuesta: {e!r}")


def _shooter_worker(acc, k, planned, method, path, body, req_bytes, pre_conn, pre_reused, dry):
    """Hilo pre-lanzado: espera su instante exacto y envía la petición pre-serializada."""
    try:
        sleep_until(acc.clock, planned, stop=acc.done)
        if acc.done.is_set():
            if pre_conn is not None:
                acc.pool.give(pre_conn)
            return
        wait_left = acc.limiter["until"] - acc.clock.now()
        # Tras un HTTP 429 se pausan los intentos ANTERIORES a la hora cero (no valen para nada).
        # Los posteriores siempre salen, salvo --strict-429: perder la carrera por esperar es peor.
        pre_zero = acc.target is not None and planned < acc.target - 0.05
        if wait_left > 0 and not dry and (pre_zero or acc.strict_429):
            if pre_conn is not None:
                acc.pool.give(pre_conn)
            out(Y + f"{acc.tag} intento {k + 1} omitido: HTTP 429, el servidor pidió esperar "
                    f"{wait_left:.1f} s más")
            file_log(f"{acc.tag} intento {k + 1} omitido por 429 (faltan {wait_left:.1f} s)")
            return
        data, sent, rtt, err, status, reconnected = acc._call_raw_detail(
            method, path, body=body, raw_req=req_bytes,
            pre_conn=pre_conn, pre_reused=pre_reused,
        )
        _process_shot_result(acc, k, planned, data, sent, rtt, err, status, dry, reconnected)
    except Exception as e:
        if pre_conn is not None:
            pre_conn.close()
        out(R + f"{acc.tag} intento {k + 1}: error interno: {e!r}")
        file_log(f"{acc.tag} intento {k + 1} error interno: {e!r}")


def _warm_many(acc, n, quiet=False):
    """Abre n conexiones calientes en lotes suaves (máx. 4 simultáneos) para no saturar TLS."""
    try:
        with ThreadPoolExecutor(max_workers=min(4, max(1, n))) as ex:
            ok = sum(1 for r in ex.map(lambda _: acc.warm(), range(n)) if r)
        if not quiet:
            out((G if ok == n else Y) + f"{acc.tag} conexiones calientes listas: {ok}/{n}")
        file_log(f"{acc.tag} conexiones calientes {ok}/{n}")
        return ok
    finally:
        acc.warm_ready.set()


def recalibrate(acc, args):
    """Poco antes del disparo: refresca DNS/IP rápida, re-sincroniza el reloj, re-mide la latencia
    y confirma que la cookie sigue viva. Devuelve False si ya no tiene sentido disparar."""
    try:
        resolve_api(force=True, benchmark=True)
    except OSError:
        pass
    corr = acc.clock.resync()
    if corr is not None:
        out(G + f"{acc.tag} reloj re-sincronizado (corrección {corr:+.1f} ms)")
        file_log(f"{acc.tag} resync NTP: corrección {corr:+.1f} ms")
    if acc.auto_shift:
        rtt = acc.measure_rtt(5, use_cache=True)
        if rtt:
            new = rtt / 2 + args.margin_ms
            out(G + f"{acc.tag} RTT {rtt:.0f} ms | desfase {acc.shift_ms:.0f} -> {new:.0f} ms")
            file_log(f"{acc.tag} recalibrado: rtt {rtt:.0f} ms, desfase {acc.shift_ms:.0f} -> {new:.0f} ms")
            acc.shift_ms = new
    status, extra = acc.check_status()
    if status == "cookie":
        beep()
        out(R + f"{acc.tag} ¡LA COOKIE EXPIRÓ antes del disparo! "
                "Pega un token nuevo y reinicia el script.")
        acc.finish("Cookie expirada antes del disparo")
        return False
    if status == "approved":
        out(G + f"{acc.tag} Ya aparece aprobada (hasta {extra}); no hace falta disparar.")
        acc.finish(f"Ya aprobada (hasta {extra})")
        return False
    if status == "error":
        out(Y + f"{acc.tag} No se pudo comprobar la cookie (red); se continúa de todos modos.")
    return True


def run_account(acc, target, args):
    """Envoltura: una excepción inesperada no debe matar el hilo en silencio."""
    try:
        _run_account(acc, target, args)
    except Exception as e:
        out(R + f"{acc.tag} error interno: {e!r}")
        file_log(f"{acc.tag} error interno: {e!r}")
        acc.result = f"error interno: {e!r}"


def _run_account(acc, target, args):
    clock = acc.clock
    acc.target = target

    # Recalibración unos segundos antes (solo si el script se lanzó con tiempo de sobra)
    if acc.recal and args.recal_s > 0 and target - clock.now() > args.recal_s + 3:
        sleep_until(clock, target - args.recal_s, stop=acc.done)
        if acc.done.is_set() or not recalibrate(acc, args):
            return

    # Ajuste final de ping justo antes de calentar conexiones (si está en modo automático)
    pre_warm_ping_lead = max(args.warmup + 3.0, 11.0)
    if acc.auto_shift and target - clock.now() > pre_warm_ping_lead + 1.5:
        sleep_until(clock, target - pre_warm_ping_lead, stop=acc.done)
        if acc.done.is_set():
            return
        rtt = acc.measure_rtt(5, use_cache=True, cache_ttl=15.0)
        if rtt:
            new = rtt / 2 + args.margin_ms
            if abs(new - acc.shift_ms) >= 1.0:
                out(G + f"{acc.tag} ping final RTT {rtt:.0f} ms | desfase {acc.shift_ms:.0f} -> {new:.0f} ms")
                file_log(f"{acc.tag} ping final: rtt {rtt:.0f} ms, desfase {acc.shift_ms:.0f} -> {new:.0f} ms")
            acc.shift_ms = new

    # Piso: si el adelanto es mayor que el tiempo restante, se dispara ya (nunca en el pasado)
    fire_at = max(target - acc.shift_ms / 1000.0, clock.now())

    # Abrir conexiones calientes EN HILOS APARTE antes del disparo
    if acc.warm_n > 0:
        sleep_until(clock, fire_at - max(0.0, args.warmup), stop=acc.done)
        acc.pool.purge_old(max_age=15.0)
        warm_limit = fire_at + acc.warm_offset_s
        if not acc.done.is_set() and warm_limit - clock.now() > 0.35:
            threading.Thread(target=_warm_many, args=(acc, acc.warm_n), daemon=True).start()
        else:
            acc.warm_ready.set()

    # Esperar hasta ~0.8 s antes de fire_at para pre-asignar hilos y verificar salud de sockets
    stage_at = fire_at - 0.8
    if stage_at > clock.now():
        sleep_until(clock, stage_at, stop=acc.done)
    if acc.done.is_set():
        return

    # Esperar brevemente a que el calentamiento termine (sin pasarse de fire_at - 0.35 s)
    if acc.warm_n > 0 or acc.uses_shared_warm:
        wait_warm = max(0.0, fire_at - 0.35 - clock.now())
        if wait_warm > 0:
            acc.warm_ready.wait(timeout=wait_warm)
        if acc.warm_n > 0 and fire_at - clock.now() > 0.65:
            live = acc.pool.prune_and_count(max_age=30.0)
            missing = acc.warm_n - live
            if missing > 0:
                _warm_many(acc, missing, quiet=True)

    method = "GET" if args.prueba else "POST"
    path = STATE_PATH if args.prueba else APPLY_PATH
    body = None if args.prueba else APPLY_BODY
    req_bytes = acc.build_raw_request(method, path, body)

    threads = []
    with _HighPerfBurst():
        now_epoch = clock.now()
        for k in range(args.attempts):
            if acc.done.is_set():
                break
            planned = fire_at + k * args.interval / 1000.0
            # Pre-asignar una conexión caliente viva solo para disparos cercanos (evita caducar en espera)
            if planned - now_epoch <= 20.0:
                pre_conn, pre_reused = acc.pool.take_ready(max_age=30.0)
            else:
                pre_conn, pre_reused = None, False
            t = threading.Thread(
                target=_shooter_worker,
                args=(acc, k, planned, method, path, body, req_bytes, pre_conn, pre_reused, args.prueba),
                daemon=True,
            )
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=35)

    # Un POST con timeout pudo aplicarse igual: si no hubo resultado claro, se verifica UNA vez
    if not args.prueba and getattr(acc, "verifier", True) and not acc.done.is_set():
        time.sleep(1.0)
        status, extra = acc.check_status()
        if status == "approved":
            out(G + f"{acc.tag} VERIFICACIÓN FINAL: la solicitud aparece APROBADA (hasta {extra}).")
            acc.finish(f"APROBADA, verificada al final (hasta {extra})")
        elif status == "cookie":
            acc.finish("Cookie expirada")
        elif status == "error":
            acc.result = ("sin respuesta clara y no se pudo verificar el estado final; "
                          "revisa la cuenta manualmente")
        else:
            acc.result = f"sin resultado definitivo (estado final: {status}); revisa unlock_log.txt"


def read_lines(path):
    """Líneas de un archivo (utf-8; tolera el BOM que mete el Bloc de notas). [] si no existe."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8-sig") as f:
        return [ln.strip() for ln in f.read().splitlines()]


def parse_shift(text):
    """'400' -> 400.0. None si está vacío, no es número o queda fuera de 0-10000 ms."""
    try:
        v = float(text)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) and 0 <= v <= 10000 else None


def load_accounts():
    """Lee token.txt y timeshift.txt manteniendo cada token con su adelanto. Ignora líneas
    vacías, limpia 'new_bbs_serviceToken=...' y descarta tokens repetidos."""
    for path in (TOKEN_FILE, SHIFT_FILE):  # el token es una credencial: solo tú puedes leerla
        try:
            if os.name != "nt" and os.path.exists(path):
                os.chmod(path, 0o600)
        except OSError:
            pass
    raw_t, raw_s = read_lines(TOKEN_FILE), read_lines(SHIFT_FILE)
    raw_s += [""] * (len(raw_t) - len(raw_s))
    tokens, shifts = [], []
    for i, (t, sh) in enumerate(zip(raw_t, raw_s), 1):
        if not t:
            continue
        tok = clean_token(t)
        if tok in tokens:
            out(Y + f"token.txt, línea {i}: token repetido, se ignora.")
            continue
        tokens.append(tok)
        shifts.append(sh)
    return tokens, shifts


def clean_token(raw):
    """Acepta el token solo o pegado con 'new_bbs_serviceToken=' / 'Cookie:' / ';'."""
    raw = raw.strip().strip("'\"")
    m = re.search(r"new_bbs_serviceToken=([^;\s]+)", raw)
    if m:
        return m.group(1)
    return raw.rstrip(";").strip()


def mask(tok):
    return "***" if len(tok) <= 24 else f"{tok[:4]}...{tok[-4:]}"


def _write_atomic_bytes(path, data, mode=0o600):
    """Escribe bytes a un temporal y lo renombra: nunca deja el archivo a medias."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_atomic(path, text):
    """Escribe texto UTF-8 a un temporal y lo renombra (con permisos 600)."""
    _write_atomic_bytes(path, text.encode("utf-8"), mode=0o600)


def backup_token(tok, why):
    """Guarda copia de un token eliminado, por si el servidor se equivocó al declararlo vencido."""
    try:
        fd = os.open(BACKUP_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')} {why} {tok}\n")
    except OSError:
        pass


def save_files(tokens, shifts):
    """Guarda token.txt y timeshift.txt manteniendo alineadas las líneas."""
    shifts[:] = (shifts + [""] * len(tokens))[:len(tokens)]
    try:
        _write_atomic(TOKEN_FILE, "\n".join(tokens) + ("\n" if tokens else ""))
        if any(shifts) or os.path.exists(SHIFT_FILE):
            _write_atomic(SHIFT_FILE, "\n".join(shifts) + ("\n" if shifts else ""))
    except OSError as e:
        out(R + f"No se pudo guardar los archivos: {e}")


def parse_selection(spec, total):
    """'1,3' / '2-4' -> [1, 3] / [2, 3, 4]. None si es inválido."""
    chosen = set()
    try:
        for part in spec.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                chosen.update(range(int(a), int(b) + 1))
            elif part:
                chosen.add(int(part))
    except ValueError:
        return None
    if not chosen or any(n < 1 or n > total for n in chosen):
        return None
    return sorted(chosen)


MENU_STATE = {"prueba": False, "multi": None}
STATUS_CACHE = {}  # token -> (estado, extra), para no repetir consultas a la API


class LocalClock:
    """Reloj mínimo para comprobar tokens (aquí no importa la precisión)."""
    @staticmethod
    def now():
        return time.time()


def _check_token(tok):
    """Estado de un token. Un 'vencido' se confirma con una segunda consulta antes de darlo por bueno."""
    acc = Account(0, tok, LocalClock())
    try:
        st = acc.check_status()
        if st[0] == "cookie":
            time.sleep(1.0)
            st = acc.check_status()
        return st
    finally:
        acc.pool.close()


def validate_tokens(tokens, shifts):
    """Comprueba todos los tokens a la vez y elimina automáticamente los vencidos."""
    if not tokens:
        return
    out(Y + "\nComprobando que los tokens sigan vigentes...")
    shifts[:] = (shifts + [""] * len(tokens))[:len(tokens)]
    with ThreadPoolExecutor(max_workers=min(8, len(tokens))) as ex:
        results = list(ex.map(_check_token, tokens))
    for tok, res in zip(tokens, results):
        STATUS_CACHE[tok] = res

    keep_t, keep_s, removed = [], [], 0
    for i, (tok, s, res) in enumerate(zip(tokens, shifts, results), 1):
        status, extra = res
        name = f"Cuenta {i} ({mask(tok)})"
        if status == "cookie":
            out(R + f"✖ {name}: el token caducó y fue eliminado.")
            backup_token(tok, "vencido")
            removed += 1
            continue
        notes = {
            "ready": "vigente, lista para solicitar",
            "blocked": f"vigente, pero bloqueada para solicitudes hasta {extra} (mes/día)",
            "new_account": "vigente, pero la cuenta tiene menos de 30 días",
            "approved": f"vigente, ya aprobada hasta {extra}",
            "error": "no se pudo comprobar (¿sin internet?), se conserva",
            "unknown": "respuesta rara del servidor, se conserva",
        }
        ok = status in ("ready", "blocked", "new_account", "approved")
        out((G + "✔ " if ok else Y + "⚠ ") + f"{name}: {notes.get(status, status)}")
        keep_t.append(tok)
        keep_s.append(s)

    if removed:
        tokens[:] = keep_t
        shifts[:] = keep_s
        save_files(tokens, shifts)
        out(Y + f"Se eliminaron {removed} token(s) vencido(s) de token.txt. "
                "Agrega uno nuevo desde el menú. (Copia en tokens_eliminados.txt)")


def run_diagnostic(tokens):
    """Comprueba reloj, DNS, latencia, TLS y tokens SIN enviar ninguna solicitud."""
    out("\n" + Style.BRIGHT + "═══ Diagnóstico (no envía ninguna solicitud) ═══")
    out(Y + "Relojes NTP:")
    for srv in NTP_SERVERS:
        r = TrueClock._query(srv, samples=3)
        out(f"  {srv:<24}" + (f"retardo {r[0] * 1000:5.0f} ms   offset {r[1] * 1000:+8.1f} ms"
                             if r else R + "sin respuesta"))
    out(Y + f"\nServidor {API_HOST}:")
    try:
        addrs = resolve_api(force=True, benchmark=True)
    except OSError as e:
        out(R + f"  El DNS falló: {e}")
        return
    out("  IP (ordenadas por latencia): " + ", ".join(a[1][0] for a in addrs))
    tcp = []
    for _ in range(10):
        t0 = time.perf_counter()
        try:
            s = open_socket(4)
            tcp.append((time.perf_counter() - t0) * 1000)
            s.close()
        except OSError:
            pass
        time.sleep(0.15)
    if tcp:
        med = statistics.median(tcp)
        jit = statistics.pstdev(tcp) if len(tcp) > 1 else 0.0
        out(f"  RTT TCP ({len(tcp)}/10): mín {min(tcp):.0f} · mediana {med:.0f} · máx {max(tcp):.0f} ms "
            f"· jitter {jit:.1f} ms")
        out(G + f"  Desfase automático esperado ≈ {med / 2:.0f} ms (RTT/2)")
        if jit > max(5.0, med * 0.3):
            out(Y + "  Conexión inestable (mucho jitter): mejor cable/Ethernet o más cerca del router.")
    else:
        out(R + "  No se pudo conectar por TCP.")
        return
    tls = []
    diag_pool = ConnPool()
    try:
        for _ in range(3):
            c = diag_pool.new()
            t0 = time.perf_counter()
            try:
                c.connect()
                tls.append((time.perf_counter() - t0) * 1000)
            except Exception as e:
                out(R + f"  TLS falló: {type(e).__name__}: {e}")
                break
            finally:
                c.close()
            time.sleep(0.15)
    finally:
        diag_pool.close()
    if tls:
        out(f"  Conexión TCP+TLS: mediana {statistics.median(tls):.0f} ms "
            "(por eso se abren conexiones calientes antes del disparo)")
    if tokens:
        out(Y + "\nTokens:")

        def _diag_tok(tok):
            t0 = time.perf_counter()
            res = _check_token(tok)
            return res, (time.perf_counter() - t0) * 1000

        with ThreadPoolExecutor(max_workers=min(8, len(tokens))) as ex:
            checked = list(ex.map(_diag_tok, tokens))
        for i, (tok, ((status, extra), ms)) in enumerate(zip(tokens, checked), 1):
            txt = {"ready": "vigente, lista", "blocked": f"vigente, bloqueada hasta {extra}",
                   "new_account": "vigente, cuenta nueva (<30 días)", "approved": f"ya aprobada hasta {extra}",
                   "cookie": "VENCIDO", "error": "sin respuesta", "unknown": "estado raro"}.get(status, status)
            out(f"  Cuenta {i} ({mask(tok)}): {txt}  [{ms:.0f} ms]")
    out(G + "\nListo. No se envió ninguna solicitud de desbloqueo.")


def ask_number(prompt, total):
    while True:
        v = input(prompt).strip()
        if v.isdigit() and 1 <= int(v) <= total:
            return int(v)
        out(R + f"Escribe un número del 1 al {total}.")


def ask_shift():
    out("   ¿Quieres ajustar el adelanto en milisegundos?")
    out("   Si no sabes qué poner, solo pulsa Enter (el programa lo calcula solo).")
    while True:
        v = input("   Adelanto (Enter = automático): ").strip()
        if not v:
            return ""
        if parse_shift(v) is not None:
            return v
        out(R + "   Escribe un número entre 0 y 10000, por ejemplo 400.")


# Enlaces que muestra la ayuda de "Cómo consigo el token". Puedes agregar los de tu guía aquí.
ENLACES_TOKEN = [
    ("Enlace 1 de la guía (Comunidad Xiaomi global)", "https://c.mi.com/global/"),
    ("Enlace 2 de la guía (Comunidad Xiaomi, versión nueva)", "https://new.c.mi.com/global/"),
    ("Guía oficial de desbloqueo (Xiaomi)", "https://www.mi.com/global/support/faq/details/KA-07238/"),
    ("Mi Unlock, herramienta oficial", "http://en.miui.com/unlock/"),
]
LINE = "═" * 64


def time_left_text():
    clock = LocalClock()
    target = next_beijing_midnight(clock)
    left = target - clock.now()
    local = datetime.fromtimestamp(target).astimezone().strftime("%Y-%m-%d %H:%M")
    if left <= 0:
        return f"{local} hora local  (¡ahora mismo!)"
    h, rem = divmod(int(left), 3600)
    return f"{local} hora local  (faltan {h} h {rem // 60} min)"


def print_header():
    out("\n" + Style.BRIGHT + Y + LINE)
    out(Style.BRIGHT + Y + f"  {VERSION}   ·   build {BUILD}")
    out(Style.BRIGHT + Y + LINE)
    out(f"  Próximo disparo (00:00 de Pekín): {time_left_text()}")


def status_icon(tok):
    st = STATUS_CACHE.get(tok, (None, None))[0]
    txt = {"ready": G + "✔ vigente", "blocked": Y + "✔ vigente (bloqueada para solicitar)",
           "new_account": Y + "✔ vigente (cuenta nueva)", "approved": G + "✔ ya aprobada",
           "error": Y + "⚠ sin comprobar", "unknown": Y + "⚠ estado raro"}.get(st, Y + "· sin comprobar")
    return txt + Fore.RESET


def show_token_help():
    out("\n" + Style.BRIGHT + "═══ Cómo conseguir tu token ═══")
    out(Y + "Hazlo como máximo 30 minutos antes del disparo: la sesión caduca.")
    out("\nEnlaces:")
    for name, url in ENLACES_TOKEN:
        out(f"  • {name}:\n    {B}{url}{Fore.RESET}")
    out("\n" + Style.BRIGHT + "Opción A: Firefox + extensión «Cookie Editor»")
    out("  1) Abre Firefox e inicia sesión con la cuenta Xiaomi vinculada al teléfono que quieres desbloquear.")
    out("  2) Abre «Cookie Editor», busca «new» y despliega «new_bbs_serviceToken».")
    out("  3) Copia el contenido de «Value» y pégalo en este programa (opción «Agregar un token»).")
    out("\n" + Style.BRIGHT + "Opción B: Chrome (token popRunToken)")
    out("  1) Abre Chrome e inicia sesión con la misma cuenta.")
    out("  2) Pega esto en la barra de direcciones y QUITA el espacio entre «javascript» y «:» antes de Enter:")
    out(B + '     javascript :(function(){var token=document.cookie.match(/popRunToken=([^;]+)/);'
            'if(token){prompt("Copia el token:", token[1]);}else{alert("Token no encontrado");}})()' + Fore.RESET)
    out("  3) Copia el token que aparece en el cuadro y pégalo en este programa.")
    out("\n" + Style.BRIGHT + "Después del intento, pase lo que pase, en el teléfono:")
    out("  Ajustes › Ajustes avanzados › Para desarrolladores › Estado de Mi Unlock › Vincular cuenta al dispositivo.")
    out("  Si falla: cierra sesión de la cuenta, reinicia el teléfono y repite la vinculación.")
    input(G + "\nPulsa Enter para volver al menú... " + Fore.RESET)


def add_token(tokens, shifts, raw=None):
    if raw is None:
        out("\nPega aquí el token y pulsa Enter.")
        out(Y + "(Déjalo vacío para volver al menú. ¿No sabes dónde sacarlo? Elige «Cómo consigo el token».)")
        raw = input("Token: ")
        if not raw.strip():
            return
    tok = clean_token(raw)
    if len(tok) < 20:
        out(R + "Eso no parece un token válido. Copia el valor completo e inténtalo de nuevo.")
        return
    if tok in tokens:
        out(Y + "Ese token ya está en la lista.")
        return
    res = _check_token(tok)
    if res[0] == "cookie":
        out(R + "✖ Ese token ya está vencido, no se agregó. Copia uno nuevo del navegador.")
        return
    if res[0] in ("error", "unknown"):
        out(Y + "⚠ No pude comprobar si el token es válido; se agrega de todos modos.")
    STATUS_CACHE[tok] = res
    tokens.append(tok)
    shifts.append(ask_shift())
    save_files(tokens, shifts)
    out(G + f"✔ Cuenta {len(tokens)} agregada y guardada.")


def pick_accounts(tokens):
    total = len(tokens)
    if total == 1:
        return [1]
    raw = input("¿Con qué cuentas? Enter = todas, o escribe los números (ejemplo: 1,3): ").strip()
    return list(range(1, total + 1)) if not raw else parse_selection(raw, total)


def confirm_launch(tokens, shifts, sel, mode_txt, show_shift=True):
    out("\n" + Style.BRIGHT + "─── Resumen antes de empezar ───")
    out(f"  Disparo: {time_left_text()}")
    out(f"  Modo:    {mode_txt}")
    for n in sel:
        s = f"{shifts[n - 1]} ms" if shifts[n - 1] else "automático"
        out(f"  Cuenta {n}: {mask(tokens[n - 1])}" + (f"   (adelanto {s})" if show_shift else ""))
    ans = input(G + "Pulsa Enter para EMPEZAR, o escribe n para volver: " + Fore.RESET).strip().lower()
    return ans in ("", "s", "si", "sí", "y", "yes")  # cualquier otra cosa vuelve al menú


def interactive_menu(tokens, shifts):
    """Menú agrupado y guiado, pensado para quien nunca usó scripts."""
    while True:
        shifts[:] = (shifts + [""] * len(tokens))[:len(tokens)]
        print_header()

        if not tokens:
            out(Y + "\nTodavía no tienes ninguna cuenta guardada.")
            out(f"\n  {G}1{Fore.RESET}) Pegar un token ahora")
            out(f"  {G}2{Fore.RESET}) ¿Cómo consigo el token?  (pasos y enlaces)")
            out(f"  {G}0{Fore.RESET}) Salir")
            raw = input(G + "\nEscribe un número y pulsa Enter: " + Fore.RESET).strip()
            if len(raw) > 30:
                add_token(tokens, shifts, raw)
            elif raw == "1":
                add_token(tokens, shifts)
            elif raw == "2":
                show_token_help()
            elif raw == "0":
                sys.exit(0)
            else:
                out(R + "Opción no válida.")
            continue

        out("\n" + Style.BRIGHT + "Cuentas guardadas")
        for i, t in enumerate(tokens, 1):
            s = f"{shifts[i - 1]} ms" if shifts[i - 1] else "automático"
            out(f"  Cuenta {i}:  {mask(t)}   adelanto: {s}   {status_icon(t)}")

        out("\n" + Style.BRIGHT + "LANZAR")
        out(f"  {G}1{Fore.RESET}) Empezar                                   {Y}<- lo normal{Fore.RESET}")
        out(f"  {G}2{Fore.RESET}) Empezar en modo 4 ventanas                {Y}(método de la guía){Fore.RESET}")
        out(f"  {G}3{Fore.RESET}) Hacer una prueba de 20 segundos           {Y}(no envía nada real){Fore.RESET}")
        out(Style.BRIGHT + "CUENTAS")
        out(f"  {G}4{Fore.RESET}) Agregar un token")
        out(f"  {G}5{Fore.RESET}) Cambiar un token vencido")
        out(f"  {G}6{Fore.RESET}) Borrar una cuenta")
        out(Style.BRIGHT + "AYUDA")
        out(f"  {G}7{Fore.RESET}) ¿Cómo consigo el token?  (pasos y enlaces)")
        out(f"  {G}8{Fore.RESET}) Diagnóstico de red y reloj           {Y}(no envía nada){Fore.RESET}")
        out(f"  {G}0{Fore.RESET}) Salir")
        raw = input(G + "\nEscribe un número y pulsa Enter [1]: " + Fore.RESET).strip()

        if len(raw) > 30:                 # pegó un token directamente
            add_token(tokens, shifts, raw)
            continue
        opt = raw or "1"
        total = len(tokens)

        if opt in ("1", "2", "3"):
            sel = pick_accounts(tokens)
            if not sel:
                out(R + "No entendí esa respuesta. Intenta de nuevo.")
                continue
            mode_txt = {"1": "1 ventana por cuenta (con su adelanto)",
                        "2": "4 ventanas: adelantos 1400/900/400/100 ms, 5 intentos cada una",
                        "3": "SIMULACRO de 20 s: NO envía ninguna solicitud real"}[opt]
            if not confirm_launch(tokens, shifts, sel, mode_txt, show_shift=(opt != "2")):
                continue
            if opt == "2":
                MENU_STATE["multi"] = list(MULTI_SHIFTS)
            if opt == "3":
                MENU_STATE["prueba"] = True
            return sel
        elif opt == "4":
            add_token(tokens, shifts)
        elif opt == "5":
            n = 1 if total == 1 else ask_number(f"¿Cuál cuenta quieres cambiar? (1-{total}): ", total)
            raw_new = input(G + "Pega el token nuevo (vacío = volver): " + Fore.RESET)
            if not raw_new.strip():
                continue
            new = clean_token(raw_new)
            if len(new) < 20:
                out(R + "Eso no parece un token válido.")
                continue
            res = _check_token(new)
            if res[0] == "cookie":
                out(R + "✖ Ese token también está vencido. Copia uno nuevo del navegador.")
            else:
                backup_token(tokens[n - 1], "reemplazado")
                tokens[n - 1] = new
                STATUS_CACHE[new] = res
                save_files(tokens, shifts)
                out(G + f"✔ Cuenta {n} actualizada.")
        elif opt == "6":
            n = 1 if total == 1 else ask_number(f"¿Cuál cuenta quieres borrar? (1-{total}): ", total)
            if input(f"¿Seguro que quieres borrar la cuenta {n}? (s/n): ").strip().lower() in ("s", "si", "sí", "y"):
                backup_token(tokens[n - 1], "borrado por el usuario")
                del tokens[n - 1]
                del shifts[n - 1]
                save_files(tokens, shifts)
                out(Y + f"Cuenta {n} borrada.")
        elif opt == "7":
            show_token_help()
        elif opt == "8":
            run_diagnostic(tokens)
            input(G + "\nPulsa Enter para volver al menú... " + Fore.RESET)
        elif opt == "0":
            sys.exit(0)
        else:
            out(R + "Opción no válida. Escribe uno de los números del menú.")


def _reexec_self():
    """Reinicia el proceso actual con la versión recién actualizada sin bucle."""
    env = os.environ.copy()
    env["_UNLOCK_UPDATED"] = "1"
    cmd = [sys.executable, os.path.abspath(__file__), *sys.argv[1:]]
    if os.name == "nt":
        sys.exit(subprocess.call(cmd, env=env))
    os.execve(sys.executable, cmd, env)


def auto_update(skip=False):
    """Comprueba y aplica actualizaciones desde GitHub al arrancar (sin tocar token.txt ni
    timeshift.txt). Se omite si falta menos de 90 s para medianoche o hay cambios locales."""
    if skip or os.environ.get("_UNLOCK_UPDATED") == "1":
        return
    if next_beijing_midnight(LocalClock()) - time.time() <= 90:
        out(Y + "Cerca de la medianoche de Pekín; se omite auto-actualización para no retrasar el disparo.")
        return

    script_path = os.path.abspath(__file__)
    git_dir = os.path.join(BASE_DIR, ".git")
    git_bin = shutil.which("git")
    try:
        if os.path.isdir(git_dir) and git_bin:
            git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

            def _git(*gargs):
                return subprocess.run(
                    [git_bin, "-C", BASE_DIR, *gargs],
                    capture_output=True, text=True, timeout=UPDATE_TIMEOUT, env=git_env,
                )

            origin = _git("remote", "get-url", "origin")
            src = ("origin" if origin.returncode == 0
                   and "john50305/solicitud-desbloqueo-bootloader" in origin.stdout
                   else REPO_URL + ".git")
            fetch = _git("fetch", "--quiet", src, REPO_BRANCH)
            if fetch.returncode != 0:
                file_log(f"Auto-update git fetch falló: {fetch.stderr.strip()}")
                return
            ahead = _git("rev-list", "--count", "HEAD..FETCH_HEAD")
            if ahead.returncode != 0 or not ahead.stdout.strip().isdigit() or int(ahead.stdout.strip()) == 0:
                return
            dirty = _git("status", "--porcelain", "--untracked-files=no")
            if dirty.returncode == 0 and dirty.stdout.strip():
                out(Y + "Hay actualización en GitHub, pero tienes cambios locales sin guardar; se usa tu copia actual.")
                return
            merge = _git("merge", "--ff-only", "FETCH_HEAD")
            if merge.returncode == 0:
                out(G + "✔ Script actualizado desde GitHub. Reiniciando con la nueva versión...")
                file_log("Auto-actualización por git completada; reiniciando.")
                _reexec_self()
            else:
                out(Y + "No se pudo aplicar actualización automática (ramas divergentes); se usa tu copia actual.")
            return

        req = urllib.request.Request(
            RAW_SCRIPT_URL,
            headers={"User-Agent": "solicitud-desbloqueo-bootloader/updater", "Cache-Control": "no-cache"},
        )
        with urllib.request.urlopen(req, timeout=UPDATE_TIMEOUT, context=ssl_context()) as resp:
            remote_bytes = resp.read(2_000_001)
        if not remote_bytes or len(remote_bytes) > 2_000_000:
            return
        with open(script_path, "rb") as f:
            local_bytes = f.read()
        if hashlib.sha256(remote_bytes).digest() == hashlib.sha256(local_bytes).digest():
            return
        if b"def main():" not in remote_bytes or b"APPLY_PATH" not in remote_bytes:
            file_log("Auto-update cancelado: el archivo remoto no parece válido.")
            return
        compile(remote_bytes.decode("utf-8"), script_path, "exec")
        mode = (os.stat(script_path).st_mode & 0o777) if os.name != "nt" else 0o644
        _write_atomic_bytes(script_path, remote_bytes, mode=mode)
        out(G + "✔ Script actualizado desde GitHub. Reiniciando con la nueva versión...")
        file_log("Auto-actualización directa completada; reiniciando.")
        _reexec_self()
    except Exception as e:
        file_log(f"Auto-update omitido: {e!r}")
        out(Y + "No se pudo comprobar actualizaciones (sin conexión o timeout); se usa la versión local.")


def parse_args():
    p = argparse.ArgumentParser(description=VERSION)
    p.add_argument("--tokens", help="líneas de token.txt: 'all', '1,2' o '2-4'")
    p.add_argument("--auto", action="store_true",
                   help="ignorar timeshift.txt y usar el desfase medido (RTT/2)")
    p.add_argument("--margin-ms", type=float, default=0.0,
                   help="ms extra sumados al desfase automático")
    p.add_argument("--attempts", type=int, default=None, help="máx. intentos por cuenta (por defecto: 8)")
    p.add_argument("--interval-ms", dest="interval", type=float, default=None,
                   help="separación entre intentos en ms (por defecto: 100)")
    p.add_argument("--warmup", type=float, default=8.0,
                   help="segundos antes del disparo para abrir conexiones calientes (por defecto: 8)")
    p.add_argument("--warm-conns", type=int, default=None,
                   help="conexiones calientes que se abren antes del disparo "
                        "(por defecto: una por intento, máx. 10)")
    p.add_argument("--diagnostico", action="store_true",
                   help="comprobar NTP, DNS, latencia, TLS y tokens sin enviar nada, y salir")
    p.add_argument("--recal-s", type=float, default=90.0,
                   help="segundos antes del disparo para re-sincronizar NTP, re-medir el RTT y "
                        "comprobar la cookie (0 = desactivar)")
    p.add_argument("--strict-429", action="store_true",
                   help="tras un HTTP 429, pausar también los intentos posteriores a la hora cero "
                        "(por defecto solo se pausan los anteriores)")
    p.add_argument("--ventanas",
                   help="varias ventanas con el mismo token: adelantos en ms separados por coma "
                        "(ej. 1400,900,400,100)")
    p.add_argument("--prueba", action="store_true",
                   help="simulacro: dispara en 20 s consultando el estado (NO envía la solicitud real)")
    p.add_argument("--yes", action="store_true", help="no pedir confirmaciones")
    p.add_argument("--allow-local-clock", action="store_true",
                   help="continuar con el reloj local si falla NTP")
    p.add_argument("--no-update", action="store_true",
                   help="omitir la actualización automática desde GitHub")
    a = p.parse_args()
    if a.attempts is not None and not 1 <= a.attempts <= 50:
        p.error("--attempts debe estar entre 1 y 50")
    if a.interval is not None and not 10 <= a.interval <= 5000:
        p.error("--interval-ms debe estar entre 10 y 5000")
    if not 0 <= a.warmup <= 60:
        p.error("--warmup debe estar entre 0 y 60 segundos")
    if a.warm_conns is not None and not 0 <= a.warm_conns <= 20:
        p.error("--warm-conns debe estar entre 0 y 20")
    if not 0 <= a.recal_s <= 600:
        p.error("--recal-s debe estar entre 0 y 600 segundos")
    if not -1000 <= a.margin_ms <= 5000:
        p.error("--margin-ms debe estar entre -1000 y 5000")
    if a.ventanas:
        try:
            a.ventanas = [float(x) for x in a.ventanas.split(",") if x.strip()]
        except ValueError:
            p.error("--ventanas: usa números separados por coma, ej. 1400,900,400,100")
        if not 1 <= len(a.ventanas) <= 8 or any(not 0 <= v <= 10000 for v in a.ventanas):
            p.error("--ventanas: entre 1 y 8 valores, cada uno de 0 a 10000 ms")
    return a


def _result_priority(res):
    if res.startswith("APROBADA"):
        return 0
    if res.startswith(("Bloqueada", "Cookie expirada", "Ya aprobada")):
        return 1
    if res.startswith("Cupo agotado"):
        return 2
    if res != DEFAULT_RESULT:
        return 3
    return 4


def main():
    args = parse_args()
    for _s in (sys.stdout, sys.stderr):  # consolas de Windows con codificación antigua
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    sys.setswitchinterval(0.0005)  # los hilos de disparo se turnan cada 0,5 ms (por defecto 5 ms)
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")
    out(Style.BRIGHT + Y + f"{VERSION}  (build {BUILD})")
    auto_update(skip=args.no_update)

    tokens, shifts = load_accounts()
    if args.diagnostico:
        run_diagnostic(tokens)
        return

    if args.tokens:  # modo sin menú: --tokens all | 1,2 | 2-4
        if not tokens:
            die(R + "token.txt no existe o está vacío.")
        selected = (list(range(1, len(tokens) + 1)) if args.tokens.lower() == "all"
                    else parse_selection(args.tokens, len(tokens)))
        if not selected:
            die(R + "Selección de --tokens inválida.")
        orig_items = [(n, tokens[n - 1], shifts[n - 1] if n - 1 < len(shifts) else "")
                      for n in selected]
        validate_tokens(tokens, shifts)
        valid_set = set(tokens)
        chosen_items = [(n, tok, sh) for n, tok, sh in orig_items if tok in valid_set]
    else:
        validate_tokens(tokens, shifts)
        selected = interactive_menu(tokens, shifts)
        if MENU_STATE["prueba"]:
            args.prueba = True
        if MENU_STATE["multi"]:
            args.ventanas = MENU_STATE["multi"]
        chosen_items = [(n, tokens[n - 1], shifts[n - 1] if n - 1 < len(shifts) else "")
                        for n in selected]

    if args.ventanas:
        if args.attempts is None:
            args.attempts = 5
        if args.interval is None:
            args.interval = 250.0
    else:
        if args.attempts is None:
            args.attempts = 8
        if args.interval is None:
            args.interval = 100.0

    clock = TrueClock(args.allow_local_clock)

    # 1) Estado de cada cuenta (una tras otra: puede hacer preguntas)
    ready = []  # (n, cuenta, adelanto manual)
    try:
        for n, tok, sh in chosen_items:
            if not tok:
                out(R + f"[#{n}] Línea vacía en token.txt.")
                continue
            manual = None
            if not args.auto and sh:
                manual = parse_shift(sh)
                if manual is None:
                    out(Y + f"[#{n}] Valor inválido en timeshift.txt (debe ser 0-10000 ms); "
                            "se usará el automático.")
            acc = Account(n, tok, clock)
            acc.strict_429 = args.strict_429
            if precheck(acc, args):
                ready.append((n, acc, manual))
            else:
                acc.pool.close()

        # 2) Calibración (RTT) de todas las cuentas a la vez
        if ready:
            with ThreadPoolExecutor(max_workers=len(ready)) as ex:
                list(ex.map(lambda r: calibrate(r[1], r[2], args), ready))

        # 3) Instancias que dispararán (una por cuenta, o una por ventana)
        warm_each = args.warm_conns if args.warm_conns is not None else min(args.attempts, 10)
        accounts = []
        for n, acc, _ in ready:
            if args.ventanas:
                plan = sorted(args.ventanas, reverse=True)  # primero la que sale más temprano
                for i, ms in enumerate(plan):
                    w = Account(n, acc.token, clock, parent=acc)  # mismo deviceId y mismo pool
                    w.shift_ms = float(ms)
                    w.tag = f"[#{n}·{int(ms)}ms]"
                    w.done = acc.done                    # si una ventana logra resultado, todas paran
                    w.verifier = (i == len(plan) - 1)    # solo la última verifica el estado final
                    w.recal = (i == 0)                   # solo la primera recalibra
                    w.strict_429 = args.strict_429
                    w.warm_n = min(20, warm_each * len(plan)) if i == 0 else 0
                    w.warm_offset_s = (plan[0] - plan[-1]) / 1000.0 if i == 0 else 0.0
                    w.uses_shared_warm = (i > 0)
                    accounts.append(w)
                out(G + f"[#{n}] Modo {len(plan)} ventanas: adelantos " +
                    ", ".join(str(int(v)) for v in plan) + " ms")
            else:
                acc.warm_n = warm_each
                accounts.append(acc)

        if not accounts:
            out(R + "Ninguna cuenta lista para enviar.")
            return

        if args.ventanas:
            out(Y + f"Modo ventanas: máximo {args.attempts} intentos cada {args.interval:.0f} ms por ventana.")
        if args.prueba:
            target = clock.now() + 20
            out(Y + "\n*** SIMULACRO: no se enviará ninguna solicitud real ***")
        else:
            target = next_beijing_midnight(clock)
        if target <= clock.now():
            out(Y + "\nLa medianoche de Pekín acaba de pasar: se dispara DE INMEDIATO.")
        out(G + "\n[Objetivo]: " + Fore.RESET + f"{fmt(target)} (UTC+8) = "
            f"{datetime.fromtimestamp(target).astimezone().strftime('%Y-%m-%d %H:%M:%S')} hora local")
        if not args.prueba and target - clock.now() > 1800:
            out(Y + f"Aviso: faltan {(target - clock.now()) / 3600:.1f} h para el disparo. El token suele "
                    "caducar en ~30 min: consíguelo poco antes (y reinicia el script con el token nuevo).")
        out("No cierres esta ventana (Ctrl+C para cancelar)...\n")
        file_log(f"=== sesión {BUILD} | objetivo {fmt(target)} UTC+8 | "
                 f"cuentas {[a.tag for a in accounts]} | offset NTP {clock.offset * 1000:+.1f} ms | "
                 f"intentos {args.attempts} cada {args.interval:.0f} ms | recal {args.recal_s:.0f} s")

        threads = [threading.Thread(target=run_account, args=(a, target, args), daemon=True)
                   for a in accounts]
        try:
            for t in threads:
                t.start()
            for t in threads:
                while t.is_alive():
                    t.join(timeout=0.5)
        except KeyboardInterrupt:
            for a in accounts:
                a.done.set()
            out(R + "\nCancelado por el usuario.")

        out("\n" + Style.BRIGHT + "Resumen:")
        seen = set()
        for a in accounts:
            if a.line in seen:
                continue
            seen.add(a.line)
            candidates = [w.result for w in accounts if w.line == a.line]
            res = min(candidates, key=_result_priority) if candidates else DEFAULT_RESULT
            line = ("simulacro terminado, no se envió ninguna solicitud real"
                    if args.prueba else res)
            out(f"  [#{a.line}] {line}")
            file_log(f"RESUMEN [#{a.line}] {line}")
        if not args.prueba:
            beep()
    finally:
        for _, acc, _ in ready:
            acc.pool.close()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.")
        sys.exit(130)
