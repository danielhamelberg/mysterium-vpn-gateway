"""Root-only local controller. Worker mutations and health recovery share a lock."""
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import struct
import threading

from backend import Backend
from network import Firewall
from rotation import BackendError, RotationController, Settings, country_code

SOCKET = '/run/vpn/control.sock'


def settings_from_env(env):
    other = env.get('VPN_ALLOW_OTHER_COUNTRIES', 'true').lower()
    if other not in ('true', 'false'):
        raise ValueError('invalid_boolean')
    interval = float(env.get('VPN_HEALTH_INTERVAL', '30'))
    return Settings(initial_country=country_code(env.get('VPN_COUNTRY', 'NL')),
                    city=env.get('VPN_CITY', ''),
                    fallback_countries=tuple(country_code(s) for s in env.get('VPN_FALLBACK_COUNTRIES', 'NL,DE,BE').split(',') if s.strip()),
                    allow_other_countries=other == 'true', health_interval=interval,
                    lease_seconds=min(3600, max(75, interval * 2.5)),
                    rotation_interval=float(env.get('VPN_ROTATION_INTERVAL', '0')))


def validate_request(request):
    if not isinstance(request, dict):
        raise ValueError('invalid_request')
    command = request.get('command')
    if command not in ('status', 'auth', 'countries', 'connect', 'rotate', 'disconnect'):
        raise ValueError('invalid_command')
    permitted = {'command', 'country', 'city'} if command in ('connect', 'rotate') else {'command'}
    if request.keys() - permitted:
        raise ValueError('invalid_option')
    request = dict(request)
    if 'country' in request:
        request['country'] = country_code(request['country'])
    if 'city' in request:
        city = request['city']
        if not isinstance(city, str) or len(city) > 120 or any(ord(c) < 32 for c in city):
            raise ValueError('invalid_city')
    return request


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        _, uid, _ = struct.unpack('3i', self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            return
        try:
            raw = self.rfile.readline(4097)
            if len(raw) > 4096 or not raw.endswith(b'\n'):
                raise ValueError('invalid_request')
            request = validate_request(json.loads(raw))
            self.request.settimeout(650)
            command = request.pop('command')
            if command == 'status':
                result = self.server.controller.status()
            else:
                with self.server.mutation:
                    controller = self.server.controller
                    if command == 'auth':
                        result = controller.auth(self.send)
                    elif command in ('connect', 'rotate'):
                        result = controller.rotate(**request)
                    else:
                        result = getattr(controller, command)()
            self.send({'event': 'result', 'result': result})
        except (ValueError, KeyError):
            self.send({'event': 'error', 'reason': 'invalid_request'})
        except BackendError as error:
            self.send({'event': 'error', 'reason': error.code})
        except (OSError, TimeoutError):
            pass
        except Exception:
            # Do not send exception text: upstream state contains credentials.
            self.send({'event': 'error', 'reason': 'internal_error'})

    def send(self, event):
        self.wfile.write((json.dumps(event) + '\n').encode())
        self.wfile.flush()


def main():
    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

    os.umask(0o077)
    Path('/run/vpn').mkdir(mode=0o700, parents=True, exist_ok=True)
    firewall = Firewall()
    try:
        firewall.initialize()
        settings = settings_from_env(os.environ)
        firewall.preflight()
        backend = Backend(firewall)
        controller = RotationController(backend, '/state/controller/state.json', settings)
        Path(SOCKET).unlink(missing_ok=True)
        server = Server(SOCKET, Handler)
        os.chmod(SOCKET, 0o600)
        server.controller, server.mutation = controller, threading.Lock()
        stop = threading.Event()

        def shutdown(signum, frame):
            stop.set()
            firewall.block()
            # Persist enabled intent for normal restart; explicit disconnect is separate.
            os._exit(0)

        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)

        def health_loop():
            while not stop.wait(1):
                if server.mutation.acquire(blocking=False):
                    try:
                        controller.tick()
                    except Exception:
                        firewall.block()
                    finally:
                        server.mutation.release()

        threading.Thread(target=health_loop, daemon=True).start()
        print(json.dumps({'event': 'controller_started', 'version': '1.0.0'}), flush=True)
        server.serve_forever(poll_interval=0.5)
    except Exception:
        try:
            firewall.block()
        except Exception:
            pass
        print(json.dumps({'event': 'startup_failed', 'reason': 'check_configuration_and_kernel_support'}), flush=True)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()
