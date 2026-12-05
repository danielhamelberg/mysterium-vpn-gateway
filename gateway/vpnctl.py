#!/usr/bin/env python3
"""Local client. Authentication links are shown only to this caller."""
import argparse
import json
import socket
import sys


def main():
    parser = argparse.ArgumentParser(description='Control the residential VPN gateway')
    parser.add_argument('command', choices=['auth', 'countries', 'connect', 'rotate', 'disconnect', 'status'])
    parser.add_argument('--country')
    parser.add_argument('--city')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--health', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    request = {'command': args.command}
    if args.country is not None:
        request['country'] = args.country
    if args.city is not None:
        request['city'] = args.city
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(650)
            connection.connect('/run/vpn/control.sock')
            connection.sendall((json.dumps(request)+'\n').encode())
            with connection.makefile('r') as stream:
                for line in stream:
                    event = json.loads(line)
                    if event['event'] == 'result':
                        result = event['result']
                        if not args.health:
                            print(json.dumps(result, indent=2))
                        if args.health or args.command in ('rotate', 'connect'):
                            return 0 if result.get('ready') else 1
                        return 1 if result.get('reason') else 0
                    if not args.health:
                        print(json.dumps(event), flush=True)
                    if event['event'] == 'error':
                        return 1
    except (OSError, ValueError):
        if not args.health:
            print(json.dumps({'error': 'controller_unavailable'}), file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
