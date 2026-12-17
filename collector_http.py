"""Bound and validate collector acknowledgements before removing queued reports."""
import time
from bounded_http import read_body
from cancellation import checkpoint
from strict_json import loads


def post(client, url, token, payload, timeout, require_ack=False):
    checkpoint()
    deadline = time.monotonic() + min(90, max(1, timeout * 3))
    with client.stream('POST', url.rstrip('/')+'/api/v1/ingest', headers={'Authorization':'Bearer '+token,'Accept-Encoding':'identity'}, json=payload) as response:
        response.raise_for_status()
        if not require_ack:
            return
        if response.status_code != 200:
            raise ValueError('Некорректное подтверждение коллектора')
        ack = loads(read_body(response, deadline, 16384).decode('utf-8-sig'))
        if not isinstance(ack, dict) or ack.get('id') != payload['id'] or ack.get('status') != 'stored':
            raise ValueError('Нет подтверждения UUID от коллектора')
