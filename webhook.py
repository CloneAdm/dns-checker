"""Явно включённое HTTPS-уведомление: только агрегаты, подпись HMAC и без перенаправлений."""
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlsplit
import httpx
from delivery_http import webhook_post


def send(cfg,report,comparison,client_factory=httpx.Client):
    if not cfg.get('Webhook'):return False
    changes=sum(bool(x.get('ConfirmedIPChange')) for x in (comparison or {}).get('Changes',[]))
    if not changes:return False
    url=os.environ.get('DNS_CHECKER_WEBHOOK_URL',''); key=os.environ.get('DNS_CHECKER_WEBHOOK_SECRET','')
    u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or not key or len(key)<32:
        raise ValueError('Webhook требует HTTPS URL и секрет длиной от 32 символов в окружении')
    body=json.dumps({'schema':1,'event':'dns_change','changes':changes,'queries':report['Summary']['Queries'],'successful':report['Summary']['Successful']},separators=(',',':')).encode()
    stamp=str(int(time.time())); signature=hmac.new(key.encode(),stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
    try:
        with client_factory(timeout=cfg['NetworkTimeout'],trust_env=False,follow_redirects=False) as c:
            webhook_post(c,url,body,{'Content-Type':'application/json','X-DNS-Checker-Timestamp':stamp,'X-DNS-Checker-Signature':'sha256='+signature})
    except Exception:raise RuntimeError('Ошибка доставки Webhook (адрес и секрет скрыты)') from None
    return True
