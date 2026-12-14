"""Регрессии: расхождения DNS, фокус, фильтры, выход и HTTPS к заданному IP."""
import ssl
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput
import pytest
import answer_groups as ag
import check_dns as d
import dashboard as b
import network_tools as net


def config(*args):
    return d.parse_args(['--config',str(d.ROOT/'config.json'),'--group','Custom','--server','127.0.0.1','--no-ping','--no-save',*args])[0]


def q(n,ips,status='OK',kind='A',transport='Auto'):
    return dict(DNS=f'192.0.2.{n}',Provider=f'DNS {n}',Type=kind,Status=status,Transport=transport,Records=ips,DNS_ms=n,Error='' if status=='OK' else 'timeout')


def test_screenshot_groups():
    a={'8.6.112.0':300,'8.47.69.0':300}; b={'104.20.23.154':300,'172.66.147.243':300}
    queries=[q(i,a if i<=17 else b) for i in range(1,30)]+[q(i,{},'TIMEOUT') for i in range(30,41)]
    result=ag.analyze(queries)
    assert result['DivergentTypes']==['A'] and result['Unknown']=={'A':11}
    assert [(r['Count'],r['Share']) for r in result['Groups']]==[(17,58.6),(12,41.4)]
    assert d.compare_transports(queries)==[]


def test_order_ttl_and_family():
    data=ag.analyze([q(1,{'192.0.2.1':60,'192.0.2.2':30}),q(2,{'192.0.2.2':100,'192.0.2.1':80}),q(3,{'2001:db8::1':60},kind='AAAA')])
    assert data['Counts']=={'A':1,'AAAA':1} and not data['DivergentTypes'] and data['ComparedTypes']==['A']
    assert not ag.analyze([q(1,{},'TIMEOUT')])['ComparedTypes']


def test_report_states_and_no_false_zero():
    c=config(); servers=d.select_resolvers(c); output=[]
    fake=dict(q(1,{'192.0.2.1':30}),Group='Custom',ActualTransport='UDP',AD=False)
    with patch.object(d,'query',return_value=fake): d.scan(c,servers,emit=lambda _:None,on_report=output.append)
    s=output[0]['Summary']; assert s['AnswerGroups']==1 and s['ResolverComparisonStatus']=='INCONCLUSIVE' and s['TransportComparisonStatus']=='SKIP' and s['InterceptionStatus']=='SKIP'
    ui=b.Dashboard(c,d); ui.report=output[0]; assert 'не проверялось' in ''.join(x[1] for x in ui.summary())


def test_filter_and_log_preserved():
    ui=b.Dashboard(config(),d); ui.lines=['Старый журнал']; ui.report={'Queries':[q(1,{'192.0.2.1':30}),q(2,{},'TIMEOUT')]}; ui.filter_text='TIMEOUT'
    ui.edit('dns_rows'); assert 'DNS 2' in ui.workspace_text() and 'DNS 1' not in ui.workspace_text()
    ui.switch_view('log'); assert ui.workspace_text()=='Старый журнал'


def test_focus_cycle_and_colored_values():
    with create_pipe_input() as inp:
        ui=b.Dashboard(config(),d); app=ui.build(inp,DummyOutput()); first=app.layout.current_window
        inp.send_text('\t\x1b'); assert app.run()=='quit'; assert app.layout.current_window is not first
    styles=ui.menu_text(); assert any('class:off' in f[0] and 'ВЫКЛ' in f[1] for f in styles)
    assert any('class:good' in f[0] and 'ВКЛ' in f[1] for f in styles)


def test_confirm_exit_cancel_and_accept():
    ui=b.Dashboard(config(),d)
    with patch.object(ui,'run_dialog',return_value=False): assert ui.edit('quit')
    with patch.object(ui,'run_dialog',return_value=True): assert not ui.edit('quit')
    assert not ui.valid_value('Ports','99999'); assert ui.valid_value('Ports','443,8443')


@pytest.mark.skipif(not shutil.which('openssl'),reason='Нужен openssl')
def test_pinned_https_real_tls(tmp_path):
    cert,key=tmp_path/'cert.pem',tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            seen.append(self.headers['Host']); self.send_response(200); self.end_headers()
        def log_message(self,*a): pass
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
    ctx.set_servername_callback(lambda sock,name,context:seen.append(name))
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as srv:
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True); t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
        try:
            c=config('--tls-ca-file',str(cert)); r=net.pinned_https(c,'127.0.0.1','localhost',srv.server_port)
            assert r['Status']=='OK' and r['HTTPStatus']==200 and seen==['localhost',f'localhost:{srv.server_port}']
            assert net.pinned_https(c,'127.0.0.1','wrong.example',srv.server_port)['Status']=='CERT_ERROR'
            assert net.pinned_https(config(),'127.0.0.1','localhost',srv.server_port)['Status']=='CERT_ERROR'
        finally: srv.shutdown(); t.join(3)
