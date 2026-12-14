"""Настоящий локальный DoQ/HTTP3 smoke-тест для CI с установленным aioquic."""
import asyncio
import socket
import struct
import subprocess
import shutil
import threading
import pytest
import dns.message
import dns.rrset
import check_dns as engine
from test_v6 import config


@pytest.mark.parametrize('transport',['DoQ','H3'])
def test_quic_live(tmp_path,transport,ddr_mode=False):
    pytest.importorskip('aioquic')
    if not shutil.which('openssl'):pytest.skip('Нужен openssl')
    from aioquic.asyncio import serve,QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamDataReceived,ProtocolNegotiated
    from aioquic.h3.connection import H3Connection,H3_ALPN
    from aioquic.h3.events import HeadersReceived,DataReceived
    from secure_lab import quic_probe
    cert=tmp_path/'cert.pem';key=tmp_path/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
    def answer(raw):
        q=dns.message.from_wire(raw);r=dns.message.make_response(q);r.answer.append(dns.rrset.from_text('example.com.',30,'IN','A','192.0.2.10'));return r.to_wire()
    class Protocol(QuicConnectionProtocol):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs);self.buffers={};self.h3=None
        def quic_event_received(self,event):
            if transport=='DoQ' and isinstance(event,StreamDataReceived):
                buf=self.buffers.setdefault(event.stream_id,bytearray());buf.extend(event.data)
                if event.end_stream:
                    raw=bytes(self.buffers.pop(event.stream_id));size=struct.unpack('!H',raw[:2])[0];assert len(raw)==size+2
                    out=answer(raw[2:]);self._quic.send_stream_data(event.stream_id,struct.pack('!H',len(out))+out,end_stream=True);self.transmit()
            elif transport=='H3':
                if isinstance(event,ProtocolNegotiated):self.h3=H3Connection(self._quic)
                if self.h3:
                    for e in self.h3.handle_event(event):
                        if isinstance(e,HeadersReceived):self.buffers[e.stream_id]=bytearray()
                        if isinstance(e,DataReceived):
                            self.buffers[e.stream_id].extend(e.data)
                            if e.stream_ended:
                                out=answer(bytes(self.buffers.pop(e.stream_id)))
                                self.h3.send_headers(e.stream_id,[(b':status',b'200'),(b'content-type',b'application/dns-message'),(b'content-length',str(len(out)).encode())]);self.h3.send_data(e.stream_id,out,end_stream=True);self.transmit()
    ready=threading.Event();stop=threading.Event();port=[];errors=[]
    async def server():
        conf=QuicConfiguration(is_client=False,alpn_protocols=['doq'] if transport=='DoQ' else H3_ALPN);conf.load_cert_chain(str(cert),str(key))
        srv=await serve('127.0.0.1',0,configuration=conf,create_protocol=Protocol)
        port.append(srv._transport.get_extra_info('sockname')[1]);ready.set()
        try:
            while not stop.is_set():await asyncio.sleep(.05)
        finally:srv.close()
    def launch():
        try:asyncio.run(server())
        except Exception as exc:errors.append(exc);ready.set()
    t=threading.Thread(target=launch,daemon=True);t.start()
    try:
        assert ready.wait(5) and not errors,errors
        endpoint='localhost' if transport=='DoQ' else f'https://localhost:{port[0]}/dns-query'
        if ddr_mode:
            from ddr import verify_tls
            result=verify_tls({**config(),'TLSCAFile':str(cert),'DnsTimeoutSeconds':5},'127.0.0.1','localhost',port[0],'doq',query='example.com')
            assert result['Status']=='DNS_VERIFIED',result
            return
        result=quic_probe({**config(),'TLSCAFile':str(cert),'DnsTimeoutSeconds':5},engine,'example.com','A','127.0.0.1',endpoint,transport,port[0])
        assert result['Status']=='OK' and result['Records']=={'192.0.2.10':30},result
    finally:stop.set();t.join(6)


def test_ddr_doq_live(tmp_path):
    test_quic_live(tmp_path,'DoQ',ddr_mode=True)
