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


def test_groups_canonical_ipv6():
    data=ag.analyze([q(1,{'2001:0db8:0:0:0:0:0:1':30},kind='AAAA'),q(2,{'2001:db8::1':90},kind='AAAA')])
    assert data['Counts']=={'AAAA':1} and data['Groups'][0]['IPs']==['2001:db8::1']


@pytest.mark.parametrize('records,status,kind',[({'2001:db8::1':30},'OK','A'),({'2001:db8::1':30,'2001:0db8::1':30},'OK','AAAA'),({},'OK','A'),({'192.0.2.1':30},'NXDOMAIN','A')])
def test_groups_malformed_observation_unknown(records,status,kind):
    data=ag.analyze([q(1,records,status,kind)])
    assert data['Groups']==[] and data['Unknown']=={kind:1} and data['Invalid']=={kind:1}


def test_groups_conflicting_duplicate_cannot_vote():
    data=ag.analyze([q(1,{'192.0.2.1':30}),q(1,{'192.0.2.2':30}),q(2,{'192.0.2.1':30})])
    assert len(data['Groups'])==2 and data['CrossResolverDivergentTypes']==[]
    assert data['RequestedCohorts'][0]['AmbiguousResolvers']==1


def test_groups_actual_transport_cohorts():
    a=dict(q(1,{'192.0.2.1':30}),ActualTransport='UDP')
    b=dict(q(2,{'192.0.2.2':30}),ActualTransport='TCP')
    data=ag.analyze([a,b])
    assert data['CrossResolverDivergentTypes']==['A'] and data['ActualCrossResolverDivergentTypes']==[]
    b['ActualTransport']='UDP'
    assert ag.analyze([a,b])['ActualCrossResolverDivergentTypes']==['A']


def test_groups_port_distinguishes_resolvers():
    a=q(1,{'192.0.2.1':30});b=dict(a,ResolverPort=5353,Records={'192.0.2.2':30})
    data=ag.analyze([a,b])
    assert data['RequestedCohorts'][0]['ComparableResolvers']==2


def test_groups_generator_and_invalid_row():
    data=ag.analyze(iter([q(1,{'192.0.2.1':30}),None,{'Type':'MX'}]))
    assert data['Observed']=={'A':1} and data['InvalidRows']==2 and len(data['Groups'])==1


def test_groups_invalid_resolver_port():
    data=ag.analyze([dict(q(1,{'192.0.2.1':30}),ResolverPort=True)])
    assert data['Invalid']=={'A':1} and not data['Groups']


def test_transport_comparison_canonical_ipv6():
    a=dict(q(1,{'2001:0db8::1':30},kind='AAAA',transport='UDP'),DNS='2001:0db8::53')
    b=dict(a,DNS='2001:db8::53',Transport='DoH',Records={'2001:db8::1':60})
    result=d.compare_transports([a,b])
    assert result[0]['Status']=='SAME' and result[0]['DNS']=='2001:db8::53'


def test_transport_comparison_duplicate_inconclusive():
    a=q(1,{'192.0.2.1':30},transport='UDP');b=dict(a,Transport='DoH')
    assert d.compare_transports([a,a,b])[0]['Reason']=='AMBIGUOUS_ROWS'


def test_transport_same_actual_not_independent():
    a=dict(q(1,{'192.0.2.1':30},transport='Auto'),ActualTransport='UDP')
    b=dict(a,Transport='DoH',Records={'192.0.2.2':30})
    result=d.compare_transports([a,b])[0]
    assert result['Status']=='INCONCLUSIVE' and result['Reason']=='SAME_ACTUAL_TRANSPORT'


def test_transport_distinct_ports_not_compared():
    a=q(1,{'192.0.2.1':30},transport='UDP');b=dict(a,Transport='DoH',ResolverPort=5353)
    assert d.compare_transports([a,b])==[]


def history_file(path,rows,**summary):
    import json
    path.write_text(json.dumps({'Summary':{'Domain':'example.com',**summary},'Queries':rows}),encoding='utf-8')


def test_history_canonical_ipv6_no_false_change(tmp_path):
    old=q(1,{'2001:0db8::1':30},kind='AAAA');now=dict(old,Records={'2001:db8::1':90})
    history_file(tmp_path/'dns-results-1.json',[old])
    assert d.compare_history(tmp_path,'example.com',[now])==([],1)


def test_history_ambiguous_latest_not_older_baseline(tmp_path):
    old=q(1,{'192.0.2.1':30});now=dict(old,Records={'192.0.2.2':30})
    history_file(tmp_path/'dns-results-1.json',[old]);history_file(tmp_path/'dns-results-2.json',[old,now])
    assert d.compare_history(tmp_path,'example.com',[now])==([],0)


def test_history_context_change_not_confirmed(tmp_path):
    old=dict(q(1,{'192.0.2.1':30}),ActualTransport='UDP',Endpoint='192.0.2.53')
    now=dict(old,ActualTransport='TCP',Records={'192.0.2.2':30})
    history_file(tmp_path/'dns-results-1.json',[old])
    changes,count=d.compare_history(tmp_path,'example.com',[now])
    assert count==1 and changes[0]['ContextChanged'] and not changes[0]['ConfirmedIPChange']


def test_history_same_context_confirmed_change(tmp_path):
    old=q(1,{'192.0.2.1':30});now=dict(old,Records={'192.0.2.2':30})
    history_file(tmp_path/'dns-results-1.json',[old])
    assert d.compare_history(tmp_path,'example.com',[now])[0][0]['ConfirmedIPChange']


def test_history_duplicate_json_skipped(tmp_path):
    old=q(1,{'192.0.2.1':30});history_file(tmp_path/'dns-results-1.json',[old])
    (tmp_path/'dns-results-2.json').write_text('{"Summary":{},"Summary":{}}',encoding='utf-8')
    assert d.compare_history(tmp_path,'example.com',[old])==([],1)


def test_history_current_ambiguous_not_compared(tmp_path):
    old=q(1,{'192.0.2.1':30});history_file(tmp_path/'dns-results-1.json',[old])
    assert d.compare_history(tmp_path,'example.com',[old,old])==([],0)


@pytest.mark.parametrize('status',[None,{},[],1])
def test_groups_invalid_status_never_crashes(status):
    r=q(1,{'192.0.2.1':30});r['Status']=status
    result=ag.analyze([r])
    assert result['Invalid']=={'A':1} and result['Unknown']=={'A':1}


def test_groups_unknown_duplicate_disqualifies_resolver():
    a=q(1,{'192.0.2.1':30});b=q(2,{'192.0.2.2':30})
    duplicate=q(1,{},'TIMEOUT')
    result=ag.analyze([a,b,duplicate])
    assert result['CrossResolverDivergentTypes']==[]
    assert result['RequestedCohorts'][0]['UnknownResolvers']==1


@pytest.mark.parametrize('address',[1,'fe80::1%eth0'])
def test_groups_non_wire_address_is_invalid(address):
    result=ag.analyze([q(1,{address:30},kind='AAAA')])
    assert result['Invalid']=={'AAAA':1}


def test_groups_does_not_hide_invalid_resolver_behind_provider():
    row=dict(q(1,{'192.0.2.1':30}),DNS='fe80::1%private')
    assert ag.analyze([row])['Invalid']=={'A':1}


def test_groups_cancel_before_iteration():
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    def forbidden():
        pytest.fail('iterated after cancellation')
        yield
    with scope(stop),pytest.raises(Cancelled):ag.analyze(forbidden())


@pytest.mark.parametrize('left,right,expected',[
    ({'ActualTransport':'UDP'},{'ActualTransport':'TCP'},'INCONCLUSIVE'),
    ({'ActualTransport':'UDP'},{'ActualTransport':'UDP'},'DIFFERENT'),
    ({},{},'INCONCLUSIVE'),
    ({'Transport':'UDP'},{'Transport':'UDP'},'DIFFERENT'),
    ({'Transport':'UDP','ActualTransport':'UDP'},{'Transport':'UDP'},'INCONCLUSIVE'),
    ({'DNS':'SYSTEM','ActualTransport':'UDP'},{'ActualTransport':'UDP'},'INCONCLUSIVE'),
    ({'ActualTransport':'unknown'},{'ActualTransport':'UDP'},'INCONCLUSIVE'),
])
def test_groups_decision_uses_wire_provenance(left,right,expected):
    a=dict(q(1,{'192.0.2.1':30}),**left)
    b=dict(q(2,{'192.0.2.2':30}),**right)
    result=ag.analyze([a,b])
    assert result['ComparisonStatus']==expected
    assert bool(result['EvidenceDivergentTypes'])==(expected=='DIFFERENT')


def test_groups_complete_observed_cohort_is_same():
    a=dict(q(1,{'192.0.2.1':30}),ActualTransport='UDP')
    b=dict(q(2,{'192.0.2.1':60}),ActualTransport='UDP')
    result=ag.analyze([a,b])
    assert result['ComparisonStatus']=='SAME'
    assert result['EvidenceCohorts'][0]['Evidence']=='OBSERVED'


def test_groups_single_uncompared_family_prevents_full_agreement():
    rows=[q(1,{'192.0.2.1':30},transport='UDP'),q(2,{'192.0.2.1':60},transport='UDP'),q(3,{'2001:db8::1':30},kind='AAAA',transport='UDP')]
    assert ag.analyze(rows)['ComparisonStatus']=='INCONCLUSIVE'


def test_groups_individually_matching_transports_with_different_ips_not_global_same():
    rows=[q(1,{'192.0.2.1':30},transport='UDP'),q(2,{'192.0.2.1':30},transport='UDP'),
          q(1,{'192.0.2.2':30},transport='TCP'),q(2,{'192.0.2.2':30},transport='TCP')]
    result=ag.analyze(rows)
    assert all(r['Status']=='SAME' for r in result['EvidenceCohorts'])
    assert result['ComparisonStatus']=='INCONCLUSIVE'
    assert 'UNATTRIBUTED_VARIANTS' in result['ComparisonReasons']


def test_groups_complete_cohorts_have_no_uncertainty_reasons():
    result=ag.analyze([q(1,{'192.0.2.1':30},transport='UDP'),q(2,{'192.0.2.1':60},transport='UDP')])
    assert result['ComparisonStatus']=='SAME' and result['ComparisonReasons']==[]


def test_groups_unclassified_and_unknown_reasons_preserved():
    result=ag.analyze([q(1,{},'TIMEOUT'),None])
    assert result['ComparisonStatus']=='INCONCLUSIVE'
    assert {'NO_COMPARABLE_COHORT','UNKNOWN_ANSWERS','INVALID_ROWS','UNKNOWN_TRANSPORT_OR_RESOLVER'}<=set(result['ComparisonReasons'])


def test_groups_confirmed_divergence_retains_partial_coverage_reason():
    rows=[q(1,{'192.0.2.1':30},transport='UDP'),q(2,{'192.0.2.2':30},transport='UDP'),q(3,{},'TIMEOUT',transport='UDP')]
    result=ag.analyze(rows)
    assert result['ComparisonStatus']=='DIFFERENT'
    assert {'UNKNOWN_ANSWERS','AMBIGUOUS_RESOLVERS'}<=set(result['ComparisonReasons'])



@pytest.mark.parametrize('actual',['Auto','SYSTEM','Bogus',False,0,{}])
def test_transport_unknown_actual_is_inconclusive(actual):
    a=dict(q(1,{'192.0.2.1':30},transport='UDP'),ActualTransport=actual)
    b=dict(a,Transport='DoH',ActualTransport='DoH',Records={'192.0.2.2':30})
    result=d.compare_transports([a,b])[0]
    assert result['Status']=='INCONCLUSIVE' and result['Reason']=='UNKNOWN_ACTUAL_TRANSPORT'


def test_transport_mixed_observed_legacy_is_inconclusive():
    a=dict(q(1,{'192.0.2.1':30},transport='UDP'),ActualTransport='UDP')
    b=dict(q(1,{'192.0.2.2':30},transport='DoH'))
    result=d.compare_transports([a,b])[0]
    assert result['Status']=='INCONCLUSIVE' and result['Reason']=='MIXED_TRANSPORT_EVIDENCE'


def test_transport_legacy_auto_is_inconclusive():
    a=q(1,{'192.0.2.1':30},transport='Auto');b=dict(a,Transport='DoH')
    result=d.compare_transports([a,b])[0]
    assert result['Status']=='INCONCLUSIVE' and result['Reason']=='UNKNOWN_ACTUAL_TRANSPORT'


def test_transport_observed_distinct_protocols_are_comparable():
    a=dict(q(1,{'192.0.2.1':30},transport='Auto'),ActualTransport='TCP')
    b=dict(a,Transport='DoH',ActualTransport='DoH',Records={'192.0.2.2':30})
    result=d.compare_transports([a,b])[0]
    assert result['Status']=='DIFFERENT' and result['LegacyContext'] is False


def test_transport_system_resolver_is_inconclusive():
    a=dict(q(1,{'192.0.2.1':30},transport='UDP'),DNS='SYSTEM',ActualTransport='UDP')
    b=dict(a,Transport='DoH',ActualTransport='DoH')
    result=d.compare_transports([a,b])[0]
    assert result['Status']=='INCONCLUSIVE' and result['Reason']=='UNKNOWN_RESOLVER'


def test_transport_comparison_cancel_before_iteration():
    import cancellation
    stop=threading.Event();stop.set()
    def rows():
        pytest.fail('cancelled comparison accessed input')
        yield None
    with cancellation.scope(stop),pytest.raises(cancellation.Cancelled):
        d.compare_transports(rows())
