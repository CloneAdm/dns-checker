"""Проверки лаборатории, локального каталога и сетевых сценариев."""
import asyncio
import copy
import ipaddress
import json
import threading
from unittest.mock import patch
import pytest
from prompt_toolkit.input import create_pipe_input
import check_dns as d
import dashboard as b
import diagnostics_lab as lab
import lab_ui
import observability as obs
from test_v62 import cfg, query, WideOutput, wait_until, screen_position, mouse


def test_latency_excludes_failures_and_nonfinite():
    rows=[query('Local','192.0.2.1',ms) for ms in (1,3,5,9)]
    rows += [dict(Status='TIMEOUT',DNS_ms=3000),dict(Status='OK',DNS_ms=float('nan'))]
    s=lab.latency_summary(rows)
    assert (s['Queries'],s['Successful'],s['Samples'])==(6,5,4)
    assert s['Median_ms']==4 and s['P95_ms']==9 and s['Statuses']['TIMEOUT']==1
    assert lab.latency_summary([dict(Status='TIMEOUT',DNS_ms=3000)])['Median_ms'] is None


def test_benchmark_bounded_and_cancellable():
    stop=threading.Event(); calls=[]; c=cfg(); r=dict(Name='Local',DNS='127.0.0.1',Group='Custom')
    jobs=[(r,'A','UDP'),(r,'A','TCP')]
    def measure(c,r,k,t):calls.append(t);return {**query('Local','192.0.2.1',2),'Transport':t}
    def sample(row):
        if len(calls)==3:stop.set()
    result=lab.benchmark(c,jobs,10,measure,stop,sample)
    assert calls==['UDP','TCP','UDP'] and [r['Sample'] for r in result]==[1,1,2]
    with pytest.raises(ValueError):lab.benchmark(c,jobs,31,measure,stop)


def test_history_scope(tmp_path):
    c=cfg(); c.update(AgentName='pc',NetworkProfile='vpn',Interface='eth0')
    s=obs.Store(tmp_path/'history.sqlite3'); row=query('Local','192.0.2.1',4)
    def report(domain=None,interface='eth0',q=None):return {'Summary':{'Domain':domain or c['Domain'],'Queries':1,'Successful':1,'UniqueIPs':1,'Interface':interface},'Queries':[q or row]}
    s.put(report(),agent='pc',profile='vpn'); s.put(report(q={**row,'DNS_ms':9}),agent='pc',profile='vpn')
    s.put(report(),agent='pc',profile='direct'); s.put(report(),agent='other',profile='vpn'); s.put(report(domain='example.net'),agent='pc',profile='vpn'); s.put(report(interface='eth1'),agent='pc',profile='vpn'); s.put(report(q={**row,'Transport':'TCP'}),agent='pc',profile='vpn')
    data=lab.history_samples(s,c,row)
    assert [q['DNS_ms'] for q in data]==[4,9]
    assert '█' in '\n'.join(lab.history_lines(data))


def test_catalog_validate_and_disable():
    c=cfg(); rows=copy.deepcopy(c['Resolvers']); rows[0]['Enabled']=False
    normalized=lab.validate_catalog(rows,d,c)
    assert len(normalized)==len(rows)
    selected=d.select_resolvers({**c,'Group':'All','Server':[],'Resolvers':normalized})
    assert all(r['DNS']!='SYSTEM' for r in selected)
    with pytest.raises(ValueError):lab.validate_catalog(rows+[rows[0]],d,c)
    with pytest.raises(ValueError):lab.validate_catalog([{'Name':'Bad','DNS':'127.0.0.1','Group':'Custom','DoH':'http://localhost/'}],d,c)
    with pytest.raises(ValueError):lab.validate_catalog([{'Name':'Bad','DNS':'127.0.0.1','Group':'Custom','DoT':'bad host'}],d,c)


def test_catalog_local_save_reset(tmp_path):
    c=cfg(); ui=b.Dashboard(c,d); base=tmp_path/'config.json'; base.write_text(json.dumps(c),encoding='utf-8')
    with patch.object(ui,'run_dialog',side_effect=['toggle',0]):ui.edit('catalog_edit')
    assert ui.catalog_change=='override' and not ui.cfg['Resolvers'][0]['Enabled']
    with patch.object(d,'ROOT',tmp_path):
        ui.edit('save'); saved=json.loads((tmp_path/'config.local.json').read_text());assert not saved['Resolvers'][0]['Enabled']
        assert json.loads(base.read_text())['Resolvers']==c['Resolvers']
        with patch.object(ui,'run_dialog',side_effect=['reset',True]):ui.edit('catalog_edit')
        ui.edit('save'); saved=json.loads((tmp_path/'config.local.json').read_text());assert 'Resolvers' not in saved


def test_catalog_cancel_does_not_change():
    ui=b.Dashboard(cfg(),d); old=copy.deepcopy(ui.cfg)
    with patch.object(ui,'run_dialog',side_effect=['add','Test',None]):ui.edit('catalog_edit')
    assert ui.cfg==old and ui.catalog_change is None


def test_scenario_prepares_without_running_and_disables_delivery():
    ui=b.Dashboard(cfg(),d); ui.cfg.update(CollectorURL='https://collector.example',Telegram=True,HTTPURLs=['https://old.example'],ExpectedIPs=['192.0.2.1'])
    with patch.object(ui,'run_dialog',side_effect=['vpn-tunnel','example.net',True]),patch.object(d,'query',side_effect=AssertionError('Не запускать запрос')):ui.edit('wizard')
    assert ui.cfg['NetworkProfile']=='vpn' and ui.cfg['Domain']=='example.net' and ui.cfg['SQLite'] and not ui.cfg['NoSave']
    assert not ui.cfg['Telegram'] and not ui.cfg['CollectorURL'] and not ui.cfg['HTTPURLs'] and not ui.cfg['ExpectedIPs']
    assert not ui.running
    result=lab.apply_scenario(cfg(),'router','192.168.1.1'); assert '192.168.1.1' in result['Server'] and result['PublicIP']


@pytest.mark.parametrize('prefix_len',[32,40,48,56,64,96])
def test_nat64_prefix_formats(prefix_len):
    net=ipaddress.IPv6Network(('2001:db8:1234:5678:9abc:def0::',prefix_len),strict=False); vals=[]
    for ipv4 in ('192.0.0.170','192.0.0.171'):
        buf=bytearray(net.network_address.packed); v=ipaddress.IPv4Address(ipv4).packed; n=prefix_len//8
        if prefix_len==96:buf[12:16]=v
        else:buf[n:8]=v[:8-n]; buf[9:9+4-(8-n)]=v[8-n:]
        vals.append(str(ipaddress.IPv6Address(bytes(buf))))
    assert dict(Prefix=str(net),EmbeddedIPv4=['192.0.0.170','192.0.0.171'],BothMarkers=True) in lab.nat64_candidates(vals)


def test_nat64_no_false_positive_on_timeout():
    c=cfg(); old=copy.deepcopy(c)
    with patch.object(d,'query',return_value=dict(Status='TIMEOUT',Records={})) as measure:
        result=lab.dns64_check(c,d)
    assert result['Status']=='INCONCLUSIVE' and result['Prefixes']==[] and c==old
    passed=measure.call_args.args; assert passed[0]['Domain']=='ipv4only.arpa' and passed[0]['Dnssec'] is False and passed[1]['DNS']=='SYSTEM' and passed[2]=='AAAA'
    with patch.object(d,'query',return_value=dict(Status='OK',Records={'64:ff9b::c000:aa':30,'64:ff9b::c000:ab':30})):
        result=lab.dns64_check(c,d)
    assert result['Status']=='PREFIX_CANDIDATE' and result['Prefixes'][0]['BothMarkers']


def test_system_dns_is_config_only(capsys):
    with patch('dns.resolver.Resolver') as r:
        r.return_value.nameservers=['127.0.0.53','10.0.0.1']
        assert lab.system_dns_audit([],d)['Status']=='INCONCLUSIVE'
        data=lab.system_dns_audit(['10.0.0.1'],d); assert data['Status']=='DIFFERENT' and data['Outside']==['127.0.0.53']
        assert 'утечка не доказана' in data['Detail']
        assert d.main(['--system-dns-audit','--expected-system-dns','10.0.0.1'])==0
        assert 'SystemDNS' in capsys.readouterr().out


def test_theme_preserves_existing_default():
    ui=b.Dashboard(cfg(),d); assert ui.style is b.STYLE
    with patch.object(ui,'run_dialog',return_value='amber'):ui.edit('theme')
    assert ui.cfg['UITheme']=='amber' and ui.style is not b.STYLE


def test_benchmark_live_terminal_focus_and_stop():
    async def scenario():
        ui=b.Dashboard(cfg(),d); ui.scan_cfg={**ui.cfg,'Domain':'example.net'}; ui.cfg['Domain']='example.org'; ui.scan_servers=[dict(Name='Local',DNS='127.0.0.1',Group='Custom')]; row=query('Local','192.0.2.1',1)
        ui.report={'Queries':[row]}; ui.edit('dns_rows'); calls=[]
        import time
        def fake(c,r,k,t):
            calls.append(c['Domain']);time.sleep(.08);return {**row,'DNS_ms':2}
        with create_pipe_input() as inp, patch.object(d,'query',side_effect=fake):
            app=ui.build(inp,WideOutput()); task=asyncio.create_task(app.run_async())
            try:
                await wait_until(lambda:app.renderer.last_rendered_screen is not None)
                ui.focus_panel('work')
                with patch.object(ui,'run_dialog',side_effect=['10','one']):lab_ui.action(ui,'benchmark')
                await wait_until(lambda:ui.retry_running and len(ui.benchmark_rows)>0)
                inp.send_text('\x1b[19~'); await wait_until(lambda:not ui.retry_running)
                assert 1<=len(calls)<10 and set(calls)=={'example.net'}
                assert ui.report['Queries']==[row] and 'остановлен' in ui.status
                pos=screen_position(app,ui.journal.control);mouse(inp,pos,65)
                await wait_until(lambda:ui.focus_current()=='work')
                inp.send_text('\t');await wait_until(lambda:ui.focus_current()=='menu')
            finally:
                if not task.done():app.exit(result='quit')
                await task
    asyncio.run(scenario())


@pytest.mark.parametrize('url',['https://@localhost/dns-query','https://localhost:0/dns-query','https://localhost/dns-query#','https://localhost\\bad/dns-query'])
def test_catalog_rejects_ambiguous_doh_endpoints(url):
    c=cfg();rows=[{'Name':'Local','DNS':'127.0.0.1','Group':'Custom','DoH':url}]
    with pytest.raises(ValueError):lab.validate_catalog(rows,d,c)


@pytest.mark.parametrize('probe',[1,'false',None])
def test_catalog_probe_requires_explicit_bool(probe):
    from catalog_audit import audit
    with pytest.raises(ValueError,match='bool'):audit({},None,probe)


def test_benchmark_bounded_job_iterator():
    def jobs():
        for i in range(5):yield None
        pytest.fail('unbounded job list')
    with pytest.raises(ValueError):lab.benchmark({},jobs(),2,None,threading.Event())


def test_benchmark_discards_late_sample():
    stop=threading.Event()
    def measure(*args):stop.set();return {'Status':'OK'}
    assert lab.benchmark({},[({},'A','UDP')],2,measure,stop,lambda row:pytest.fail('late sample'))==[]


def test_latency_invalid_numbers_are_not_samples():
    values=[True,10**400,float('nan'),float('inf'),-1,3]
    result=lab.latency_summary([{'Status':'OK','DNS_ms':v} for v in values])
    assert result['Samples']==1 and result['Median_ms']==3
