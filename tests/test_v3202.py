import os
import xml.etree.ElementTree as ET
from pathlib import Path
import pytest
from ci_skip_policy import verify
import test_runner as launcher


def junit(tmp_path, classname='tests.test_v4.LiteTests', name='test_busybox_list', marker='skipped'):
    root=ET.Element('testsuite',tests='1',skipped=str(int(marker=='skipped')),failures=str(int(marker=='failure')))
    case=ET.SubElement(root,'testcase',classname=classname,name=name)
    if marker:ET.SubElement(case,marker)
    p=tmp_path/'report.xml';ET.ElementTree(root).write(p,encoding='utf-8');return p


def test_strict_ci_allows_only_platform_skips(tmp_path):
    p=junit(tmp_path)
    assert verify(p,'win32',minimum=1)['passed']==0
    assert verify(p,'darwin',minimum=1)['passed']==0
    with pytest.raises(ValueError,match='Unexpected skipped'):verify(p,'linux',minimum=1)


def test_strict_ci_rejects_missing_integration(tmp_path):
    p=junit(tmp_path,'tests.test_v12_quic','test_quic_live[H3]')
    for platform in ('win32','darwin','linux'):
        with pytest.raises(ValueError,match='Unexpected skipped'):verify(p,platform,minimum=1)


def test_strict_ci_failure_and_missing_count(tmp_path):
    with pytest.raises(ValueError):verify(junit(tmp_path,marker='failure'),'linux',minimum=1)
    p=junit(tmp_path,marker=None)
    assert verify(p,'linux',minimum=1)['passed']==1
    with pytest.raises(ValueError):verify(p,'linux',minimum=2)


def source(root, names='check_dns.py\n'):
    root.mkdir();(root/'test-source-files.txt').write_text(names,encoding='utf-8')
    (root/'check_dns.py').write_text('print(1)',encoding='utf-8');(root/'uv.lock').write_text('lock',encoding='utf-8')
    (root/'config.local.json').write_text('PRIVATE',encoding='utf-8');(root/'db.sqlite3').write_text('PRIVATE',encoding='utf-8')


def test_snapshot_excludes_live_data(tmp_path):
    root=tmp_path/'source';source(root);target=tmp_path/'target';launcher.snapshot(root,target)
    assert {p.name for p in target.iterdir()}=={'check_dns.py','uv.lock'}
    assert (root/'config.local.json').read_text()=='PRIVATE'


def test_snapshot_rejects_secret_and_traversal(tmp_path):
    root=tmp_path/'source';source(root)
    for bad in ('config.local.json','../secret','.venv-test/bin/python','x.key','C:/secret'):
        (root/'test-source-files.txt').write_text(bad,encoding='utf-8')
        with pytest.raises(ValueError):launcher.snapshot(root,tmp_path/'target')


def test_test_environment_not_production(tmp_path,monkeypatch):
    monkeypatch.setenv('DNS_CHECKER_AGENT_TOKEN','secret');monkeypatch.setenv('VIRTUAL_ENV','production');monkeypatch.setenv('PYTHONPATH','production')
    env=launcher.test_env(tmp_path)
    assert 'DNS_CHECKER_AGENT_TOKEN' not in env and 'VIRTUAL_ENV' not in env and 'PYTHONPATH' not in env
    assert Path(env['UV_PROJECT_ENVIRONMENT'])==tmp_path/'.venv-test'
    assert Path(env['PLAYWRIGHT_BROWSERS_PATH'])==tmp_path/'.tools/test-browsers'


def test_clean_preserves_production_and_reports(tmp_path):
    for directory in ('.venv-test','.tools/test-browsers','.venv','data','.test-results'):
        (tmp_path/directory).mkdir(parents=True);(tmp_path/directory/'file').write_text('x')
    launcher.clean(tmp_path)
    assert not (tmp_path/'.venv-test').exists() and not (tmp_path/'.tools/test-browsers').exists()
    assert all((tmp_path/d/'file').exists() for d in ('.venv','data','.test-results'))


def test_docker_isolated_and_cleanup_on_failure(tmp_path,monkeypatch):
    root=tmp_path/'source';source(root);results=tmp_path/'results';results.mkdir();calls=[]
    def fake(args,**kwargs):
        calls.append(list(map(str,args)));return 1 if args[:2]==['docker','start'] else 0
    monkeypatch.setattr(launcher,'run',fake)
    class Result:stdout='1\n'
    monkeypatch.setattr(launcher.subprocess,'run',lambda *a,**kw:Result())
    assert launcher.docker(root,results)==1
    create=next(a for a in calls if a[:2]==['docker','create'])
    assert '--network' in create and create[create.index('--network')+1]=='none'
    assert '--privileged' not in create and '-v' not in create and '--mount' not in create
    assert calls[-1][:3]==['docker','rm','-f']


def test_playwright_linux_bootstrap_dependency():
    root=launcher.ROOT
    for name in ('Dockerfile.test','Dockerfile.runner'):
        text=(root/name).read_text(encoding='utf-8')
        install=text.split('apt-get install -y',1)[1].split('&&',1)[0]
        assert 'libatomic1' in install.split(), name
    test_image=(root/'Dockerfile.test').read_text(encoding='utf-8')
    assert test_image.index('libatomic1') < test_image.index('playwright install')
    ci=(root/'.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert any('apt-get install' in line and 'libatomic1' in line.split() for line in ci.splitlines())


def test_browser_driver_preflight_before_download():
    root=launcher.ROOT
    lines=(root/'Dockerfile.test').read_text(encoding='utf-8').splitlines()
    sync=next(i for i,x in enumerate(lines) if x.startswith('RUN uv sync '))
    driver=next(i for i,x in enumerate(lines) if x.startswith('RUN /opt/test-venv/bin/python -m playwright --version'))
    browser=next(i for i,x in enumerate(lines) if x.startswith('RUN /opt/test-venv/bin/python -m playwright install '))
    assert sync < driver < browser
    assert not lines[sync].endswith('\\')
    assert '--locked' in lines[sync] and '--with-deps chromium' in lines[browser]
    for name in ('ci.yml','private-runner.yml'):
        workflow=(root/'.github/workflows'/name).read_text(encoding='utf-8')
        assert workflow.index('python -m playwright --version') < workflow.index('python -m playwright install')


def test_test_images_match_release_version():
    import re
    root=launcher.ROOT
    version=re.search(r'^version = "([^"\n]+)"$',(root/'pyproject.toml').read_text(encoding='utf-8'),re.M).group(1)
    assert launcher.IMAGE=='dns-checker-test:'+version
    assert 'image: dns-checker-runner:'+version in (root/'compose.runner.override.yaml').read_text(encoding='utf-8')
    assert f"VERSION = '{version}'" in (root/'check_dns.py').read_text(encoding='utf-8')


def test_container_suite_disables_cache_but_keeps_release_gate(monkeypatch):
    calls=[]
    monkeypatch.setattr(launcher,'run',lambda args,**kwargs:calls.append(list(map(str,args))) or 0)
    assert launcher.container_suite()==0
    assert calls[0][calls[0].index('-p')+1]=='no:cacheprovider'
    assert any(x.startswith('--junitxml=') for x in calls[0])
    assert calls[1][1]=='ci_skip_policy.py'
    calls.clear()
    monkeypatch.setattr(launcher,'run',lambda args,**kwargs:calls.append(list(map(str,args))) or 1)
    assert launcher.container_suite()==1 and len(calls)==1

@pytest.mark.parametrize('entry',['./check_dns.py','check_dns.py.','check_dns.py ','CHECK_DNS.PY','uv.lock'])
def test_snapshot_rejects_alias_before_copy(tmp_path,entry):
    root=tmp_path/'source';source(root,'check_dns.py\n'+entry+'\n')
    target=tmp_path/'target'
    with pytest.raises(ValueError):launcher.snapshot(root,target)
    assert not target.exists()


def test_junit_rejects_normalized_duplicate(tmp_path):
    from ci_require_tests import check
    p=tmp_path/'result.xml'
    p.write_text('<testsuite><testcase classname="m" name="a"/><testcase classname="tests.m" name="a"/></testsuite>',encoding='utf-8')
    with pytest.raises(ValueError,match='идентификатор'):check(p,[])


def test_gate_passed_floor(monkeypatch,tmp_path):
    import ci_skip_policy as gate
    calls=[]
    def check(path,required,**kwargs):
        calls.append(kwargs)
        return {'passed':422}
    monkeypatch.setattr(gate,'check',check)
    gate.verify(tmp_path/'results.xml','win32',minimum=428)
    gate.verify(tmp_path/'results.xml','linux',minimum=428)
    assert [c['minimum_passed'] for c in calls]==[422,428]

def test_unexpected_skip_has_priority_over_passed_floor(tmp_path):
    from ci_require_tests import check
    p=junit(tmp_path,'m','unknown')
    with pytest.raises(ValueError,match='Unexpected skipped'):
        check(p,[],minimum=1,minimum_passed=1,allowed_skips=set())
    with pytest.raises(ValueError,match='успешных'):
        check(p,[],minimum=1,minimum_passed=1,allowed_skips={'m.unknown'})

@pytest.mark.parametrize('entry',['CON.py','x.sqlite3-wal','x.db-shm','__pycache__/module.py','.pytest_cache/data.json'])
def test_snapshot_rejects_private_and_windows_aliases(tmp_path,entry):
    root=tmp_path/'source';source(root,'check_dns.py\n'+entry+'\n')
    with pytest.raises(ValueError,match='Unsafe|Private'):
        launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()

def test_ci_requires_new_critical_regressions():
    workflow=(launcher.ROOT/'.github/workflows/ci.yml').read_text(encoding='utf-8')
    line=next(x for x in workflow.splitlines() if 'ci_require_tests.py results.xml test_unexpected_skip_has_priority_over_passed_floor' in x)
    required=["test_unexpected_skip_has_priority_over_passed_floor","test_export_failure_leaves_no_partial_report","test_public_ip_cancel_during_response","test_dns_exchange_cancel_after_response","test_watch_stops_on_cancelled_scan","test_backup_run_propagates_explicit_stop","test_sse_corrupt_database_row_is_not_success","test_availability_oversize_payload_is_unknown","test_router_import_cancel_before_file_access","test_heartbeat_explicit_stop_inside_send","test_ddr_http_send_consumes_deadline","test_webhook_does_not_read_response_body","test_telegram_rate_limit_preserves_retry"]
    assert set(required)<=set(line.split())


def test_portable_candidate_requires_successful_hosted_matrix():
    root=launcher.ROOT
    ci=(root/'.github/workflows/ci.yml').read_text(encoding='utf-8')
    gate=ci.split('  portable:',1)[1]
    assert 'needs: tests' in gate and 'success()' in gate
    assert "github.event_name != 'pull_request'" in gate
    assert "startsWith(github.ref, 'refs/heads/release/')" in gate
    portable=(root/'.github/workflows/portable.yml').read_text(encoding='utf-8')
    assert 'test "$actual" = "$expected"' in portable and '"$exe" --help' in portable
    assert 'contents: read' in portable and 'self-hosted' not in portable

def test_snapshot_bounds_manifest_before_copy(tmp_path):
    root=tmp_path/'source';source(root,'x'*262145)
    with pytest.raises(ValueError,match='manifest too large'):launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()


def test_snapshot_rejects_parent_case_collision(tmp_path):
    root=tmp_path/'source';source(root,'docs/a.txt\nDOCS/b.txt\n')
    (root/'docs').mkdir();(root/'docs/a.txt').write_text('a',encoding='utf-8')
    with pytest.raises(ValueError,match='collision'):launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()


@pytest.mark.parametrize('kind',['file','total'])
def test_snapshot_size_budget(tmp_path,monkeypatch,kind):
    root=tmp_path/'source';source(root)
    monkeypatch.setattr(launcher,'MAX_SOURCE_FILE',3 if kind=='file' else 100)
    monkeypatch.setattr(launcher,'MAX_SOURCE_TOTAL',100 if kind=='file' else 9)
    with pytest.raises(ValueError,match='size budget'):
        launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()


def test_snapshot_nonempty_target_preserved(tmp_path):
    root=tmp_path/'source';source(root)
    target=tmp_path/'target';target.mkdir();(target/'keep').write_text('keep')
    with pytest.raises(ValueError,match='empty directory'):
        launcher.snapshot(root,target)
    assert list(target.iterdir())==[target/'keep']


def test_snapshot_empty_target_publication(tmp_path):
    root=tmp_path/'source';source(root)
    target=tmp_path/'target';target.mkdir()
    launcher.snapshot(root,target)
    assert (target/'check_dns.py').read_text()=='print(1)'
    assert sorted(p.name for p in target.iterdir())==['check_dns.py','uv.lock']


def test_snapshot_failure_leaves_target_empty(tmp_path,monkeypatch):
    root=tmp_path/'source';source(root)
    target=tmp_path/'target';target.mkdir()
    original=launcher.copy_source
    def fail(src,dst,signature):
        if src.name=='uv.lock':raise OSError('copy failed')
        original(src,dst,signature)
    monkeypatch.setattr(launcher,'copy_source',fail)
    with pytest.raises(OSError,match='copy failed'):launcher.snapshot(root,target)
    assert not list(target.iterdir())
    assert not list(tmp_path.glob('.snapshot-*'))


def test_snapshot_rejects_changed_source(tmp_path,monkeypatch):
    root=tmp_path/'source';source(root)
    original=launcher.copy_source
    def mutate(src,dst,signature):
        src.write_text('changed source content')
        original(src,dst,signature)
    monkeypatch.setattr(launcher,'copy_source',mutate)
    with pytest.raises(ValueError,match='Source changed'):
        launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()


def test_snapshot_accepts_empty_source(tmp_path):
    root=tmp_path/'source';source(root)
    (root/'check_dns.py').write_bytes(b'')
    launcher.snapshot(root,tmp_path/'target')
    assert (tmp_path/'target/check_dns.py').read_bytes()==b''


def test_snapshot_refuses_multiple_links(tmp_path):
    from types import SimpleNamespace
    import stat
    with pytest.raises(ValueError,match='single-link'):
        launcher.source_signature(SimpleNamespace(st_mode=stat.S_IFREG,st_nlink=2))


def test_snapshot_cancel_before_manifest(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):launcher.snapshot(tmp_path/'missing',tmp_path/'target')


def test_snapshot_cancel_after_first_copy_preserves_target(tmp_path,monkeypatch):
    import threading
    from cancellation import scope,Cancelled
    root=tmp_path/'source';source(root)
    target=tmp_path/'target';target.mkdir()
    stop=threading.Event();original=launcher.copy_source
    def copy(src,dst,signature):
        original(src,dst,signature);stop.set()
    monkeypatch.setattr(launcher,'copy_source',copy)
    with scope(stop),pytest.raises(Cancelled):launcher.snapshot(root,target)
    assert not list(target.iterdir()) and not list(tmp_path.glob('.snapshot-*'))


def test_snapshot_detects_earlier_file_changed_during_later_copy(tmp_path,monkeypatch):
    root=tmp_path/'source';source(root)
    original=launcher.copy_source
    def copy(src,dst,signature):
        original(src,dst,signature)
        if src.name=='uv.lock':(root/'check_dns.py').write_text('edited after first copy')
    monkeypatch.setattr(launcher,'copy_source',copy)
    with pytest.raises(ValueError,match='changed after copy'):launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()


def test_snapshot_detects_manifest_edit_during_copy(tmp_path,monkeypatch):
    root=tmp_path/'source';source(root)
    original=launcher.copy_source
    def copy(src,dst,signature):
        original(src,dst,signature)
        if src.name=='uv.lock':(root/'test-source-files.txt').write_text('edited')
    monkeypatch.setattr(launcher,'copy_source',copy)
    with pytest.raises(ValueError,match='manifest changed'):launcher.snapshot(root,tmp_path/'target')
    assert not (tmp_path/'target').exists()


def test_snapshot_direct_copy_cancellation_before_open(tmp_path):
    import threading
    from cancellation import scope,Cancelled
    stop=threading.Event();stop.set()
    with scope(stop),pytest.raises(Cancelled):launcher.copy_source(tmp_path/'missing',tmp_path/'target',None)
    assert not (tmp_path/'target').exists()


def test_snapshot_manifest_directory_is_refused(tmp_path):
    root=tmp_path/'source';root.mkdir();(root/'test-source-files.txt').mkdir()
    with pytest.raises(ValueError,match='regular single-link'):launcher.snapshot(root,tmp_path/'target')


def test_snapshot_windows_ctime_api_disagreement():
    from types import SimpleNamespace
    import stat
    fields=dict(st_mode=stat.S_IFREG,st_nlink=1,st_dev=1,st_ino=2,st_size=3,st_mtime_ns=4)
    a=SimpleNamespace(**fields,st_ctime_ns=5)
    b=SimpleNamespace(**fields,st_ctime_ns=6)
    assert launcher.source_signature(a,windows=True)==launcher.source_signature(b,windows=True)
    assert launcher.source_signature(a,windows=False)!=launcher.source_signature(b,windows=False)


def test_snapshot_windows_still_detects_mtime_and_identity_changes():
    from types import SimpleNamespace
    import stat
    fields=dict(st_mode=stat.S_IFREG,st_nlink=1,st_dev=1,st_ino=2,st_size=3,st_mtime_ns=4,st_ctime_ns=5)
    baseline=launcher.source_signature(SimpleNamespace(**fields),windows=True)
    for field in ('st_dev','st_ino','st_size','st_mtime_ns'):
        changed=dict(fields);changed[field]+=1
        assert baseline!=launcher.source_signature(SimpleNamespace(**changed),windows=True)
