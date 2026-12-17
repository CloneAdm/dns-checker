import os
import subprocess
import sys
from types import SimpleNamespace
import pytest
from local_network import inventory, run_inventory
from route_history import ROUTE_OUTPUT_LIMIT


def child(code, check=True):
    return run_inventory([sys.executable,'-c',code],capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=5,check=check)


def test_inventory_process_decodes_explicit_utf8():
    p=child("import sys;sys.stdout.buffer.write(bytes.fromhex('d09fd180'))")
    assert p.stdout=='Пр' and p.returncode==0


@pytest.mark.parametrize('stream',['stdout','stderr'])
def test_inventory_process_rejects_oversized_stream(stream):
    with pytest.raises(ValueError,match='capture budget'):
        child(f"import sys;sys.{stream}.buffer.write(b'x'*{ROUTE_OUTPUT_LIMIT+8192})")


def test_inventory_process_nonzero_exit_respects_check():
    with pytest.raises(subprocess.CalledProcessError):
        child('raise SystemExit(7)')
    assert child('raise SystemExit(7)',check=False).returncode==7


def test_inventory_preserves_valid_route_family_after_overflow(monkeypatch):
    import route_process
    def fake(args,**kwargs):
        result=subprocess.CompletedProcess(args,0,'[{"dst":"default","dev":"eth0","gateway":"192.0.2.1"}]','')
        result.output_limited='-6' in args
        assert kwargs['encoding']=='utf-8'
        return result
    monkeypatch.setattr(route_process,'run',fake)
    result=inventory('Linux',interface_reader=lambda:[],resolver_factory=lambda:SimpleNamespace(nameservers=[]))
    assert result['Status']=='PARTIAL' and len(result['DefaultRoutes'])==1
    assert result['Errors']==['ValueError (ip)']
