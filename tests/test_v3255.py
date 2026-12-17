import os
import sys
import subprocess
from types import SimpleNamespace
import pytest
from local_network import inventory,run_inventory


def collect(runner):
    return inventory('Linux',runner,interface_reader=lambda:[],resolver_factory=lambda:SimpleNamespace(nameservers=['192.0.2.53']))


def test_inventory_accepts_initial_bom():
    def runner(args,**kwargs):
        assert kwargs['errors']=='strict' and kwargs['encoding']=='utf-8'
        return SimpleNamespace(stdout='\ufeff[{"dst":"default","dev":"eth0"}]' if '-4' in args else '\ufeff[]')
    result=collect(runner)
    assert result['Status']=='OK' and len(result['DefaultRoutes'])==1


def test_inventory_invalid_utf8_is_partial():
    def runner(args,**kwargs):
        assert kwargs['errors']=='strict'
        if '-6' in args:raise UnicodeDecodeError('utf-8',b'\xff',0,1,'invalid')
        return SimpleNamespace(stdout='[{"dst":"default","dev":"eth0"}]')
    result=collect(runner)
    assert result['Status']=='PARTIAL' and len(result['DefaultRoutes'])==1
    assert result['SystemDNS']==['192.0.2.53'] and result['Errors']==['UnicodeDecodeError (ip)']


@pytest.mark.parametrize('raw',[None,b'[]',123])
def test_inventory_non_text_output_is_not_success(raw):
    result=collect(lambda *a,**kw:SimpleNamespace(stdout=raw))
    assert result['Status']=='PARTIAL' and result['DefaultRoutes']==[]


def test_inventory_real_invalid_utf8_rejected():
    with pytest.raises(UnicodeDecodeError):
        run_inventory([sys.executable,'-c',"import sys;sys.stdout.buffer.write(bytes([255]))"],capture_output=True,text=True,encoding='utf-8',errors='strict',timeout=5,check=True)
