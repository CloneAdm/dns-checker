import subprocess
from types import SimpleNamespace
import pytest
from local_network import inventory
from route_inventory import windows


@pytest.mark.parametrize('raw',['',' ','null','[{}]','[{"DestinationPrefix":"192.0.2.0/24"}]'])
def test_windows_invalid_inventory_is_not_empty_success(raw):
    with pytest.raises(ValueError):
        windows(raw)


def test_windows_explicit_empty_inventory():
    assert windows('[]')==[]


def test_windows_inventory_command_and_failure():
    def runner(args,**kwargs):
        script=args[-1]
        assert '-ErrorAction Stop' in script and 'SilentlyContinue' not in script
        assert 'ConvertTo-Json -InputObject $routes' in script
        raise subprocess.CalledProcessError(1,args)
    result=inventory('Windows',runner,interface_reader=lambda:[],resolver_factory=lambda:SimpleNamespace(nameservers=['192.0.2.53']))
    assert result['Status']=='PARTIAL' and result['SystemDNS']==['192.0.2.53']
    assert result['Errors']==['CalledProcessError (powershell.exe)']


def test_windows_inventory_explicit_empty_success():
    result=inventory('Windows',lambda *a,**kw:SimpleNamespace(stdout='[]'),interface_reader=lambda:[],resolver_factory=lambda:SimpleNamespace(nameservers=[]))
    assert result['Status']=='OK' and result['DefaultRoutes']==[]
