import json
import pytest
from route_inventory import linux
from network_snapshot import canonical_route


@pytest.mark.parametrize('family,prefix',[(4,'0.0.0.0/0'),(6,'::/0')])
def test_linux_explicit_default_prefix(family,prefix):
    assert linux(json.dumps([{'dst':prefix,'dev':'eth0'}]),family)[0]['Family']==family


@pytest.mark.parametrize('row',[{}, {'dst':'192.0.2.0/24','dev':'eth0'}, {'dst':'::/0','dev':'eth0'}])
def test_linux_unexpected_prefix_is_not_silently_ignored(row):
    with pytest.raises(ValueError,match='prefix'):
        linux(json.dumps([row]),4)


@pytest.mark.parametrize('table',[True,-1,{},'\n','x'*129])
def test_linux_and_snapshot_share_table_validation(table):
    with pytest.raises(ValueError):
        linux(json.dumps([{'dst':'default','dev':'eth0','table':table}]),4)
    with pytest.raises(ValueError):
        canonical_route({'Family':4,'Gateway':None,'Interface':'eth0','Metric':None,'Table':table})


def test_linux_rejects_invalid_family_even_without_rows():
    with pytest.raises(ValueError,match='family'):
        linux('[]',True)


def test_linux_valid_tables_are_preserved():
    for value in ('main',254,'custom'):
        assert linux(json.dumps([{'dst':'default','dev':'eth0','table':value}]),4)[0]['Table']==value
