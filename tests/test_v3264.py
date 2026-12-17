import zipfile
import pytest
from snapshot_policy import relative_parts,MAX_PATH_COMPONENTS,MAX_PATH_BYTES
from release_verify import verify


@pytest.mark.parametrize('path',['a/'*MAX_PATH_COMPONENTS+'x','/'.join(['я'*125]*17),'x'* (MAX_PATH_BYTES+1)])
def test_source_path_rejects_total_budget(path):
    with pytest.raises(ValueError,match='budget'):
        relative_parts(path)


def make_zip(tmp_path,name):
    path=tmp_path/'release.zip'
    with zipfile.ZipFile(path,'w') as z:
        for item,value in [('check_dns.py',"VERSION = '32.0.64'"),('pyproject.toml','version = "32.0.64"'),('README.md','x'),('config.json','{}'),(name,'x')]:
            z.writestr('dns-checker/'+item,value)
    return path


@pytest.mark.parametrize('path',['a/'*MAX_PATH_COMPONENTS+'x','/'.join(['я'*125]*17)])
def test_public_zip_rejects_total_path_budget(tmp_path,path):
    with pytest.raises(ValueError,match='бюджет пути ZIP'):
        verify(make_zip(tmp_path,path))


def test_public_zip_normal_nested_path(tmp_path):
    assert verify(make_zip(tmp_path,'docs/ru/example.md'))['Version']=='32.0.64'
    assert relative_parts('docs/ru/example.md')==['docs','ru','example.md']
