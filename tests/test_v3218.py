"""Windows autocrlf must not corrupt executable jq programs in source archives."""
import io
import os
from pathlib import Path
import subprocess
from zipfile import ZipFile


def test_git_archive_preserves_router_jq_lf_with_windows_autocrlf(tmp_path):
    source = Path(__file__).resolve().parents[1]
    root = tmp_path / 'source'
    root.mkdir()
    env = {key:value for key,value in os.environ.items()
           if key not in {'GIT_DIR','GIT_WORK_TREE','GIT_INDEX_FILE','GIT_CONFIG_COUNT'}}
    def git(*args):
        result = subprocess.run(['git','-C',str(root),*args], env=env,
                                capture_output=True, check=True, timeout=30)
        return result.stdout

    git('init','--quiet','--template=')
    git('config','core.autocrlf','true')
    for name in ('.gitattributes','router-report.jq'):
        (root/name).write_bytes((source/name).read_bytes())
    git('add','.gitattributes','router-report.jq')
    git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
        '-c','commit.gpgsign=false','commit','--quiet','-m','Fixture')

    # The blob itself is canonical LF, but Git archive also applies checkout
    # attributes. Test actual output bytes rather than a text-normalizing reader.
    blob = git('cat-file','blob','HEAD:router-report.jq')
    assert b'\r\n' not in blob and b'\n' in blob
    with ZipFile(io.BytesIO(git('archive','--format=zip','HEAD'))) as archive:
        exported = archive.read('router-report.jq')
    assert exported == blob
    assert b'\r\n' not in exported
