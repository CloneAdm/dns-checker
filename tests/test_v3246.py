import sys
import pytest
import ci_skip_policy as policy


def report(tmp_path,body):
    path=tmp_path/'junit.xml'
    path.write_text('<testsuite>'+body+'</testsuite>',encoding='utf-8')
    return path


def test_release_required_cannot_be_replaced_by_other_case(tmp_path):
    path=report(tmp_path,'<testcase name="unrelated"/>')
    with pytest.raises(ValueError,match='Обязательный тест'):
        policy.verify(path,'linux',minimum=1,required=('critical',))


def test_release_required_skip_even_if_allowed(tmp_path):
    path=report(tmp_path,'<testcase classname="test_v4.LiteTests" name="test_busybox_list"><skipped/></testcase>')
    with pytest.raises(ValueError,match='Обязательный тест'):
        policy.verify(path,'win32',minimum=1,required=('test_busybox_list',))


def test_release_required_duplicate_name_is_ambiguous(tmp_path):
    path=report(tmp_path,'<testcase classname="one" name="critical"/><testcase classname="two" name="critical"/>')
    with pytest.raises(ValueError,match='Обязательный тест'):
        policy.verify(path,'linux',minimum=2,required=('critical',))


def test_release_required_present_and_passed(tmp_path):
    path=report(tmp_path,'<testcase name="critical"/>')
    assert policy.verify(path,'linux',minimum=1,required=('critical',))['passed']==1


def test_release_gate_cli_enforces_regression_names(monkeypatch,tmp_path):
    captured=[]
    def verify(path,**kwargs):
        captured.append((kwargs['required'],kwargs['required_cases']))
        return {'passed':726}
    monkeypatch.setattr(policy,'verify',verify)
    monkeypatch.setattr(sys,'argv',['ci_skip_policy.py',str(tmp_path/'junit.xml')])
    policy.main()
    assert captured==[(policy.RELEASE_REQUIRED,policy.RELEASE_REQUIRED_IDENTITIES)]
    assert len(set(policy.RELEASE_REQUIRED))==20
