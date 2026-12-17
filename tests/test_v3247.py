import pytest
from ci_require_tests import check
from ci_skip_policy import verify


def report(tmp_path,body):
    path=tmp_path/'junit.xml'
    path.write_text('<testsuite>'+body+'</testsuite>',encoding='utf-8')
    return path


def test_exact_required_rejects_same_name_wrong_module(tmp_path):
    path=report(tmp_path,'<testcase classname="wrong" name="critical"/>')
    with pytest.raises(ValueError,match='Обязательный тест'):
        verify(path,'linux',minimum=1,required_cases=(('right','critical'),))


@pytest.mark.parametrize('classname',['right','tests.right'])
def test_exact_required_accepts_normalized_classname(tmp_path,classname):
    path=report(tmp_path,f'<testcase classname="{classname}" name="critical"/>')
    assert check(path,[],required_cases=(('right','critical'),))==1


def test_exact_required_cannot_be_skipped(tmp_path):
    path=report(tmp_path,'<testcase classname="right" name="critical"><skipped/></testcase>')
    with pytest.raises(ValueError,match='Обязательный тест'):
        check(path,[],required_cases=(('right','critical'),))


@pytest.mark.parametrize('required',[('not-a-pair',),(('','critical'),),(('right','critical'),('right','critical')),(('right',None),)])
def test_exact_required_rejects_invalid_policy(tmp_path,required):
    path=report(tmp_path,'<testcase classname="right" name="critical"/>')
    with pytest.raises(ValueError,match='идентификатор'):
        check(path,[],required_cases=required)
