import pytest
from ci_require_tests import check


def report(tmp_path,xml):
    path=tmp_path/'junit.xml'
    path.write_text(xml,encoding='utf-8')
    return path


def test_nested_suite_counts_with_skips(tmp_path):
    xml='<testsuites tests="3" skipped="1"><testsuite tests="2" skipped="1"><testcase name="a"/><testsuite tests="1" skipped="1"><testcase name="b"><skipped/></testcase></testsuite></testsuite><testsuite tests="1" skipped="0"><testcase name="c"/></testsuite></testsuites>'
    assert check(report(tmp_path,xml),['a','c'],details=True)['passed']==2


@pytest.mark.parametrize('outer,inner',[('tests="1"','tests="2"'),('tests="2"','tests="1"'),('skipped="0"','skipped="1"'),('skipped="1"','skipped="0"')])
def test_nested_suite_count_mismatch(tmp_path,outer,inner):
    xml=f'<testsuites {outer}><testsuite {inner}><testcase name="a"/><testcase name="b"><skipped/></testcase></testsuite></testsuites>'
    with pytest.raises(ValueError,match='счётчик'):
        check(report(tmp_path,xml),[])


def test_exact_index_keeps_same_name_in_different_modules(tmp_path):
    xml='<testsuite><testcase name="a" classname="one"/><testcase name="a" classname="two"/></testsuite>'
    path=report(tmp_path,xml)
    assert check(path,[],required_cases=(('one','a'),('two','a')))==2
    with pytest.raises(ValueError,match='Обязательный тест'):
        check(path,['a'])
