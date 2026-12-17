import pytest
from ci_require_tests import check


def report(tmp_path,xml):
    path=tmp_path/'junit.xml'
    path.write_text(xml,encoding='utf-8')
    return path


@pytest.mark.parametrize('extra',['<unknown/>','<x:failure xmlns:x="urn:bad"/>','<properties><unknown/></properties>','<system-out><x:failure xmlns:x="urn:bad"/></system-out>'])
def test_junit_rejects_unknown_suite_markup(tmp_path,extra):
    with pytest.raises(ValueError):
        check(report(tmp_path,'<testsuite><testcase name="test_ok"/>'+extra+'</testsuite>'),[])


@pytest.mark.parametrize('extra',['<properties><property name="x"><hidden/></property></properties>','<system-out><hidden/></system-out>','<skipped><hidden/></skipped>'])
def test_junit_rejects_nested_result_markup(tmp_path,extra):
    with pytest.raises(ValueError):
        check(report(tmp_path,'<testsuite><testcase name="test_ok">'+extra+'</testcase></testsuite>'),[])


@pytest.mark.parametrize('attributes',['name=" "','name="a&#10;b"','name="a" classname="m&#10;n"'])
def test_junit_rejects_invalid_case_identity(tmp_path,attributes):
    with pytest.raises(ValueError,match='идентификатор'):
        check(report(tmp_path,'<testsuite><testcase '+attributes+'/></testsuite>'),[])


def test_junit_accepts_text_logs_and_properties(tmp_path):
    xml='<testsuites><testsuite tests="1"><properties><property name="platform" value="Linux"/></properties><testcase classname="test_module" name="test_ok"><system-out>&lt;tag&gt;</system-out><properties><property name="key" value="value"/></properties></testcase></testsuite></testsuites>'
    assert check(report(tmp_path,xml),['test_ok'])==1


def test_junit_nested_suites_still_supported(tmp_path):
    xml='<testsuites><testsuite tests="1"><testsuite tests="1"><testcase name="test_ok"/></testsuite></testsuite></testsuites>'
    assert check(report(tmp_path,xml),['test_ok'])==1
