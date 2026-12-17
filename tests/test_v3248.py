import pytest
from ci_require_tests import check

@pytest.mark.parametrize('body', [
    '<system-out><testcase name="other"/></system-out>',
    '<testcase name="ok"><system-out><failure/></system-out></testcase>',
    '<testcase name="ok"><system-err><error/></system-err></testcase>',
    '<testcase name="ok"><properties><property name="p"><skipped/></property></properties></testcase>',
])
def test_junit_nested_markup_preserves_structure_diagnostic(tmp_path, body):
    path=tmp_path/'junit.xml'
    path.write_text('<testsuite><testcase name="base"/>'+body+'</testsuite>',encoding='utf-8')
    with pytest.raises(ValueError,match='структура'):
        check(path, [])
