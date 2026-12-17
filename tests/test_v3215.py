import pytest
from ci_require_tests import check


def test_unexpected_skip_diagnostic_before_pass_floor(tmp_path):
    p = tmp_path/'junit.xml'
    p.write_text('<testsuite tests="1" skipped="1"><testcase classname="tests.test_example" name="test_live"><skipped/></testcase></testsuite>', encoding='utf-8')
    with pytest.raises(ValueError, match=r'Unexpected skipped tests: test_example.test_live'):
        check(p, [], minimum=1, minimum_passed=1, allowed_skips=set())
    with pytest.raises(ValueError, match='Недостаточно успешных'):
        check(p, [], minimum=1, minimum_passed=1, allowed_skips={'test_example.test_live'})
    assert check(p, [], minimum=1, allowed_skips={'test_example.test_live'}, details=True)['passed'] == 0


def test_required_skip_remains_rejected(tmp_path):
    p = tmp_path/'junit.xml'
    p.write_text('<testsuite tests="2" skipped="1"><testcase classname="tests.test_example" name="test_live"><skipped/></testcase><testcase name="other"/></testsuite>', encoding='utf-8')
    with pytest.raises(ValueError, match='Обязательный тест не прошёл'):
        check(p, ['test_live'], minimum=2, minimum_passed=1, allowed_skips={'test_example.test_live'})
    assert check(p, ['other'], minimum=2, minimum_passed=1, allowed_skips={'test_example.test_live'}) == 2
