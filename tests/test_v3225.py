import xml.etree.ElementTree as ET
import pytest
from junit_identity import case_identity, skipped_identities, unexpected_skips


@pytest.mark.parametrize('classname,name', [
    ('test_v4', 'LiteTests.test_busybox_list'),
    ('tests.test_v4', 'LiteTests.test_busybox_list'),
    ('test_v4.LiteTests.test_busybox_list', ''),
])
def test_junit_skip_alias_rejected(classname, name):
    case = ET.Element('testcase', classname=classname, name=name)
    ET.SubElement(case, 'skipped')
    skipped = skipped_identities([case])
    assert unexpected_skips(skipped, {'test_v4.LiteTests.test_busybox_list'}) == skipped


@pytest.mark.parametrize('classname', ['tests.test_v4.LiteTests', 'test_v4.LiteTests'])
def test_junit_skip_exact_identity(classname):
    case = ET.Element('testcase', classname=classname, name='test_busybox_list')
    ET.SubElement(case, 'skipped')
    assert case_identity(case) == ('test_v4.LiteTests', 'test_busybox_list')
    assert not unexpected_skips(skipped_identities([case]), {'test_v4.LiteTests.test_busybox_list'})


@pytest.mark.parametrize('entry', ['', 'test', '.test', 'test.'])
def test_junit_skip_invalid_policy(entry):
    with pytest.raises(ValueError, match='Invalid allowed skip identity'):
        unexpected_skips(set(), {entry})
