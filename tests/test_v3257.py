import xml.etree.ElementTree as ET
import pytest
import ci_require_tests as gate


def report(tmp_path,xml):
    path=tmp_path/'junit.xml'
    path.write_text(xml,encoding='utf-8')
    return path


def test_junit_parse_limits_node_count(tmp_path,monkeypatch):
    monkeypatch.setattr(gate,'MAX_XML_NODES',3)
    path=report(tmp_path,'<testsuite><properties><property name="x"/></properties><testcase name="ok"/></testsuite>')
    with pytest.raises(ValueError,match='элементов'):
        gate.check(path,[])


def test_junit_parse_limits_case_count(tmp_path,monkeypatch):
    monkeypatch.setattr(gate,'MAX_XML_CASES',1)
    path=report(tmp_path,'<testsuite><testcase name="a"/><testcase name="b"/></testsuite>')
    with pytest.raises(ValueError,match='много тестов'):
        gate.check(path,[])


def test_junit_parse_limits_depth(tmp_path,monkeypatch):
    monkeypatch.setattr(gate,'MAX_XML_DEPTH',2)
    path=report(tmp_path,'<testsuites><testsuite><testcase name="ok"/></testsuite></testsuites>')
    with pytest.raises(ValueError,match='глубокая структура'):
        gate.check(path,[])


def test_junit_parse_streaming_preserves_text_and_counts(tmp_path,monkeypatch):
    monkeypatch.setattr(gate,'XML_CHUNK',7)
    xml='<testsuites tests="1"><testsuite tests="1"><testcase name="ok" classname="module"><system-out>Привет &amp; мир</system-out></testcase></testsuite></testsuites>'
    assert gate.check(report(tmp_path,xml),[],required_cases=(('module','ok'),))==1
    root=gate.parse_xml(xml)
    assert root.find('.//system-out').text=='Привет & мир'


@pytest.mark.parametrize('xml',['<testsuite><testcase name="ok"/>','<testsuite/><testsuite/>'])
def test_junit_parse_rejects_incomplete_or_multiple_roots(tmp_path,xml):
    with pytest.raises(ET.ParseError):
        gate.check(report(tmp_path,xml),[])
