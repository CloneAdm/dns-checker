import json
import pytest
import strict_json as j


def test_json_depth_rejected_before_parser(monkeypatch):
    monkeypatch.setattr(j.json,'loads',lambda *a,**kw:pytest.fail('parser must not run'))
    with pytest.raises(ValueError,match='сложный JSON'):
        j.loads('['*26+']'*26)


def test_json_depth_boundary_and_quoted_brackets():
    assert j.loads('['*25+']'*25)==json.loads('['*25+']'*25)
    value={'quoted':'\\"'+ '['*100+'}'*100}
    assert j.loads(json.dumps(value))==value
    with pytest.raises(ValueError,match='сложный JSON'):
        j.loads('['*25+'0'+']'*25)


@pytest.mark.parametrize('encoding',['utf-8-sig','utf-16','utf-32'])
def test_json_byte_encoding_compatibility(encoding):
    assert j.loads('{"value":"тест"}'.encode(encoding))=={'value':'тест'}


def test_json_wide_node_budget():
    assert len(j.loads('['+','.join(['0']*249999)+']'))==249999
    with pytest.raises(ValueError,match='сложный JSON'):
        j.loads('['+','.join(['0']*250000)+']')


@pytest.mark.parametrize('limit',[-2,0,True,1.5])
def test_json_file_rejects_invalid_limit_before_open(tmp_path,limit):
    with pytest.raises(ValueError,match='лимит'):
        j.read_file(tmp_path/'missing',limit)
