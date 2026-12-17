import pytest
from route_view import graph, page


@pytest.mark.parametrize('report',[None,[],{'Network':None},{'Network':[]},{'Network':{'Routes':None}}])
def test_route_page_handles_malformed_report(report):
    assert graph(report)==[]
    assert 'Нет сохранённых трассировок' in page(report)


def test_route_page_displays_missing_observations_and_escapes_text():
    report={'Network':{'Routes':[{'IP':'<script>','Tool':'traceroute','Output':''}]}}
    result=page(report)
    assert 'Нет разбираемых наблюдений переходов' in result
    assert '&lt;script&gt;' in result and '<script>' not in result


def test_route_page_bounds_labels_and_route_count():
    row={'IP':'192.0.2.1','Tool':'tracert','Output':'1 * * *'}
    assert len(graph({'Network':{'Routes':[row]*17}}))==16
    assert graph({'Network':{'Routes':[{**row,'IP':'x'*129},{**row,'Tool':'x'*65}]}})==[]


def test_route_page_parses_report_once(monkeypatch):
    import route_view
    seen=[]
    original=route_view.graph
    def counted(report):
        seen.append(report)
        return original(report)
    monkeypatch.setattr(route_view,'graph',counted)
    page({})
    assert len(seen)==1
