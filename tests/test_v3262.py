import json
import pytest
from route_view import page


def report(**kw):
    return {'Network':{'Routes':[{'IP':'192.0.2.1','Tool':'traceroute','Output':'1 192.0.2.2 2 ms',**kw}]}}


@pytest.mark.parametrize('status,label',[('OK','Команда завершилась успешно'),('PARTIAL','Частичные наблюдения'),('ERROR','Ошибка диагностики'),('UNAVAILABLE','Инструмент недоступен'),('UNSUPPORTED','Режим не поддерживается'),(None,'Неизвестный статус'),({},'Неизвестный статус'),('<script>','Неизвестный статус')])
def test_route_page_shows_status_without_untrusted_markup(status,label):
    html=page(report(Status=status))
    assert label in html and '<script>' not in html


def test_route_page_labels_legacy_status_unknown():
    assert 'Статус не записан' in page(report())


def test_route_page_displays_mtr_observations_without_inference():
    raw=json.dumps({'report':{'hubs':[{'count':1,'host':'???','Loss%':100},{'count':2,'host':'192.0.2.2','Loss%':0,'Avg':2}]}})
    html=page(report(Tool='mtr',StructuredOutput=raw,Status='PARTIAL'))
    assert 'MTR: без ответа 100%' in html
    assert 'MTR: без ответа 0%' in html
    assert 'Неответивший узел не доказывает потерю пакетов' in html


def test_route_page_does_not_invent_loss_for_traceroute():
    assert 'MTR: без ответа' not in page(report(Status='OK'))
