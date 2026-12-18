"""CI: обязательные интеграционные проверки не могут быть пропущены."""
import argparse
import re
from collections import defaultdict
import xml.etree.ElementTree as ET
from pathlib import Path
from junit_identity import case_identity, skipped_identities, unexpected_skips, display


MAX_XML_NODES=100_000
MAX_XML_CASES=20_000
MAX_XML_DEPTH=32
XML_CHUNK=16384


def parse_xml(text):
    """Bound the structural allocation while parsing, not after building the tree."""
    parser=ET.XMLPullParser(events=('start','end'))
    root=None
    depth=nodes=cases=0
    for offset in range(0,len(text),XML_CHUNK):
        parser.feed(text[offset:offset+XML_CHUNK])
        for event,node in parser.read_events():
            if event=='end':
                depth-=1
                continue
            if root is None:root=node
            depth+=1
            nodes+=1
            if depth>MAX_XML_DEPTH:raise ValueError('Слишком глубокая структура JUnit')
            if nodes>MAX_XML_NODES:raise ValueError('Слишком много элементов JUnit')
            if node.tag=='testcase':
                cases+=1
                if cases>MAX_XML_CASES:raise ValueError('Слишком много тестов JUnit')
    parser.close()
    if root is None:raise ValueError('Нет тестов в JUnit')
    return root


def suite_count(suite,key,default=0):
    raw=suite.get(key)
    if raw is None:return default
    if not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})',raw) or int(raw)>MAX_XML_CASES:
        raise ValueError('JUnit: некорректный счётчик '+key)
    return int(raw)


def check(path,required,*,minimum=1,no_skips=False,minimum_passed=0,allowed_skips=None,details=False,required_cases=()):
    if type(minimum_passed) is not int or minimum_passed<0:raise ValueError('Минимум успешных тестов должен быть неотрицательным')
    if type(minimum) is not int or minimum<1:raise ValueError('Минимум тестов должен быть положительным')
    with Path(path).open('rb') as handle:raw=handle.read(16_000_001)
    if len(raw)>16_000_000:raise ValueError('JUnit слишком большой')
    text=raw.decode('utf-8-sig')
    if '<!' in text:raise ValueError('DTD и объявления JUnit запрещены')
    root=parse_xml(text);cases=list(root.iter('testcase'))
    if not cases or root.tag not in ('testsuites','testsuite'):raise ValueError('Нет тестов в JUnit')
    parents={child:parent for parent in root.iter() for child in parent}
    # Reject unknown or namespaced suite children and nested markup in text-only fields.
    suite_children={'testsuites','testsuite','testcase','properties','system-out','system-err','skipped','failure','error'}
    for node in root.iter():
        if node.tag in ('testsuite','testsuites') and any(child.tag not in suite_children for child in node):
            raise ValueError('Неизвестный элемент suite JUnit')
        if node.tag=='properties' and any(child.tag!='property' for child in node):
            raise ValueError('Некорректные свойства JUnit')
        if node.tag in ('property','system-out','system-err','skipped','failure','error') and len(node):
            raise ValueError('Некорректная структура JUnit: вложенная разметка результата запрещена')
    identities={}
    by_name=defaultdict(list)
    suite_counts=defaultdict(lambda: [0,0])
    for case in cases:
        identity=case_identity(case)
        if not identity[1].strip() or not identity[1].isprintable() or (identity[0] and not identity[0].isprintable()) or identity in identities:raise ValueError('Неоднозначный идентификатор теста JUnit')
        identities[identity]=case
        by_name[identity[1]].append(case)
        if any(child.tag not in ('properties','system-out','system-err','skipped','failure','error') for child in case):raise ValueError('Неизвестный элемент результата JUnit')
        if sum(child.tag in ('skipped','failure','error') for child in case)>1:raise ValueError('Неоднозначный результат JUnit')
        if parents.get(case) is None or parents[case].tag!='testsuite':raise ValueError('Некорректная структура JUnit')
        node=parents[case]
        skipped_case=int(case.find('skipped') is not None)
        while True:
            if node.tag not in ('testsuites','testsuite'):raise ValueError('Некорректная структура JUnit')
            suite_counts[node][0]+=1
            suite_counts[node][1]+=skipped_case
            if node is root:break
            node=parents[node]
    for marker in root.iter():
        if marker.tag in ('failure','error','skipped') and (parents.get(marker) is None or parents[marker].tag not in ('testcase','testsuite','testsuites')):raise ValueError('Некорректная структура JUnit: маркер результата')
    for suite in root.iter():
        if suite.tag in ('testsuites','testsuite'):
            if any(suite_count(suite,k)!=0 for k in ('errors','failures')):raise ValueError('JUnit содержит ошибки suite')
            if any(suite.find(k) is not None for k in ('error','failure','skipped')):raise ValueError('JUnit содержит ошибки или пропуски suite')
            actual,skipped_count=suite_counts[suite]
            if 'tests' in suite.attrib and suite_count(suite,'tests')!=actual:raise ValueError('JUnit: счётчик тестов не совпадает')
            if 'skipped' in suite.attrib and suite_count(suite,'skipped')!=skipped_count:raise ValueError('JUnit: счётчик пропусков не совпадает')
    if any(c.find(tag) is not None for c in cases for tag in ('failure','error')):raise ValueError('JUnit содержит ошибки тестов')
    if len(cases)<minimum:raise ValueError('Недостаточно тестов в JUnit')
    if no_skips and any(c.find('skipped') is not None for c in cases):raise ValueError('JUnit содержит пропущенные тесты')
    if len(required)!=len(set(required)):raise ValueError('Повторяющееся обязательное имя теста')
    for name in required:
        found=by_name.get(name,[])
        if len(found)!=1 or any(found[0].find(tag) is not None for tag in ('skipped','failure','error')):raise ValueError('Обязательный тест не прошёл: '+name)
    # Match critical regressions by both module/class and case name.
    exact=set()
    for identity in required_cases:
        if not isinstance(identity,tuple) or len(identity)!=2 or any(not isinstance(v,str) or not v.strip() or not v.isprintable() for v in identity) or identity in exact:
            raise ValueError('Некорректный обязательный идентификатор JUnit')
        exact.add(identity)
    for identity in sorted(exact):
        found=identities.get(identity)
        if found is None or any(found.find(tag) is not None for tag in ('skipped','failure','error')):
            raise ValueError('Обязательный тест не прошёл: '+display(identity))
    skipped=skipped_identities(cases)
    if allowed_skips is not None:
        unexpected=unexpected_skips(skipped,allowed_skips)
        if unexpected:raise ValueError('Unexpected skipped tests: '+', '.join(sorted(map(display,unexpected))))
    if sum(c.find('skipped') is None for c in cases)<minimum_passed:raise ValueError('Недостаточно успешных тестов в JUnit')
    if details:return {'total':len(cases),'passed':sum(c.find('skipped') is None for c in cases),'allowed_skips':sorted(map(display,skipped))}
    return len(cases)


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);p.add_argument('required',nargs='*');p.add_argument('--minimum',type=int,default=1);p.add_argument('--no-skips',action='store_true');p.add_argument('--minimum-passed',type=int,default=0);a=p.parse_args()
    try:print('JUnit verified:',check(a.xml,a.required,minimum=a.minimum,no_skips=a.no_skips,minimum_passed=a.minimum_passed))
    except (OSError,ValueError,ET.ParseError) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
