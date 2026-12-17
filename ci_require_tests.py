"""CI: обязательные интеграционные проверки не могут быть пропущены."""
import argparse
import xml.etree.ElementTree as ET
from pathlib import Path
from junit_identity import case_identity, skipped_identities, unexpected_skips, display


def check(path,required,*,minimum=1,no_skips=False,minimum_passed=0,allowed_skips=None,details=False,required_cases=()):
    if type(minimum_passed) is not int or minimum_passed<0:raise ValueError('Минимум успешных тестов должен быть неотрицательным')
    if type(minimum) is not int or minimum<1:raise ValueError('Минимум тестов должен быть положительным')
    with Path(path).open('rb') as handle:raw=handle.read(16_000_001)
    if len(raw)>16_000_000:raise ValueError('JUnit слишком большой')
    text=raw.decode('utf-8-sig')
    if '<!' in text:raise ValueError('DTD и объявления JUnit запрещены')
    root=ET.fromstring(text);cases=list(root.iter('testcase'))
    if not cases or root.tag not in ('testsuites','testsuite'):raise ValueError('Нет тестов в JUnit')
    parents={child:parent for parent in root.iter() for child in parent}
    # Bound nesting before any repeated traversal of suite descendants.
    pending=[(root,1)]
    while pending:
        node,depth=pending.pop()
        if depth>32:raise ValueError('Слишком глубокая структура JUnit')
        pending.extend((child,depth+1) for child in node)
    # Reject unknown or namespaced suite children and nested markup in text-only fields.
    suite_children={'testsuites','testsuite','testcase','properties','system-out','system-err','skipped','failure','error'}
    for node in root.iter():
        if node.tag in ('testsuite','testsuites') and any(child.tag not in suite_children for child in node):
            raise ValueError('Неизвестный элемент suite JUnit')
        if node.tag=='properties' and any(child.tag!='property' for child in node):
            raise ValueError('Некорректные свойства JUnit')
        if node.tag in ('property','system-out','system-err','skipped','failure','error') and len(node):
            raise ValueError('Некорректная структура JUnit: вложенная разметка результата запрещена')
    identities=set()
    for case in cases:
        identity=case_identity(case)
        if not identity[1].strip() or not identity[1].isprintable() or (identity[0] and not identity[0].isprintable()) or identity in identities:raise ValueError('Неоднозначный идентификатор теста JUnit')
        identities.add(identity)
        if any(child.tag not in ('properties','system-out','system-err','skipped','failure','error') for child in case):raise ValueError('Неизвестный элемент результата JUnit')
        if sum(child.tag in ('skipped','failure','error') for child in case)>1:raise ValueError('Неоднозначный результат JUnit')
        if parents.get(case) is None or parents[case].tag!='testsuite':raise ValueError('Некорректная структура JUnit')
        node=parents[case]
        while node is not root:
            node=parents[node]
            if node.tag not in ('testsuites','testsuite'):raise ValueError('Некорректная структура JUnit')
    for marker in root.iter():
        if marker.tag in ('failure','error','skipped') and (parents.get(marker) is None or parents[marker].tag not in ('testcase','testsuite','testsuites')):raise ValueError('Некорректная структура JUnit: маркер результата')
    for suite in root.iter():
        if suite.tag in ('testsuites','testsuite'):
            if any(int(suite.get(k,'0'))!=0 for k in ('errors','failures')):raise ValueError('JUnit содержит ошибки suite')
            if any(suite.find(k) is not None for k in ('error','failure','skipped')):raise ValueError('JUnit содержит ошибки или пропуски suite')
            actual=list(suite.iter('testcase'))
            if 'tests' in suite.attrib and int(suite.get('tests'))!=len(actual):raise ValueError('JUnit: счётчик тестов не совпадает')
            if 'skipped' in suite.attrib and int(suite.get('skipped'))!=sum(c.find('skipped') is not None for c in actual):raise ValueError('JUnit: счётчик пропусков не совпадает')
    if any(c.find(tag) is not None for c in cases for tag in ('failure','error')):raise ValueError('JUnit содержит ошибки тестов')
    if len(cases)<minimum:raise ValueError('Недостаточно тестов в JUnit')
    if no_skips and any(c.find('skipped') is not None for c in cases):raise ValueError('JUnit содержит пропущенные тесты')
    if len(required)!=len(set(required)):raise ValueError('Повторяющееся обязательное имя теста')
    for name in required:
        found=[c for c in cases if c.get('name')==name]
        if len(found)!=1 or any(found[0].find(tag) is not None for tag in ('skipped','failure','error')):raise ValueError('Обязательный тест не прошёл: '+name)
    # Match critical regressions by both module/class and case name.
    exact=set()
    for identity in required_cases:
        if not isinstance(identity,tuple) or len(identity)!=2 or any(not isinstance(v,str) or not v.strip() or not v.isprintable() for v in identity) or identity in exact:
            raise ValueError('Некорректный обязательный идентификатор JUnit')
        exact.add(identity)
    for identity in exact:
        found=[c for c in cases if case_identity(c)==identity]
        if len(found)!=1 or any(found[0].find(tag) is not None for tag in ('skipped','failure','error')):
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
