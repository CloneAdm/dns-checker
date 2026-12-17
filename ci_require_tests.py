"""CI: обязательные интеграционные проверки не могут быть пропущены."""
import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def check(path,required,*,minimum=1,no_skips=False,minimum_passed=0,allowed_skips=None,details=False):
    if type(minimum_passed) is not int or minimum_passed<0:raise ValueError('Минимум успешных тестов должен быть неотрицательным')
    if type(minimum) is not int or minimum<1:raise ValueError('Минимум тестов должен быть положительным')
    from cancellation import checkpoint
    from release_verify import read_bounded_file
    checkpoint()
    if type(no_skips) is not bool or type(details) is not bool:raise ValueError('Флаги JUnit требуют bool')
    def names(values):
        from itertools import islice
        if isinstance(values,(str,bytes)):raise ValueError('Список имён JUnit')
        try:sample=list(islice(values,10001))
        except TypeError as exc:raise ValueError('Список имён JUnit') from exc
        if len(sample)>10000 or any(not isinstance(v,str) or not 1<=len(v)<=4096 or not v.isprintable() or v.strip()!=v for v in sample):raise ValueError('Некорректный список имён JUnit')
        if len(sample)!=len(set(sample)):raise ValueError('Повторяющееся обязательное имя теста')
        return sample
    required=names(required)
    if allowed_skips is not None:allowed_skips=names(allowed_skips)
    checkpoint()
    raw=read_bounded_file(path,16_000_000,'JUnit слишком большой')
    if len(raw)>16_000_000:raise ValueError('JUnit слишком большой')
    text=raw.decode('utf-8-sig')
    if '<!' in text:raise ValueError('DTD и объявления JUnit запрещены')
    root=ET.fromstring(text);cases=list(root.iter('testcase'))
    # Bound traversal and forbid disguised result tags before counting evidence.
    stack=[(root,0)];nodes=0
    while stack:
        node,depth=stack.pop();nodes+=1
        if nodes%256==0:checkpoint()
        if depth>32 or nodes+len(stack)+len(node)>200000:raise ValueError('Слишком сложная структура JUnit')
        if not isinstance(node.tag,str) or '}' in node.tag or ':' in node.tag:raise ValueError('Пространства имён JUnit запрещены')
        if node.tag in ('testsuite','testsuites'):
            allowed={'testsuite','testsuites','properties','system-out','system-err','failure','error','skipped'}
            if node.tag=='testsuite':allowed.add('testcase')
            if any(child.tag not in allowed for child in node):raise ValueError('Некорректная структура JUnit: suite')
        if node.tag=='properties' and any(child.tag!='property' for child in node):raise ValueError('Некорректная структура JUnit: properties')
        if node.tag in ('property','system-out','system-err','failure','error','skipped') and len(node):raise ValueError('Некорректная структура JUnit: текстовый элемент')
        stack.extend((child,depth+1) for child in node)
    if not cases or root.tag not in ('testsuites','testsuite'):raise ValueError('Нет тестов в JUnit')
    parents={child:parent for parent in root.iter() for child in parent}
    identities=set();by_name={};skip_keys=set()
    for case in cases:
        checkpoint()
        identity=(case.get('classname','').removeprefix('tests.'),case.get('name'))
        if not identity[1] or any(len(v)>4096 or not v.isprintable() and v or v.strip()!=v for v in identity) or identity in identities:
            raise ValueError('Неоднозначный идентификатор теста JUnit')
        skip_key='.'.join(identity)
        if skip_key in skip_keys:raise ValueError('Коллизия идентификатора теста JUnit')
        skip_keys.add(skip_key)
        identities.add(identity)
        by_name.setdefault(identity[1],[]).append(case)
        if any(child.tag not in ('properties','system-out','system-err','skipped','failure','error') for child in case):raise ValueError('Неизвестный элемент результата JUnit')
        if sum(child.tag in ('skipped','failure','error') for child in case)>1:raise ValueError('Неоднозначный результат JUnit')
        if parents.get(case) is None or parents[case].tag!='testsuite':raise ValueError('Некорректная структура JUnit')
        node=parents[case]
        while node is not root:
            node=parents[node]
            if node.tag not in ('testsuites','testsuite'):raise ValueError('Некорректная структура JUnit')
    for marker in root.iter():
        if marker.tag in ('failure','error','skipped') and (parents.get(marker) is None or parents[marker].tag not in ('testcase','testsuite','testsuites')):raise ValueError('Некорректная структура JUnit: маркер результата')
    def counter(suite,key,default=0):
        value=suite.get(key,str(default))
        if not re.fullmatch(r'0|[1-9][0-9]{0,8}',value):raise ValueError('JUnit: некорректный счётчик '+key)
        return int(value)
    for suite in root.iter():
        checkpoint()
        if suite.tag in ('testsuites','testsuite'):
            if any(counter(suite,k)!=0 for k in ('errors','failures')):raise ValueError('JUnit содержит ошибки suite')
            if any(suite.find(k) is not None for k in ('error','failure','skipped')):raise ValueError('JUnit содержит ошибки или пропуски suite')
            actual=list(suite.iter('testcase'))
            if 'tests' in suite.attrib and counter(suite,'tests')!=len(actual):raise ValueError('JUnit: счётчик тестов не совпадает')
            if 'skipped' in suite.attrib and counter(suite,'skipped')!=sum(c.find('skipped') is not None for c in actual):raise ValueError('JUnit: счётчик пропусков не совпадает')
    if any(c.find(tag) is not None for c in cases for tag in ('failure','error')):raise ValueError('JUnit содержит ошибки тестов')
    if len(cases)<minimum:raise ValueError('Недостаточно тестов в JUnit')
    if no_skips and any(c.find('skipped') is not None for c in cases):raise ValueError('JUnit содержит пропущенные тесты')
    if len(required)!=len(set(required)):raise ValueError('Повторяющееся обязательное имя теста')
    for name in required:
        checkpoint()
        found=by_name.get(name,[])
        if len(found)!=1 or any(found[0].find(tag) is not None for tag in ('skipped','failure','error')):raise ValueError('Обязательный тест не прошёл: '+name)
    skipped={c.get('classname','').removeprefix('tests.')+'.'+c.get('name','') for c in cases if c.find('skipped') is not None}
    if allowed_skips is not None:
        unexpected=skipped-set(allowed_skips)
        if unexpected:raise ValueError('Unexpected skipped tests: '+', '.join(sorted(unexpected)))
    if sum(c.find('skipped') is None for c in cases)<minimum_passed:raise ValueError('Недостаточно успешных тестов в JUnit')
    checkpoint()
    if details:
        inventory=json.dumps(sorted(identities),ensure_ascii=False,separators=(',',':')).encode('utf-8')
        return {'total':len(cases),'passed':sum(c.find('skipped') is None for c in cases),'allowed_skips':sorted(skipped),'inventory_sha256':hashlib.sha256(inventory).hexdigest()}
    return len(cases)


def main():
    p=argparse.ArgumentParser();p.add_argument('xml',type=Path);p.add_argument('required',nargs='*');p.add_argument('--minimum',type=int,default=1);p.add_argument('--no-skips',action='store_true');p.add_argument('--minimum-passed',type=int,default=0);a=p.parse_args()
    try:print('JUnit verified:',check(a.xml,a.required,minimum=a.minimum,no_skips=a.no_skips,minimum_passed=a.minimum_passed))
    except (OSError,ValueError,ET.ParseError) as exc:p.exit(1,str(exc)+'\n')


if __name__=='__main__':main()
