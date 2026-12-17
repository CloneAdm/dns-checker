"""Keep class and case names separate when authorizing JUnit skips."""


def case_identity(case):
    return case.get('classname', '').removeprefix('tests.'), case.get('name', '')


def skipped_identities(cases):
    return {case_identity(case) for case in cases if case.find('skipped') is not None}


def display(identity):
    return '.'.join(identity)


def unexpected_skips(skipped, allowed):
    # Policy entries use a qualified class followed by a simple test name.
    pairs = set()
    for item in allowed:
        if not isinstance(item, str) or '.' not in item:
            raise ValueError('Invalid allowed skip identity')
        classname, name = item.rsplit('.', 1)
        if not classname or not name:
            raise ValueError('Invalid allowed skip identity')
        pairs.add((classname, name))
    return skipped - pairs
