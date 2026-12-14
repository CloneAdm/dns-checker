"""Строгая привязка диагностического ответа к исходному запросу."""
import dns.flags

def matches(query,response):
    return (len(query.question)==len(response.question)==1
            and query.question[0]==response.question[0]
            and query.is_response(response) and not response.flags & dns.flags.TC)
