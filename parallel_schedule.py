"""Ограниченная параллельность независимых задач, без перекрытия одной задачи."""
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import threading
import time


def run(jobs, execute, cycles=1, stop=None, emit=lambda event: None, workers=2):
    if type(workers) is not int or not 1 <= workers <= 4:
        raise ValueError('Параллельность расписания: 1–4')
    if type(cycles) is not int or not 0 <= cycles <= 10000 or not jobs:
        raise ValueError('Нужны задачи и 0–10000 циклов')
    from scheduler import validate_runtime_jobs
    jobs=validate_runtime_jobs(jobs)
    from cancellation import current, scope, checkpoint
    stop = stop if stop is not None else current.get()
    if stop is None:stop = threading.Event()

    def invoke(job):
        with scope(stop):
            checkpoint()
            return execute({**job,**({'ports':list(job['ports'])} if 'ports' in job else {})})
    counts = [0] * len(jobs)
    due = [time.monotonic()] * len(jobs)
    active = {}
    errors = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while not stop.is_set() or active:
            if not stop.is_set():
                busy = set(active.values())
                eligible = sorted((i for i in range(len(jobs)) if i not in busy and (not cycles or counts[i] < cycles)), key=lambda i: due[i])
                for i in eligible:
                    if len(active) >= workers or due[i] > time.monotonic() or stop.is_set():
                        break
                    counts[i] += 1
                    active[pool.submit(invoke, jobs[i])] = i
                if not active and not eligible:
                    break
            if not active:
                if stop.is_set():break
                stop.wait(min(0.2, max(0, due[eligible[0]] - time.monotonic())))
                continue
            done, _ = wait(active, timeout=0.2, return_when=FIRST_COMPLETED)
            for future in done:
                i = active.pop(future)
                due[i] = time.monotonic() + jobs[i]['interval']
                event = {'Task': jobs[i]['name'], 'Cycle': counts[i]}
                try:
                    event['Result'] = future.result()
                except Exception as exc:
                    from cancellation import Cancelled
                    if isinstance(exc, Cancelled):
                        stop.set()
                        continue
                    errors += 1
                    event.update(Status='ERROR', Error=type(exc).__name__)
                emit(event)
    return {'Cycles': dict(zip((j['name'] for j in jobs), counts)), 'Cancelled': stop.is_set(), 'Errors': errors}
