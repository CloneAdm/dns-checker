"""Общий захват мыши при перетаскивании границы окон."""
from prompt_toolkit.mouse_events import MouseEventType,MouseButton


def attach(app,ui,gutter,dragging):
    # Renderer распределяет абсолютные координаты по ячейкам. Перехватываем только
    # события активного перетаскивания; обычные события сохраняют единый фокус.
    if ui.maximized:
        dragging[0]=False;return
    screen=getattr(app.renderer,'mouse_handlers',None)
    if screen is None:return
    cache={}
    for row in screen.mouse_handlers.values():
        for x,original in list(row.items()):
            if original not in cache:
                def handler(event,original=original):
                    if dragging[0] and event.event_type in (MouseEventType.MOUSE_MOVE,MouseEventType.MOUSE_UP):
                        cols=app.output.get_size().columns
                        ui.menu_width=max(29,min(68,max(29,cols-35),event.position.x))
                        if event.event_type==MouseEventType.MOUSE_UP:dragging[0]=False
                        app.invalidate();return None
                    if dragging[0] and event.event_type==MouseEventType.MOUSE_DOWN:dragging[0]=False
                    return original(event)
                cache[original]=handler
            row[x]=cache[original]
