from __future__ import annotations

import asyncio
import inspect
from collections import defaultdict
from typing import Callable

from redops.core.events import Event


class EventBus:
    _instance: EventBus | None = None

    def __init__(self) -> None:
        self._subscribers: dict[str, list[Callable]] = defaultdict(list)

    @classmethod
    def get_instance(cls) -> EventBus:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def subscribe(self, event_type: str, handler: Callable) -> None:
        if handler not in self._subscribers[event_type]:
            self._subscribers[event_type].append(handler)

    def unsubscribe(self, event_type: str, handler: Callable) -> None:
        self._subscribers[event_type] = [
            h for h in self._subscribers[event_type] if h != handler
        ]

    def publish(self, event: Event) -> None:
        for handler in list(self._subscribers.get(event.type, [])):
            if inspect.iscoroutinefunction(handler):
                try:
                    loop = asyncio.get_running_loop()
                    loop.create_task(handler(event))
                except RuntimeError:
                    asyncio.run(handler(event))
            else:
                handler(event)
