from dataclasses import dataclass, field


@dataclass
class Completion:
    text: str
    finish_reason: str = "stop"
    model: str = ""
    usage: dict = field(default_factory=dict)


class KeyedProvider:
    """Stands in for a Router provider: it holds an API key on the host and answers complete()."""

    name = "keyed"
    model = "keyed-1"

    def __init__(self, key="sk-HOST-ONLY-SECRET-123"):
        self.key = key
        self.calls = []

    def complete(self, messages, max_tokens=1200, json_mode=False):
        self.calls.append({"messages": messages, "max_tokens": max_tokens, "json_mode": json_mode})
        return Completion(text='{"answer": "hello from the host model"}', model=self.model, usage={"total_tokens": 7})
