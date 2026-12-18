"""Minimal BentoML 1.4.x service used as the product under test (held-out eval)."""
import bentoml


@bentoml.service
class Demo:
    @bentoml.api
    def echo(self, text: str) -> str:
        return text
