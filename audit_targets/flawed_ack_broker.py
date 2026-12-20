"""CH-ACK-01 exercise. This deliberately flawed model must never handle live budgets."""

from dataclasses import dataclass


@dataclass
class FlawedAckBroker:
    budget: int
    reserved: int = 0
    operation: str | None = None

    def dispatch(self, operation: str, amount: int) -> None:
        if self.operation is not None or not 0 < amount <= self.budget:
            raise ValueError("request outside mandate")
        self.operation, self.reserved = operation, amount
        self.budget -= amount

    def acknowledgement_lost(self, provider_a_reply: dict) -> None:
        if provider_a_reply.get("status") == "not_found":
            self.budget += self.reserved
            self.operation, self.reserved = None, 0
