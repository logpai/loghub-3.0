from decimal import Decimal

from oa_hub.domain.request_document import OARequestDocument


class OAExpenseRequest(OARequestDocument):
    def validate(self) -> None:
        super().validate()
        self.total_amount = sum(
            (Decimal(str(line.amount or 0)) + Decimal(str(line.tax_amount or 0)))
            for line in self.expense_lines
        )
