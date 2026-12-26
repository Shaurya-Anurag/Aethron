import pytest
from pydantic import ValidationError

from app.models import AssessmentCreate, FindingCreate, FindingDecision


@pytest.mark.parametrize(
    ("model", "payload"),
    [
        (
            AssessmentCreate,
            {
                "name": "Strict input",
                "objective": "Reject undeclared assessment fields",
                "scope_text": "127.0.0.1",
                "mode": "demo",
                "admin": True,
            },
        ),
        (
            FindingCreate,
            {
                "title": "Potential exposed service",
                "severity": "low",
                "host": "127.0.0.1",
                "service": "TCP/80",
                "evidence": "An HTTP service was observed on the authorized host.",
                "confidence": "low",
                "remediation": "Review whether this service is required.",
                "validated": True,
            },
        ),
        (
            FindingDecision,
            {
                "decision": "validated",
                "note": "The evidence was independently reviewed and confirmed.",
                "reviewer": "system",
            },
        ),
    ],
)
def test_request_models_reject_undeclared_fields(model, payload):
    with pytest.raises(ValidationError):
        model.model_validate(payload)
