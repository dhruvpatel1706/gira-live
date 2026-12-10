from __future__ import annotations

from typing import Any

from hypothesis import given
from hypothesis import strategies as st

from gira_live.schema import validate
from gira_live.tools import TOOLS

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=10), children, max_size=4),
    max_leaves=12,
)


@given(st.sampled_from(TOOLS), json_values)
def test_validator_never_raises_on_arbitrary_data(tool: Any, value: Any) -> None:
    errors = validate(tool.input_schema, value)
    assert isinstance(errors, list)


def test_required_type_enum_bounds_and_extra_keys() -> None:
    scale = next(t for t in TOOLS if t.name == "scale_service")
    assert scale.validate_arguments({"service": "user_db", "replicas": 5}) == []
    assert scale.validate_arguments({"service": "user_db"})  # missing replicas
    assert scale.validate_arguments({"service": "nope", "replicas": 5})  # not in enum
    assert scale.validate_arguments({"service": "user_db", "replicas": 50})  # above maximum
    assert scale.validate_arguments({"service": "user_db", "replicas": True})  # bool is not an integer
    assert scale.validate_arguments({"service": "user_db", "replicas": 5, "force": True})  # extra key
    assert scale.validate_arguments({"service": "user_db", "replicas": 5, "evidence": ["E1"] * 9})  # too many


def test_non_object_arguments_are_rejected() -> None:
    restart = next(t for t in TOOLS if t.name == "restart_service")
    for bad in (None, [], "restart user_db", 3):
        assert restart.validate_arguments(bad)
