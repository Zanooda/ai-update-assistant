"""Target notes are passed to the agent as standing operator instructions."""

from __future__ import annotations

from types import SimpleNamespace

from app.agent.engine import _format_operator_notes


def test_empty_notes_add_nothing() -> None:
    assert _format_operator_notes(SimpleNamespace(description="")) == ""
    assert _format_operator_notes(SimpleNamespace(description="   \n")) == ""


def test_notes_are_labelled_as_standing_instructions() -> None:
    out = _format_operator_notes(SimpleNamespace(description="Never run helm get values.\n"))
    assert out.startswith("Operator notes for this target")
    assert out.endswith("Never run helm get values.")
