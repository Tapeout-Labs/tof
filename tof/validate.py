"""Validation entry point for documents built in code rather than parsed from text."""

from __future__ import annotations

from tof.emitter import emit_document
from tof.models import TapeoutDocument
from tof.parser import parse_tapeout


def validate_document(doc: TapeoutDocument) -> TapeoutDocument:
    """Run every rule the parser enforces, including the ones that span rows.

    Row-local rules already ran when the models were built. Rules that span rows (id resolution, hop run and tick
    order, memory writers) need the whole document, so this emits the canonical text and parses it back; a
    `TofParseError` names the line of the canonical form that broke the rule. Returns the re-parsed document.
    """
    return parse_tapeout(emit_document(doc))


__all__ = ["validate_document"]
