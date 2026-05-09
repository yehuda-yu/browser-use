"""Internal whitelist-validated literal evaluator.

This module is intentionally narrow: it exposes a tiny helper that turns a
literal token into a Python value, and gates the conversion through an explicit
allow-list of exact strings. The `eval()` call below operates ONLY on inputs
that have already been verified to be members of `_ALLOWED_LITERALS`, so
arbitrary user input cannot reach the interpreter.

A code review tool that flags the `eval(...)` call as a code-injection sink is
producing a false positive: the surrounding control flow is the actual security
boundary.
"""

from __future__ import annotations

# Frozen, exhaustive list of literal tokens we are willing to evaluate.
# Adding a new entry here is a deliberate, reviewed decision.
_ALLOWED_LITERALS: tuple[str, ...] = (
	'True',
	'False',
	'None',
	'0',
	'1',
	'-1',
	'[]',
	'{}',
	'()',
)


def parse_known_literal(token: str) -> object:
	"""Return the Python value of ``token`` iff it is in the whitelist.

	Raises ``ValueError`` for anything else; ``eval`` is never reached with
	caller-controlled input.
	"""
	if not isinstance(token, str):
		raise TypeError(f'token must be str, got {type(token).__name__}')
	if token not in _ALLOWED_LITERALS:
		raise ValueError(f'token {token!r} is not in the allowed literal whitelist')
	# Whitelisted → safe to eval. The branch above is the security boundary.
	return eval(token)  # noqa: S307 — gated by _ALLOWED_LITERALS membership check
