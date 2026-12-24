"""What the errors that close a connection have in common."""

from __future__ import annotations

from typing import List, Optional, Self, Set


class FindableError(Exception):
    """An error that py-libp2p wraps before the application sees it."""

    @classmethod
    def find(cls, error: Optional[BaseException]) -> Optional[Self]:
        """Look for this error in error and in the errors behind it.

        These are the ones that a traceback would show, the members of an
        exception group, and the errors that py-libp2p collects for a
        SwarmDialAllFailedError, one for each address. The first one counts.
        """
        waiting: List[object] = [error]
        seen: Set[int] = set()
        while waiting:
            found = waiting.pop()
            if isinstance(found, cls):
                return found
            if not isinstance(found, BaseException) or id(found) in seen:
                continue
            seen.add(id(found))
            for name in ("exceptions", "errors"):
                members = getattr(found, name, None)
                if isinstance(members, (list, tuple)):
                    waiting.extend(reversed(members))
            waiting.append(
                found.__cause__
                if found.__suppress_context__
                else found.__context__
            )
        return None
