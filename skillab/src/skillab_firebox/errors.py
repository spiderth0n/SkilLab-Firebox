class FireboxError(RuntimeError):
    """A Firebox sandbox could not be created, used or destroyed. Messages never contain secrets."""


class FireboxBlocked(FireboxError):
    """MalSkill, running inside the VM, judged the skill malicious. The skill did not run."""

    def __init__(self, message: str, result=None):
        super().__init__(message)
        self.result = result
