"""The whole "product" of this lab: one function and its test."""


def greet(name: str) -> str:
    return f"Hello, {name.strip() or 'there'}!"
