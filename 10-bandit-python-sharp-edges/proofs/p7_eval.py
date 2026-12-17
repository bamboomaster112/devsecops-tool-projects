"""B307: eval() on input is remote code execution with extra steps."""
import _common  # noqa: F401
from app.service import calculate
from app_fixed.service import calculate as safe_calculate

print(f"    calculate('6 * 7')                      -> {calculate('6 * 7')}")
leak = calculate("__import__('os').getcwd()")
print(f"    calculate(\"__import__('os').getcwd()\") -> {leak}")
print("    [proof] the calculator ran an OS call")
try:
    safe_calculate("__import__('os').getcwd()")
except (ValueError, KeyError) as err:
    print(f"    fixed version rejected it: {type(err).__name__}")
