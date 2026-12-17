"""B506: yaml.load with the full Loader can build arbitrary Python objects and call them."""
import _common  # noqa: F401
import yaml
from app.service import load_config
from app_fixed.service import load_config as safe_load_config

doc = '!!python/object/apply:builtins.print ["    [proof] a YAML config file just called print()"]'
load_config(doc)
try:
    safe_load_config(doc)
except yaml.YAMLError as err:
    print(f"    fixed version (yaml.safe_load) refused it: {type(err).__name__}")
