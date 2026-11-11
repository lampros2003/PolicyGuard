
import builtins
import sys


def _open(file, mode="r", *args, **kwargs):
    if "b" not in mode and len(args) < 2 and kwargs.get("encoding") is None:
        kwargs["encoding"] = "utf-8"
    return builtins.open(file, mode, *args, **kwargs)


def apply():
    import tau2.registry  # noqa: F401  (loads the domain modules)
    for name, module in list(sys.modules.items()):
        if (name == "tau2" or name.startswith("tau2.")) and module is not None:
            module.__dict__.setdefault("open", _open)
