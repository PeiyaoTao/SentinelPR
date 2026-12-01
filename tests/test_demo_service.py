import importlib.util
from pathlib import Path

_DEMO_PATH = Path(__file__).parents[1] / "examples" / "demo_service.py"
_SPEC = importlib.util.spec_from_file_location("demo_service", _DEMO_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
calculate_user_discount = _MODULE.calculate_user_discount


def test_calculate_user_discount_default():
    result1 = calculate_user_discount("user_1")
    assert result1["promos"] == ["WELCOME10"]

    result2 = calculate_user_discount("user_2")
    assert result2["promos"] == ["WELCOME10"]
    assert result2["promos"] is not result1["promos"]


def test_calculate_user_discount_with_existing_promos():
    custom_promos = ["VIP20"]
    result = calculate_user_discount("user_3", custom_promos)
    assert result["promos"] == ["VIP20", "WELCOME10"]
    assert custom_promos == ["VIP20"]
