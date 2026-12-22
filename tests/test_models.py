import pytest

from contextpermit import Principal


def test_principal_attributes_are_defensively_copied_and_read_only() -> None:
    source = {"team": "blue"}
    principal = Principal("u", "tenant", attributes=source)
    source["team"] = "red"
    assert principal.attributes["team"] == "blue"
    with pytest.raises(TypeError):
        principal.attributes["team"] = "green"  # type: ignore[index]
