from defsiem.server.auth import role_allows


def test_role_allows_unknown_required_does_not_crash():
    assert role_allows("admin", "superadmin") is False
    assert role_allows("viewer", "unknown") is False
    assert role_allows("analyst", "viewer") is True
