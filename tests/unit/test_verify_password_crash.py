from defsiem.server.auth import verify_password


def test_verify_password_malformed_does_not_crash():
    cases = [
        "scrypt$16384$8$1$!!!$AAAA",
        "not-a-hash",
        "scrypt$abc$def$ghi$AAAA$BBBB",
        "",
        "scrypt$16384$8$1$",
    ]
    for c in cases:
        assert verify_password("password", c) is False
