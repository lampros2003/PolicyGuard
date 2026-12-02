"""Install the checksum-pinned OPA binary into `.tools` (the same as `policyguard install-opa`)."""

from policyguard.opa_install import VERSION, install


def main():
    try:
        target = install()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
    print(f"OPA {VERSION}: {target.name} (SHA-256 verified)")


if __name__ == "__main__":
    main()
