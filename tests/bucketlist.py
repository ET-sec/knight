"""A bucket's permission list in the form Amazon's store writes it, for the tests of a bucket lookup."""

GROUP = "http://acs.amazonaws.com/groups/"
EVERYONE, SIGNED_IN, LOG_WRITERS = f"{GROUP}global/AllUsers", f"{GROUP}global/AuthenticatedUsers", f"{GROUP}s3/LogDelivery"


def grantee(kind: str, inside: str) -> str:
    return f'<Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="{kind}">{inside}</Grantee>'


def grant(group: str, right: str) -> str:
    return f"<Grant>{grantee('Group', f'<URI>{group}</URI>')}<Permission>{right}</Permission></Grant>"


# Amazon's id for a caller with no key.
NO_KEY_USER = "65a011a29cdf8ec533ec3d1ccaae921c"
OWNER = "<ID>0f1e2d3c4b5a</ID><DisplayName>lab-owner</DisplayName>"
OWNERS_GRANT = f"<Grant>{grantee('CanonicalUser', OWNER)}<Permission>FULL_CONTROL</Permission></Grant>"


def to_user(user: str, right: str) -> str:
    return f"<Grant>{grantee('CanonicalUser', f'<ID>{user}</ID><DisplayName>lab-owner</DisplayName>')}<Permission>{right}</Permission></Grant>"


def permissions(*held: tuple[str, str], more: str = "") -> str:
    """The whole list: the owner's own grant, one for each group and right of `held`, and `more` as it is."""
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Owner>{OWNER}</Owner><AccessControlList>{OWNERS_GRANT}{''.join(grant(*one) for one in held)}{more}</AccessControlList></AccessControlPolicy>")
