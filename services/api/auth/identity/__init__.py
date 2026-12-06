"""Auth identity resolution package."""
from .models import (
    ApiPrincipal,
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    InteractiveUserPrincipal,
    PrincipalType,
    SigningKeyRecord,
)
from .resolver import (
    IdentityLookupError,
    IdentityStore,
    PrincipalResolver,
    StubIdentityStore,
    authorize_principal,
    sign_identity_token,
)

__all__ = [
    "ApiPrincipal",
    "CollectorServicePrincipal",
    "IdentityLookupError",
    "IdentityRecord",
    "IdentityResolutionError",
    "IdentityStore",
    "InteractiveUserPrincipal",
    "PrincipalResolver",
    "PrincipalType",
    "SigningKeyRecord",
    "StubIdentityStore",
    "authorize_principal",
    "sign_identity_token",
]
