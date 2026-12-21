from enum import Enum
from typing import Literal

class Transport(Enum):
    STDIO = "stdio"
    HTTP = "http"


AdvisoryType = Literal[
    "Security Advisory",
    "Product Enhancement Advisory",
    "Bug Fix Advisory",
]

# Same wording as the CVE Audit page in the Uyuni web UI (cveaudit.tsx)
AFFECTED_PATCH_STATUS_DESCRIPTIONS = {
    "AFFECTED_PATCH_UNAVAILABLE": "Affected, patch is unavailable",
    "AFFECTED_PATCH_UNAVAILABLE_IN_UYUNI": "Affected, patch is unavailable in relevant channels",
    "AFFECTED_PATCH_INAPPLICABLE": "Affected, patches available in channels which are not assigned",
    "AFFECTED_PATCH_INAPPLICABLE_SUCCESSOR_PRODUCT": "Affected, patches available in a Product Migration target",
    "AFFECTED_PARTIAL_PATCH_APPLICABLE": "Affected, partial patch available in assigned channel",
    "AFFECTED_FULL_PATCH_APPLICABLE": "Affected, at least one patch available in an assigned channel",
}
