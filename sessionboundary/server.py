from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


def check_session(url: str, token: str, method: str = "GET", expected: list[int] | None = None) -> dict:
    """Check a tester-supplied test endpoint; never follows redirects or prints the token."""
    if not url.lower().startswith("https://"):
        raise ValueError("Server-side validation requires HTTPS.")
    if method not in {"GET", "POST"}:
        raise ValueError("Only GET or POST are supported.")
    request = Request(url, method=method, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with build_opener(_NoRedirect).open(request, timeout=8) as response:
            status = response.status
    except HTTPError as exc:
        status = exc.code
    except (URLError, TimeoutError) as exc:
        return {"status": "INCONCLUSIVE", "error": type(exc).__name__}
    accepted = expected if expected is not None else [401, 403]
    return {"http_status": status, "expected_rejection": status in accepted,
            "assessment": "REJECTED_AS_EXPECTED" if status in accepted else "TOKEN_ACCEPTED_OR_UNEXPECTED_RESPONSE",
            "note": "Interpret only against the documented test endpoint contract; HTTP status alone may not prove revocation semantics."}
