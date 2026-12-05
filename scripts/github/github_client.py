"""Small authenticated GitHub REST/GraphQL client for project administration."""
import json
import os
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

API = "https://api.github.com"
API_VERSION = "2026-03-10"


class GitHubError(RuntimeError):
    def __init__(self, status, message, *, data=None):
        super().__init__(f"GitHub {status}: {message}")
        self.status = status
        self.data = data


class GitHub:
    def __init__(self):
        self.token = subprocess.check_output(
            ["gh", "auth", "token", "--hostname", "github.com"], text=True
        ).strip()
        self.last_write = 0.0
        self.write_interval = float(os.environ.get("UAD_WRITE_INTERVAL", "1"))

    def request(self, method, path, data=None, *, read_only=False, replay=True):
        url = f"{API}/{path.lstrip('/')}"
        body = None if data is None else json.dumps(data).encode()
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "universal-asset-discovery-provisioner",
            "X-GitHub-Api-Version": API_VERSION,
        }
        safe = read_only or method == "GET"
        request = Request(url, data=body, headers=headers, method=method)
        for attempt in range(6):
            if not safe:
                time.sleep(max(0, self.write_interval - (time.monotonic() - self.last_write)))
                self.last_write = time.monotonic()
            try:
                with urlopen(request, timeout=45) as response:
                    text = response.read()
                    return (json.loads(text) if text else None), response.headers
            except HTTPError as error:
                text = error.read().decode(errors="replace")
                remaining = error.headers.get("X-RateLimit-Remaining")
                retry = error.headers.get("Retry-After")
                secondary = error.code == 429 or error.code == 403 and (
                    "rate limit" in text.lower() or remaining == "0" or retry
                )
                if attempt == 5 or not secondary and not (error.code >= 500 and (safe or replay)):
                    raise GitHubError(error.code, text) from error
                if retry:
                    wait = int(retry)
                elif remaining == "0":
                    wait = int(error.headers["X-RateLimit-Reset"]) - time.time() + 2
                elif secondary:
                    wait = min(600, 60 * 2**attempt)
                else:
                    wait = 2**attempt
                print(f"{method} {path}: GitHub requested retry in {max(1, wait):.0f}s", flush=True)
                time.sleep(max(1, wait))
            except (TimeoutError, URLError) as error:
                if attempt == 5 or not safe and not replay:
                    raise GitHubError("connection", str(error)) from error
                time.sleep(2**attempt)
        raise AssertionError("Retry loop exhausted")

    def rest(self, method, path, data=None, **options):
        return self.request(method, path, data, **options)[0]

    def pages(self, path):
        separator = "&" if "?" in path else "?"
        for page in range(1, 10000):
            items, headers = self.request("GET", f"{path}{separator}per_page=100&page={page}")
            yield from items
            if 'rel="next"' not in headers.get("Link", ""):
                return
        raise RuntimeError(f"Pagination exceeded bounds for {path}")

    def graphql(self, query, variables=None, *, replay=True):
        response = self.rest("POST", "graphql", {"query": query, "variables": variables or {}},
                             read_only=not query.lstrip().startswith("mutation"), replay=replay)
        if response.get("errors"):
            raise GitHubError("GraphQL", json.dumps(response["errors"]), data=response.get("data"))
        return response["data"]

    def mutation(self, operation, inputs, selection):
        input_type = operation[0].upper() + operation[1:] + "Input"
        node = self.graphql(f"mutation($input:{input_type}!)"
                            f"{{{operation}(input:$input){{{selection}}}}}",
                            {"input": inputs}, replay=False)
        return node[operation]
