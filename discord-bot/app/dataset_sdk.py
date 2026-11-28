"""Official provider clients, with explicit credentials and bounded metadata IO."""

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import islice
import time

import httpx
from huggingface_hub import HfApi, RepoFile, hf_hub_url, set_client_factory
from kagglesdk.datasets.services.dataset_api_service import DatasetApiClient
from kagglesdk.datasets.types.dataset_api_service import (
    ApiGetDatasetRequest,
    ApiListDatasetFilesRequest,
    ApiListDatasetsRequest,
)
from kagglesdk.kaggle_env import KaggleEnv
from kagglesdk.kaggle_http_client import KaggleHttpClient
from public_http import _checked_addresses
import requests

MAX_METADATA = 8 * 1024**2
_budget = ContextVar("dataset_sdk_budget", default=None)


class MetadataTransport(httpx.BaseTransport):
    """Only catalogue RPCs; pagination cannot redirect tokens or resolve internally."""

    def __init__(self):
        self.inner = httpx.HTTPTransport(retries=0)

    def handle_request(self, request):
        budget = _budget.get()
        if budget is not None:
            budget[0] += 1
            if budget[0] > 12 or time.monotonic() > budget[1]:
                raise ValueError("SDK catalogue request budget exhausted.")
        url = request.url
        allowed = (
            url.host == "huggingface.co"
            and url.path.startswith("/api/datasets")
            and request.method == "GET"
        ) or (
            url.host == "api.kaggle.com"
            and url.path
            in {
                "/v1/datasets.DatasetApiService/" + name
                for name in ("ListDatasets", "GetDataset", "ListDatasetFiles")
            }
            and request.method == "POST"
        )
        if not allowed or url.scheme != "https" or url.port not in (None, 443) or url.userinfo:
            raise ValueError("SDK metadata destination is not approved.")
        address = _checked_addresses(str(url))[0]
        headers = dict(request.headers)
        headers.pop("cookie", None)
        headers["host"] = url.host
        headers["accept-encoding"] = "identity"
        pinned = httpx.Request(
            request.method,
            url.copy_with(host=address),
            headers=headers,
            content=request.read(),
            extensions={**request.extensions, "sni_hostname": url.host},
        )
        result = self.inner.handle_request(pinned)
        try:
            if result.is_redirect:
                raise ValueError("SDK metadata redirect refused.")
            if result.headers.get("content-encoding", "identity") != "identity":
                raise ValueError("Compressed SDK metadata refused.")
            data = bytearray()
            start = time.monotonic()
            for chunk in result.iter_raw():
                data.extend(chunk)
                if len(data) > MAX_METADATA or time.monotonic() - start > 30:
                    raise ValueError("SDK metadata exceeds transfer limits.")
            return httpx.Response(
                result.status_code, headers=result.headers, content=bytes(data), request=request
            )
        finally:
            result.close()

    def close(self):
        self.inner.close()


def http_client():
    return httpx.Client(
        transport=MetadataTransport(), trust_env=False, follow_redirects=False, timeout=20
    )


set_client_factory(http_client)
_slots = asyncio.Semaphore(4)


class MetadataSession(requests.Session):
    def send(self, request, **kwargs):
        with http_client() as client:
            # The SDK's own request; MetadataTransport above allows only two hosts and paths,
            # checks the address is public and pins it.
            # nosemgrep: project.python.httpx-url-not-fixed
            r = client.request(
                request.method, request.url, headers=dict(request.headers), content=request.body
            )
        result = requests.Response()
        result.status_code, result._content = r.status_code, r.content
        result.headers.update(r.headers)
        result.url, result.request = request.url, request
        return result


class ExplicitKaggleHTTP(KaggleHttpClient):
    def __init__(self, authorization):
        super().__init__(env=KaggleEnv.PROD, verbose=False)
        self.authorization = authorization

    def _init_session(self):
        # Override the SDK's credential discovery, not its request/response API.
        if self._session is None:
            self._session = MetadataSession()
            self._session.trust_env = False
            self._session.headers.update(
                {"Content-Type": "application/json", "User-Agent": "strands-agents-data/1.0"}
            )
            if self.authorization:
                self._session.headers["Authorization"] = self.authorization
        return self._session


@contextmanager
def kaggle(authorization):
    with ExplicitKaggleHTTP(authorization) as client:
        yield DatasetApiClient(client)


def hub(authorization):
    return HfApi(
        endpoint="https://huggingface.co",
        token=authorization.removeprefix("Bearer ") if authorization else False,
    )


async def call(function, *args):
    async with _slots:
        # Keep the semaphore until the bounded synchronous SDK call finishes,
        # including cancellation: to_thread cancellation does not stop its IO.
        def bounded():
            token = _budget.set([0, time.monotonic() + 90])
            try:
                return function(*args)
            finally:
                _budget.reset(token)

        task = asyncio.create_task(asyncio.to_thread(bounded))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise


def search_sync(provider, query, authorization):
    if provider == "huggingface":
        return [row.id for row in hub(authorization).list_datasets(search=query, limit=10)]
    with kaggle(authorization) as client:
        request = ApiListDatasetsRequest()
        request.search, request.page_size = query, 10
        return [row.ref for row in (client.list_datasets(request).datasets or [])[:10] if row]


def files_sync(provider, reference, revision, authorization):
    if provider == "huggingface":
        api = hub(authorization)
        sha = api.dataset_info(reference, revision=revision).sha
        rows = list(
            islice(
                (
                    r
                    for r in api.list_repo_tree(
                        reference, repo_type="dataset", revision=sha, recursive=True
                    )
                    if isinstance(r, RepoFile)
                ),
                101,
            )
        )
        return sha, [{"name": r.path, "size": r.size} for r in rows[:100]], len(rows) > 100
    with kaggle(authorization) as client:
        owner, name = reference.split("/")
        request = ApiGetDatasetRequest()
        request.owner_slug, request.dataset_slug = owner, name
        number = client.get_dataset(request).current_version_number
        request = ApiListDatasetFilesRequest()
        request.owner_slug, request.dataset_slug = owner, name
        request.dataset_version_number, request.page_size = number, 100
        response = client.list_dataset_files(request)
        return (
            str(number),
            [
                {"name": r.name, "size": r.total_bytes}
                for r in (response.dataset_files or [])[:100]
                if r
            ],
            bool(response.next_page_token),
        )


def hub_url(reference, file, revision):
    return hf_hub_url(
        reference, file, repo_type="dataset", revision=revision, endpoint="https://huggingface.co"
    )
