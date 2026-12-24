"""Source adapters: GitHub discovery and licence enforcement, provider states."""
from __future__ import annotations

import json

import pytest
from aiohttp import web

from sources.github_sources.github_list import GitHubListAdapter
from sources.providers.provider_adapter import ProviderAdapter


@pytest.fixture
async def fake_github():
    """A local stand-in for the GitHub API and raw file host."""
    state = {
        "license": {"spdx_id": "MIT"},
        "tree": [
            {"path": "http.txt", "type": "blob"},
            {"path": "socks5.txt", "type": "blob"},
            {"path": "README.md", "type": "blob"},
            {"path": ".github/stats/traffic.json", "type": "blob"},
        ],
        "files": {
            "http.txt": "8.8.8.8:8080\n8.8.4.4:3128\n",
            "socks5.txt": "1.1.1.1:1080\n",
        },
        "pushed_at": "2026-12-20T10:00:00Z",
    }

    async def repo_info(request):
        return web.json_response({"license": state["license"], "pushed_at": state["pushed_at"],
                                  "description": "test repo"})

    async def tree(request):
        return web.json_response({"tree": state["tree"]})

    async def raw(request):
        name = request.match_info["path"]
        if name not in state["files"]:
            return web.Response(status=404)
        return web.Response(text=state["files"][name])

    app = web.Application()
    app.router.add_get("/repos/{owner}/{repo}", repo_info)
    app.router.add_get("/repos/{owner}/{repo}/git/trees/HEAD", tree)
    app.router.add_get("/raw/{owner}/{repo}/HEAD/{path}", raw)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", state
    await runner.cleanup()


async def test_github_adapter_discovers_files_and_protocols(fake_github):
    base, _state = fake_github
    adapter = GitHubListAdapter(key="t", repo="owner/repo", include=["*.txt"],
                                api_base=base, raw_base=f"{base}/raw")
    meta = await adapter.fetch_metadata()
    assert meta.license == "MIT"
    assert meta.license_status == "verified"
    outcome = await adapter.fetch_candidates()
    assert outcome.status == "ok"
    assert "http://8.8.8.8:8080" in outcome.candidates
    assert "socks5://1.1.1.1:1080" in outcome.candidates
    assert outcome.per_file["http.txt"] == 2
    await adapter.close()


async def test_unlicensed_repo_is_collected_for_review_not_discarded(fake_github):
    """No licence file is not proof of unlawful use: collect it, mark it for review."""
    base, state = fake_github
    state["license"] = None
    adapter = GitHubListAdapter(key="t", repo="owner/repo", include=["*.txt"],
                                api_base=base, raw_base=f"{base}/raw",
                                policy_category="review_required")
    outcome = await adapter.fetch_candidates()
    assert outcome.status == "ok"
    assert outcome.candidates
    permissions = await adapter.check_permissions()
    assert permissions["status"] == "review"
    await adapter.close()


async def test_excluded_source_is_not_fetched(fake_github):
    base, _state = fake_github
    adapter = GitHubListAdapter(key="t", repo="owner/repo", include=["*.txt"],
                                api_base=base, raw_base=f"{base}/raw",
                                policy_category="excluded")
    outcome = await adapter.fetch_candidates()
    assert outcome.status == "blocked"
    assert outcome.candidates == []
    await adapter.close()


async def test_github_adapter_reports_http_failure(fake_github):
    base, _state = fake_github
    adapter = GitHubListAdapter(key="t", repo="owner/missing", include=["*.txt"],
                                api_base=base + "/nope", raw_base=f"{base}/raw")
    outcome = await adapter.fetch_candidates()
    assert outcome.status in ("error", "blocked")
    await adapter.close()


async def test_provider_without_credentials_is_not_configured():
    adapter = ProviderAdapter(key="p", name="P", docs_url="https://example.invalid",
                              endpoint_template="https://api.example.invalid/list",
                              credentials={})
    outcome = await adapter.fetch_candidates()
    assert outcome.status == "not_configured"
    assert "credentials" in outcome.error
    await adapter.close()


async def test_provider_with_credentials_but_unverified_endpoint():
    adapter = ProviderAdapter(key="p", name="P", docs_url="https://example.invalid",
                              endpoint_template=None,
                              credentials={"username": "u", "password": "p"})
    outcome = await adapter.fetch_candidates()
    assert outcome.status == "not_configured"
    assert "not verified" in outcome.error
    await adapter.close()
