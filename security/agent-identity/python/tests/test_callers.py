# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests the calling-agent samples against local servers."""

import pytest

import call_agent_bound_id_token as bound
import call_agent_unbound_id_token as unbound
from conftest import CALLER_ID
from conftest import OTHER_ID
from conftest import RECEIVER_ID
from conftest import RecordingServer
from conftest import server_context


@pytest.fixture
def mtls_peer(pki, monkeypatch):
    caller_bundle, _ = pki.bundle("caller", CALLER_ID)
    receiver_bundle, _ = pki.bundle("receiver", RECEIVER_ID)
    monkeypatch.setattr(bound, "BUNDLE_PATH", caller_bundle)
    monkeypatch.setattr(bound, "TRUST_BUNDLE_PATH", pki.ca_path)
    monkeypatch.setattr(bound, "get_bound_id_token", lambda audience: "bound-token")
    server = RecordingServer(server_context(receiver_bundle, client_ca=pki.ca_path))
    yield server
    server.close()


@pytest.fixture
def tls_peer(pki, monkeypatch):
    receiver_bundle, _ = pki.bundle("receiver", RECEIVER_ID)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", pki.ca_path)
    calls = []

    def fake_token(audience):
        calls.append(audience)
        return "unbound-token"

    monkeypatch.setattr(unbound, "get_unbound_id_token", fake_token)
    server = RecordingServer(server_context(receiver_bundle))
    server.token_calls = calls
    yield server
    server.close()


def test_bound_call_succeeds_and_closes_the_pool(mtls_peer, monkeypatch, capsys):
    created = []
    original = bound.create_spiffe_pool_manager

    def tracking(expected_peer_spiffe_id):
        pool_manager = original(expected_peer_spiffe_id)
        created.append(pool_manager)
        return pool_manager

    monkeypatch.setattr(bound, "create_spiffe_pool_manager", tracking)
    bound.call_peer_agent_bound_mtls(f"{mtls_peer.base_url}/ok", "aud", RECEIVER_ID)
    assert "{'result': 'ok'}" in capsys.readouterr().out
    assert mtls_peer.requests == [("/ok", "Bearer bound-token")]
    assert len(created[0].pools) == 0


def test_bound_call_raises_on_redirect_without_following_it(mtls_peer):
    with pytest.raises(RuntimeError, match="HTTP 307"):
        bound.call_peer_agent_bound_mtls(
            f"{mtls_peer.base_url}/redirect", "aud", RECEIVER_ID
        )
    assert [path for path, _ in mtls_peer.requests] == ["/redirect"]


def test_bound_call_raises_on_error_status(mtls_peer):
    with pytest.raises(RuntimeError, match="HTTP 401"):
        bound.call_peer_agent_bound_mtls(
            f"{mtls_peer.base_url}/denied", "aud", RECEIVER_ID
        )


def test_bound_call_rejects_an_unexpected_spiffe_id(mtls_peer):
    with pytest.raises(Exception, match="SPIFFE ID"):
        bound.call_peer_agent_bound_mtls(f"{mtls_peer.base_url}/ok", "aud", OTHER_ID)
    assert mtls_peer.requests == []


def test_bound_call_rejects_plain_http(mtls_peer):
    http_url = mtls_peer.base_url.replace("https://", "http://")
    with pytest.raises(Exception):
        bound.call_peer_agent_bound_mtls(f"{http_url}/ok", "aud", RECEIVER_ID)
    assert mtls_peer.requests == []


def test_bound_call_fails_closed_without_trust_bundle(mtls_peer, monkeypatch):
    monkeypatch.setattr(bound, "TRUST_BUNDLE_PATH", "/nonexistent/trust-bundle.pem")
    with pytest.raises(FileNotFoundError):
        bound.call_peer_agent_bound_mtls(f"{mtls_peer.base_url}/ok", "aud", RECEIVER_ID)


def test_unbound_call_succeeds(tls_peer, capsys):
    unbound.call_peer_agent_unbound(f"{tls_peer.base_url}/ok", "aud")
    assert "{'result': 'ok'}" in capsys.readouterr().out
    assert tls_peer.requests == [("/ok", "Bearer unbound-token")]


def test_unbound_call_raises_on_error_status(tls_peer):
    with pytest.raises(RuntimeError, match="HTTP 401"):
        unbound.call_peer_agent_unbound(f"{tls_peer.base_url}/denied", "aud")


def test_unbound_call_rejects_http_before_getting_a_token(tls_peer):
    http_url = tls_peer.base_url.replace("https://", "http://")
    with pytest.raises(ValueError, match="https://"):
        unbound.call_peer_agent_unbound(f"{http_url}/ok", "aud")
    assert tls_peer.token_calls == []
    assert tls_peer.requests == []


def test_unbound_call_doesnt_follow_redirects(tls_peer):
    with pytest.raises(RuntimeError, match="HTTP 307"):
        unbound.call_peer_agent_unbound(f"{tls_peer.base_url}/redirect", "aud")
    assert [path for path, _ in tls_peer.requests] == ["/redirect"]
