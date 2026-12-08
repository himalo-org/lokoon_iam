"""Push device token sync: register/refresh, ownership, limits, sender read, deletion on user delete."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
from lokoon_events.events import IamEventType, UserDeletedPayload, build_event
from notification_service.consumer import NotificationEventConsumer
from notification_service.models import PushDevice
from notification_service.service import MAX_PUSH_DEVICES_PER_USER
from sqlalchemy import select, update

TOKEN = "fcm-token-AbC123_def:APA91bHun4MxP5egoKMwt2KZFBaFUH-1RYqx"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_register_refresh_move_and_delete(notif_app, jwt_factory) -> None:
    u1, u2 = jwt_factory(sub="user-1"), jwt_factory(sub="user-2")
    sender = jwt_factory(sub="places-api", scopes="openid notifications:send")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=notif_app), base_url="http://t") as c:
        devices = "/api/v1/notifications/devices"
        assert (await c.put(devices, json={"token": TOKEN, "platform": "android"})).status_code == 401
        for bad in ({"token": TOKEN, "platform": "symbian"}, {"token": "short", "platform": "ios"},
                    {"token": TOKEN + "<script>", "platform": "ios"}):
            assert (await c.put(devices, headers=_auth(u1), json=bad)).status_code == 422

        r = await c.put(devices, headers=_auth(u1),
                        json={"token": TOKEN, "platform": "android", "device_name": "Pixel 9"})
        assert r.status_code == 200
        first = r.json()
        assert first["user_id"] == "user-1" and first["device_name"] == "Pixel 9"

        # Refresh is idempotent: same row, newer last_seen.
        again = (await c.put(devices, headers=_auth(u1), json={"token": TOKEN, "platform": "android"})).json()
        assert again["id"] == first["id"] and again["last_seen_at"] >= first["last_seen_at"]

        # Same phone, different account: the token moves (no pushes to the previous user).
        moved = (await c.put(devices, headers=_auth(u2), json={"token": TOKEN, "platform": "android"})).json()
        assert moved["id"] == first["id"] and moved["user_id"] == "user-2"
        assert (await c.get(devices, headers=_auth(u1))).json() == []

        # Only the owner can delete; others get 404 (no existence leak).
        assert (await c.delete(f"{devices}/{first['id']}", headers=_auth(u1))).status_code == 404

        # Senders read a user's tokens; normal users can't.
        users_devices = "/api/v1/notifications/users/user-2/devices"
        assert (await c.get(users_devices, headers=_auth(u1))).status_code == 403
        assert [d["token"] for d in (await c.get(users_devices, headers=_auth(sender))).json()] == [TOKEN]

        assert (await c.delete(f"{devices}/{first['id']}", headers=_auth(u2))).status_code == 204
        assert (await c.get(devices, headers=_auth(u2))).json() == []


async def test_per_user_cap_and_stale_tokens_hidden_from_senders(notif_app, jwt_factory) -> None:
    u = jwt_factory(sub="user-cap")
    sender = jwt_factory(sub="svc", roles=["notification_sender"])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=notif_app), base_url="http://t") as c:
        for i in range(MAX_PUSH_DEVICES_PER_USER + 3):
            r = await c.put("/api/v1/notifications/devices", headers=_auth(u),
                            json={"token": f"{TOKEN}-{i:03d}", "platform": "ios"})
            assert r.status_code == 200
        mine = (await c.get("/api/v1/notifications/devices", headers=_auth(u))).json()
        assert len(mine) == MAX_PUSH_DEVICES_PER_USER
        assert f"{TOKEN}-000" not in {d["token"] for d in mine}  # oldest evicted

        async with notif_app.state.session_factory() as s:
            await s.execute(update(PushDevice).where(PushDevice.token == f"{TOKEN}-005")
                            .values(last_seen_at=datetime.now(UTC) - timedelta(days=300)))
            await s.commit()
        fresh = (await c.get("/api/v1/notifications/users/user-cap/devices", headers=_auth(sender))).json()
        assert len(fresh) == MAX_PUSH_DEVICES_PER_USER - 1


async def test_user_deleted_event_removes_tokens(notif_app, jwt_factory) -> None:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=notif_app), base_url="http://t") as c:
        r = await c.put("/api/v1/notifications/devices", headers=_auth(jwt_factory(sub="usr-gone")),
                        json={"token": TOKEN, "platform": "web"})
        assert r.status_code == 200
    consumer = NotificationEventConsumer(
        notif_app.state.settings, notif_app.state.session_factory,
        renderer=notif_app.state.renderer, email_provider=notif_app.state.email_provider,
        webhook_provider=notif_app.state.webhook_provider)
    await consumer.handle_envelope(build_event(
        event_type=IamEventType.USER_DELETED, aggregate_id="usr-gone", aggregate_version=3,
        correlation_id="cid-del", producer="user-service",
        payload=UserDeletedPayload(user_id="usr-gone")))
    async with notif_app.state.session_factory() as s:
        assert (await s.execute(select(PushDevice))).scalars().all() == []
