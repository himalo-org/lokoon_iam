# Push device tokens

notification-service **stores** each user's push tokens (FCM, APNs or Web Push). It does not send
pushes: the service that wants to notify a user (e.g. Places API) reads the tokens and sends through
FCM itself.

## Mobile / web app

Call with the user's access token. The `lokoon-mobile` token is accepted as-is: its `aud-users`
audience is in `AUTH_AUDIENCES`.

| Call | When | Notes |
| :--- | :--- | :--- |
| `PUT /api/v1/notifications/devices` `{"token", "platform": "android"\|"ios"\|"web", "app_id"?, "device_name"?}` | App start, after sign-in, and on every FCM `onTokenRefresh` | Idempotent upsert by token. Returns the device (keep `id`). A token registered by another account moves to the caller, so a shared phone only gets the current user's pushes |
| `GET /api/v1/notifications/devices` | Settings screen | The caller's devices |
| `DELETE /api/v1/notifications/devices/{id}` | Sign-out | Owner only. 404 for anyone else |

Limits: 20 devices per user (the least recently seen is dropped). A token is 16–4096 chars of
`A-Za-z0-9 _ : - . [ ]` (FCM and `ExponentPushToken[...]` both fit).

```ts
// React Native (Expo) example
const { data: token } = await Notifications.getDevicePushTokenAsync(); // native FCM/APNs token
await fetch(`${API}/api/v1/notifications/devices`, {
  method: "PUT",
  headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
  body: JSON.stringify({ token, platform: Platform.OS, device_name: Device.modelName }),
});
```

## Sending services

`GET /api/v1/notifications/users/{user_id}/devices` returns that user's tokens seen in the last 270
days (FCM treats older tokens as expired). It requires the `notifications:send` scope or the
`notification_sender` role. `lokoon-places-api` and `lokoon-events-api` have the scope by default.
`user_id` is the user's `global_user_id` claim (or `sub` if absent).

When FCM answers `UNREGISTERED` / 404 for a token, the sender should stop using it. The app re-registers
a fresh token on its next start.

## Lifecycle

- `iam.user.deleted` → all of the user's tokens are deleted.
- Tokens are stored in plain text: they are delivery addresses, not credentials, but treat the table as
  personal data (it's in the notifications DB, which is covered by the backup/retention policy).
