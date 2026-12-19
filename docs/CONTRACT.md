# API contract (what the server implements)

All REST paths are under `/v1`. Success: `{"ok":true,"data":...}`. Failure: `{"ok":false,"error":{"code":"..."}}`
(`locked` also carries `retry_after_s`). Send `Authorization: Bearer <access_token>`, `X-Device-Id`, `X-App-Version`,
`X-Locale`, and `Idempotency-Key` on money and room calls. A `401` means "refresh the token or sign in again".

## Auth (number + PIN, no SMS)
| Call | Body | Notes |
|---|---|---|
| `POST /auth/signup` | `phone` (E.164), `pin` (6-12 digits), `date_of_birth`, `country`, `device:{id,label?,public_key?}` | returns tokens + **`recovery_code` shown once** |
| `POST /auth/login` | `phone`, `pin`, `device`, `recovery_code?` | `new_device` error = PIN right, ask for the recovery code |
| `POST /auth/refresh` | `refresh_token` | rotates; reusing an old token revokes the chain |
| `POST /auth/recover` | `phone`, `recovery_code`, `new_pin`, `device` | issues a NEW recovery code, restricts the device 72 h |
| `POST /auth/logout`, `/auth/pin/change`, `/auth/step-up` | | step-up: `{pin, purpose:"withdraw"}` -> 5 min token |
| `GET /auth/devices`, `DELETE /auth/devices/:id` | | revoke a lost phone |
| `PUT /devices` | `device_id`, `endpoint`, `p256dh`, `auth`, `locale`, `app_version` | UnifiedPush endpoint; `endpoint` omitted = unregister |

Error codes: `invalid_credentials`, `locked`, `new_device`, `pin_format`, `pin_weak`, `invalid_phone`, `invalid_birthdate`,
`underage`, `phone_taken`, `device_required`, `update_required` (426), `maintenance` (503), `rate_limit` (429).

## Other REST
`GET /config` (no auth) · `POST /profile` · `GET /users/search?q=` · `GET /wallet/quote?type=&amount=&network=` ·
`POST /wallet/deposits` (+ `GET /:id`, `/:id/confirm-otp`, `/:id/cancel`, `/:id/retry`) ·
`POST /wallet/withdrawals/challenge`, `POST /wallet/withdrawals` (+ `GET /:id`, `/:id/cancel`) ·
`POST /rooms`, `POST /rooms/join` · `GET /matches/:id/replay` · `POST /friends/requests`, `/friends/requests/:id/{accept|decline}` ·
`POST /support/tickets` · `POST /responsible/limits` · `POST /account/delete-request` · `POST /webhooks/payments`.
Not built yet (return `not_available`, 501): clubs, tournaments, KYC review.

## Withdrawal (replaces `pin_proof`)
1. `POST /auth/step-up {pin, purpose:"withdraw"}` -> `step_up_token`.
2. `POST /wallet/withdrawals/challenge {amount,country,network,msisdn}` -> `{challenge_id, intent}`.
3. Phone shows the details, signs `intent` (SHA256withECDSA, DER) with the device's Keystore key.
4. `POST /wallet/withdrawals {amount,country,network,msisdn,challenge_id,intent_signature,step_up_token}`.
Server checks: payouts on, step-up token, single-use challenge, intent rebuilt from the request, signature against the
registered device key, device not in its 72 h restriction, KYC approved, destination is the payment-verified account number.

## WebSocket: `wss://HOST/ws?token=<access_token>`
Frames `{t, d, seq, id}`. Client -> server: `ping`, `queue.join {game,stake,players,mode?}`, `queue.leave`,
`match.resume {match_id,last_seq}`, `spectate.join/leave {match_id}`, `room.ready`, `room.start`, `ludo.roll`,
`ludo.move {piece}`, `checkers.move {from,path}`, `match.resign`, `match.draw.offer`, `match.draw.respond {accept}`,
`chat.quick {phrase_id}`, `chat.react {emoji_id}`.
Server -> client: `pong`, `queue.status {players,waiting,seats,eta_s}`, `match.found {match_id,seats,stake,pot,...}`,
`match.state` (full board, `seq` increases), `match.event` (chat, draw offer), `match.over {reason,result:[{seat,user_id,result,payout}]}`,
`error {code}`. Stake 0 = a practice game against robots (`difficulty` 0-2 optional). 2-player Ludo uses seats 0 and 1
with seat 1 opposite seat 0, exactly as the app draws it. Turn clocks: classic 30 s, quick 15 s; three timeouts in a row forfeit.
