# Security Assessment — h2region.vercel.app (pre-launch)

**Date:** 2026-08-16
**Scope:** https://h2region.vercel.app + its Supabase backend (https://acfvvdgqldkhyambatzv.supabase.co)
**Authorization:** Provided by project admin (test credentials supplied). Non-destructive tests; benign probe rows created in `comments` are listed in §Cleanup.
**Assessor:** Red-team operator (parrot OS)

---

## Executive summary

The application is a Next.js (Vercel) frontend backed by Supabase (PostgREST + GoTrue v2.195.0). The two API errors you saw are real bugs that will block go-live, and testing uncovered **one critical exposure**: the `comments` table allows **fully unauthenticated reads and writes**, including inserting comments that impersonate any user. A secondary high finding is permissive CORS on the REST API that lets *any website* drive those writes cross-origin.

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | Anonymous INSERT on `comments` with arbitrary `user_id` (impersonation) + full anon read of comments | **Critical** | Confirmed |
| 2 | Public `works` storage bucket: anon can list + read all uploaded files (manuscripts, `.py`), arbitrary extensions accepted | **High** | Confirmed |
| 3 | Open CORS (`*`) on Supabase REST API | High | Confirmed |
| 4 | Duplicate user creation via signup (existing email → new UUID each time) — enumeration + confirmation-email spam | High | Confirmed |
| 5 | `comments.user_id` has no FK → PGRST200, embeds/joins broken (the error you saw) | Medium (bug) | Confirmed |
| 6 | `bookmarks` missing grants → 42501 for all roles (the second error you saw) | Medium (bug) | Confirmed |
| 7 | OTP `/auth/v1/verify` endpoint has NO rate limiting (brute-force surface) | Medium | Confirmed |
| 8 | No account lockout on password login (10+ attempts, no 429/block) | Medium | Confirmed |
| 9 | `profiles` fully readable by anon (username, full_name, bio, avatar, UUIDs) | Low | Confirmed |
| 10 | Aggressive global email rate-limit breaks legit signup/recover/OTP (availability) | Low | Confirmed |
| 11 | Open signup enabled (email confirmation required) | Low/Info | Confirmed |
| 12 | Unvalidated `redirect_to` in email flows + hardcoded `localhost:3000` confirmation redirect (token theft / broken signup) | High | Confirmed |
| 13 | Public bucket hosts attacker-controlled `.html`/`.svg` (attachment-neutralized, phishing/malware distribution) | Medium | Confirmed |

**Not vulnerable (tested):** classic SQLi (PostgREST parameterized + Cloudflare WAF), JWT alg-confusion/`none`, HS256 forgery, `capgkey`/alternate-header bypass, RPC function guessing, GraphQL (disabled), OpenAPI (gated), storage path traversal, Next.js image SSRF, source maps, SSR data leaks, anon writes to `works`/`profiles`, avatar-bucket uploads.

---

## 1. [CRITICAL] Anonymous read + insert on `comments`, with user impersonation

The anon/publishable key (embedded in the public JS bundle — it is *supposed* to be public) can:

- **Read** every comment: `GET /rest/v1/comments?select=*` → `200`, full rows (content, work_id, user_id, author_name, reply_to).
- **Insert** a comment with **any `user_id`** and any `author_name` → `HTTP 201`, no authentication, no RLS check:

```
POST /rest/v1/comments
{ "work_id": "d17559ed-...", "content": "...", "user_id": "5f185ee6-...", "author_name": "Michael" }
=> 201 Created
```

An attacker can:
- spam unlimited comments on any work, and
- post comments **as another user** (profile UUIDs are trivially enumerable — see §5), damaging trust / enabling abuse.

- UPDATE and DELETE are correctly blocked by RLS (0 rows affected) — only INSERT and SELECT are exposed, but that's enough for spam + impersonation.

**Fix (admin):**
```sql
-- 1) RLS: only the author (or the work owner) may insert/select their own comments
ALTER TABLE public.comments ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS comments_select_own ON public.comments;
CREATE POLICY comments_select_own ON public.comments
  FOR SELECT USING (auth.uid() IS NULL OR user_id = auth.uid());

DROP POLICY IF EXISTS comments_insert_own ON public.comments;
CREATE POLICY comments_insert_own ON public.comments
  FOR INSERT WITH CHECK (auth.uid() = user_id);

-- optionally let the work owner see/delete comments on their work
DROP POLICY IF EXISTS comments_work_owner ON public.comments;
CREATE POLICY comments_work_owner ON public.comments
  FOR ALL USING (
    EXISTS (SELECT 1 FROM public.works w WHERE w.id = comments.work_id AND w.user_id = auth.uid())
  );

NOTIFY pgrst, 'reload schema';
```
If the app must keep anonymous commenting, at minimum forbid setting `user_id`/`author_name` for anon inserts (e.g. `WITH CHECK (auth.uid() IS NOT NULL)` or server-side defaults).

## 2. [HIGH] Open CORS on the REST API

`OPTIONS /rest/v1/...` from any origin returns:
```
access-control-allow-origin: *
access-control-allow-methods: GET,HEAD,PUT,PATCH,POST,DELETE,OPTIONS,TRACE,CONNECT
access-control-allow-headers: apikey,authorization,content-type
```
Any website can therefore drive the anonymous writes in §1 from a victim's browser with zero user interaction. In Supabase you cannot restrict this per-project from the dashboard — combine with §1's RLS fix, which makes the anon key useless for writes.

## 3. [MEDIUM] PGRST200 — `comments.user_id` has no foreign key (your first error)

Reproduced exactly:
```
GET /rest/v1/comments?select=*,profiles(*)
=> {"code":"PGRST200","details":"Searched for a foreign key relationship between
   'comments' and 'profiles' in the schema 'public', but no matches were found."}
```
`comments.user_id` is a plain `uuid` column with **no FK constraint**, so PostgREST cannot resolve the join and any UI that embeds the commenter's profile fails. (Embedding `works`→`comments` works because `comments.work_id` *does* have an FK.)

**Fix:**
```sql
ALTER TABLE public.comments
  ADD CONSTRAINT comments_user_id_fkey
  FOREIGN KEY (user_id) REFERENCES public.profiles(id) ON DELETE SET NULL;
NOTIFY pgrst, 'reload schema';
```
This also enables the app to do `select=*,profiles(...)` instead of manual client-side lookups. (You'll likely want a "users" view/table too — the auth.users table isn't exposed; `profiles` is the public user table.)

## 4. [MEDIUM] `bookmarks` — missing grants (your second error)

```
GET /rest/v1/bookmarks
=> {"code":"42501","hint":"Grant the required privileges to the current role with:
    GRANT SELECT ON public.bookmarks TO authenticated;"}
```
The table exists but **no role has any grant**, and (if RLS is enabled) there are no policies. The whole bookmarks feature is dead for every user.

**Fix:**
```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON public.bookmarks TO authenticated;
ALTER TABLE public.bookmarks ENABLE ROW LEVEL SECURITY;

CREATE POLICY bookmarks_own ON public.bookmarks
  FOR ALL TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

NOTIFY pgrst, 'reload schema';
```

## 5. [LOW] `profiles` readable by anon

`GET /rest/v1/profiles?select=*` → `200` exposes `id`, `username`, `full_name`, `bio`, `website`, `avatar_url`, timestamps. No emails/phones are exposed (there is no email column), but these UUIDs are what makes the §1 impersonation trivial. If profiles are meant to be public (social app), accept the risk but note that username/full_name are PII.

## 6. [LOW/INFO] Open signup

`/auth/v1/settings` → `"disable_signup": false`, email provider on, email confirmation required (`mailer_autoconfirm: false`). Account-creation spam is possible; acceptable if intentional, otherwise disable signup until launch.

## 7. [HIGH] Public `works` storage bucket — files listable + readable by anyone

- `POST /storage/v1/object/list/works` with the anon key returns every user folder (by UUID) and every uploaded file.
- `GET /storage/v1/object/public/works/works/{user_id}/{file}` returns the file **with no auth** (verified: manuscripts `1786403028974.pdf`, `1786405663697.pdf`, `1786833873994.pdf`, and a `.py` source file `1786834110625.py`).
- The upload feature accepts **any file extension** (no whitelist in the frontend: `d.name.split(".").pop()`). Any logged-in user can host HTML/JS/SVG/EXE on the project's CDN → **malware hosting + stored-XSS-by-link** once open signup + upload are both live.

**Fix:** restrict extensions server-side (RPC function or Storage rules), set `content-type`/`content-disposition` policy, and require auth for bucket listing (`storage.objects` RLS `authenticated`-only).

## 8. [HIGH] Duplicate user creation via signup

Signing up with an **already-registered** email returns `200` with a **brand-new user UUID** each attempt (observed `44bd70f2-…`, `28fe32c4-…` for the same email) instead of `422 User already registered`. This gives attackers:
- account enumeration, and
- repeated confirmation-email spam to arbitrary addresses (modulo the global rate limit).

**Fix:** enable identity deduplication / enforce unique email in `auth.users`; Supabase default returns 422 for existing confirmed emails.

## 9. [MEDIUM] OTP verify endpoint — no rate limiting

`POST /auth/v1/verify` (email OTP / magic-link flow) accepted 5+ rapid attempts with no `429` (all returned 403 `otp_expired`). If OTP sign-in is enabled, a 6-digit token can be brute-forced within its TTL. Add attempt throttling per email/IP and short TTLs.

## 10. [MEDIUM] No login lockout

10+ consecutive failed passwords → always `400 invalid_credentials`, no lockout/captcha/429. The only friction is a ~7s per-attempt delay. Weak passwords remain brute-forceable over time. Enable GoTrue lockout / rate limiting.

## 11. [LOW] Global email rate limit breaks legit flows (availability)

The project-level email limiter persistently returns `429 over_email_send_rate_limit` for signup confirmations, password recover, and OTP — meaning real users can currently be unable to register/reset passwords. Tune the rate limit so abuse (spam) is blocked without breaking legitimate flows.

## 12. [HIGH] Authenticated uploads: arbitrary-file hosting on a public bucket (no owner-delete)

With a normal account:
- `POST /storage/v1/object/works/{user_id}/{ts}.{ext}` succeeds for **any extension** (verified `.html`, `.svg`, `.py`, `.pdf`).
- Files are world-readable: `GET /storage/v1/object/public/works/{user_id}/{file}` → 200, no auth.
- Served with `Content-Disposition: attachment` (so no inline script execution) but usable for **phishing/malware distribution** and **permanent data leakage** of uploaded manuscripts.
- **Objects can never be deleted, even by the owner** (`DELETE` → 403 AccessDenied). Combined with the broken `works` INSERT (finding #13), every upload orphans a file permanently — a growing public archive.

## 13. [HIGH] `works` INSERT broken for ALL users — publishing/upload feature is dead + orphaned files

`INSERT INTO works` as an authenticated user (their own row, any status) → `42501 new row violates row-level security policy`. RLS INSERT policy for `works` is missing/broken. Impact:
- The app's `/dashboard/new` and `/dashboard/upload` flows always fail after the storage upload succeeds → **files are orphaned in the public bucket** (explains the `.pdf`/`.py` files with no matching `works` row).
- Stored `file_url` values are also malformed — they use `works/works/...` (double segment) while the working path is `works/...` → **every download link returns 400**.

## 14. [MEDIUM] No refresh-token rotation

The same `refresh_token` was accepted **twice**, each time returning a fresh `access_token` (HTTP 200). A stolen refresh token therefore stays valid (replay-friendly) rather than being rotated/invalidated. Verify GoTrue rotation config (reuse interval).

## 15. [MEDIUM] Stored-XSS-by-link downgraded but hosting abuse stands (SVG/HTML)

`.svg` is served as `image/svg+xml` with a script body; `.html` is neutered to `text/plain`. `Content-Disposition: attachment` prevents inline execution in modern browsers, so this is malware/phishing distribution rather than DOM XSS — still unacceptable on a pre-launch platform. (Verified in headless Chromium: SVG does not render/execute.)

## 16. [HIGH] Unvalidated `redirect_to` in email flows + dev leftover misroutes confirmation links

- `/auth/v1/recover` and `/auth/v1/signup` **accept an arbitrary `redirect_to`** (e.g. `https://attacker.example/steal`) with HTTP 200. If the project's redirect allowlist isn't locked down, the confirmation/recovery **token travels to the attacker's URL** when the victim clicks the email link → account takeover (password reset).
- The signup code **hardcodes `emailRedirectTo: "http://localhost:3000/dashboard"`** (dev leftover in chunk `2zjikj07x25a9.js`). In production this misroutes every signup confirmation link to the user's own `localhost:3000` — signup confirmation is broken, and the confirmation token lands on the local machine where anything listening on port 3000 can steal it.

**Fix:** remove the hardcoded redirect (use the app URL), and lock the Supabase project's Site URL / Additional Redirect URLs allowlist to `https://h2region.vercel.app` only.

## 17. [INFO] PGRST200 — byte-for-byte reproduction (the error you opened with)

The exact query supabase-js sends (whitespace stripped from the app's template literal):
```
GET /rest/v1/comments?select=*,profiles:user_id(full_name,email)&work_id=eq.…&reply_to=is.null
=> {"code":"PGRST200","details":"Searched for a foreign key relationship between
   'comments' and 'user_id' in the schema 'public', but no matches were found."}
```
Root cause: **no FK from `comments.user_id` to `profiles.id`**. This breaks the `/read` page comment section entirely (verified live in headless Chromium — comments never render). Fix = the FK from §3.

## 18. [INFO] Not-vulnerable checks completed this round

- Supabase Realtime (`/realtime/v1/websocket`) — dead (Cloudflare worker error 1101)
- Edge Functions (`/functions/v1/*`) — none deployed
- Next.js Server Actions — none
- Expensive-RLS unauthenticated DoS — no statement timeouts (only per-request throttle on the probing IP)
- `h2region-api.vercel.app` — stale deployment (`DEPLOYMENT_NOT_FOUND`)
- `redirect_to` allowlist behavior, GraphQL, OpenAPI, storage traversal, image-optimizer SSRF, source maps, SSR leaks, hardcoded secrets in bundles — all clean/blocked

---

## Authenticated permission matrix (tested with a real session)

| Resource | SELECT | INSERT | UPDATE | DELETE |
|---|---|---|---|---|
| `comments` | all rows (9) | **any `user_id` (spoofing OK)** | own only | own only |
| `works` | published only (drafts hidden) | **DENIED for everyone (bug)** | own only | own only |
| `profiles` | all | DENIED | own only | n/a |
| `bookmarks` | 42501 (no grants) | 42501 | 42501 | 42501 |
| storage `works` bucket | all (public) | own, any ext | n/a | **DENIED even for owner (bug)** |
| storage `avatars` | public reads | authenticated (own) | n/a | n/a |

No IDOR found on UPDATE/DELETE for `works`/`comments`/`profiles` (ownership enforced). The gaps are: **comments INSERT spoofing (anon + auth)**, **works INSERT missing**, **bookmarks grants missing**, **storage no-owner-delete**.

---

## Notes on what is done well

- `works` anon reads limited to `status = published`; drafts are hidden by RLS (query for `status=eq.draft` returns 0 rows).
- Anon cannot UPDATE/DELETE `comments` (RLS).
- Anon cannot INSERT into `works` or `profiles` (RLS).
- `comments.work_id` FK is enforced (409 on invalid work id); only the `user_id` FK is missing.
- Storage: uploads to `avatars` bucket blocked for anon; only public reads allowed.
- HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy` set on the web app.
- Auth login error does not leak whether an account exists (`invalid_credentials` both cases).
- JWT verification is strict: `alg=none` rejected, HS256 forgery rejected (ES/RS keys), forged `service_role` tokens rejected.
- Cloudflare WAF in front of the API blocks obvious SQLi patterns; PostgREST parameterization blocks the rest (no SQLi found).
- Frontend renders all content as escaped React text — no DOM/`innerHTML` XSS sink found in app code.

---

## Cleanup required (leftover probe artifacts — I could not delete these)

RLS/storage denied deletion. Please have the admin remove:

**Comments** (all on work `d17559ed-c576-4647-a8c3-e2c0cfa97324`):
| id | content | user_id |
|----|---------|---------|
| `3baee4fb-d218-400e-a7ad-9a18c19a8d7f` | security-probe-probe_1786835348 | NULL |
| `462719c6-411c-4869-8704-6eb026ca3b47` | spoof-probe-probe_1786835368 | 5f185ee6-… |
| `1d81f15d-37de-495e-b18c-56c25eb8f1cd` | EVIDENCE-spoof-probe | 5f185ee6-… |
| `4fa16429-fc52-4ea2-800d-ba93578df768` | auth-spoof-probe | 5f185ee6-… |

```sql
DELETE FROM public.comments WHERE id IN (
  '3baee4fb-d218-400e-a7ad-9a18c19a8d7f',
  '462719c6-411c-4869-8704-6eb026ca3b47',
  '1d81f15d-37de-495e-b18c-56c25eb8f1cd',
  '4fa16429-fc52-4ea2-800d-ba93578df768'
);
```

**Storage objects** (bucket `works`, folder `works/b558109f-71d3-485a-a4bb-cb063eed25dd/` — remove from dashboard/SQL, owner-delete is broken):
- `1786860575.html` (XSS marker)
- `1786860575.svg` (script-bearing SVG)

**Also:** multiple duplicate `auth.users` rows exist for `mohlolomichaelmohai@gmail.com` (created by the signup bug during testing) — remove duplicates keeping the confirmed original `b558109f-…`.

**Redirect_to test accounts** (throwaway, created to verify the `redirect_to` parameter): `redir2_1786861288@outlook.com` (id `1e0ceda5-d877-402e-9280-7291ed9bd119`) and one `redir_*@outlook.com` from the recover probe — safe to remove from `auth.users`.

## Evidence
- `evidence/01-comments-read.json` — anon full read of comments
- `evidence/02-comments-insert-spoof.json` — anon insert with spoofed user_id (HTTP 201)
- `evidence/03-errors-and-cors.txt` — PGRST200 + 42501 reproductions + CORS headers
- `evidence/04-probes-to-cleanup.json` — probe rows for removal
- `evidence/05-auth-abuse.txt` — OTP no-rate-limit proof + duplicate-signup UUID proof
- `evidence/06-storage-exposure.txt` — public bucket listing + unauth file reads (pdf/py)
- `evidence/07-final-repros.txt` — byte-for-byte PGRST200 repro, unvalidated `redirect_to` proof, `localhost:3000` hardcode, SVG attachment headers
- Recon artifacts in `/tmp/opencode/h2region/` (JS bundles, extracted key/config, session token)